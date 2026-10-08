use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use agent_runner_protocol::PtySessionId;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use thiserror::Error;
use tokio::sync::mpsc;

const DEFAULT_SCROLLBACK_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_CLIENT_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct PtyLimits {
    pub scrollback_bytes: usize,
    pub client_buffer_bytes: usize,
    pub default_size: (u16, u16),
}

impl Default for PtyLimits {
    fn default() -> Self {
        Self {
            scrollback_bytes: DEFAULT_SCROLLBACK_BYTES,
            client_buffer_bytes: DEFAULT_CLIENT_BUFFER_BYTES,
            default_size: (120, 40),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PtySpawn {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub size: Option<(u16, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ViewerId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exited(Option<i32>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyStatus {
    Running,
    Exited(Option<i32>),
}

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("PTY session already exists")]
    AlreadyExists,
    #[error("PTY session not found")]
    NotFound,
    #[error("PTY session has exited")]
    Exited,
    #[error("PTY input lease is held by another viewer")]
    LeaseHeld,
    #[error("PTY operation failed: {0}")]
    Operation(String),
    #[error("PTY I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

struct Viewer {
    sender: mpsc::UnboundedSender<PtyEvent>,
    queued_bytes: Arc<AtomicUsize>,
}

struct SessionState {
    scrollback: VecDeque<u8>,
    viewers: HashMap<ViewerId, Viewer>,
    lease: Option<ViewerId>,
    status: PtyStatus,
}

struct Session {
    state: Mutex<SessionState>,
    space_available: Condvar,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Mutex<Box<dyn Write + Send>>,
    killer: Mutex<Box<dyn portable_pty::ChildKiller + Send + Sync>>,
    scrollback_limit: usize,
    viewer_limit: usize,
}

#[derive(Clone)]
pub struct PtyManager {
    limits: PtyLimits,
    sessions: Arc<Mutex<HashMap<PtySessionId, Arc<Session>>>>,
    next_viewer: Arc<AtomicUsize>,
}

pub struct PtyAttachment {
    pub viewer_id: ViewerId,
    pub scrollback: Vec<u8>,
    rx: mpsc::UnboundedReceiver<PtyEvent>,
    queued_bytes: Arc<AtomicUsize>,
    session: Arc<Session>,
}

impl PtyAttachment {
    pub async fn recv(&mut self) -> Option<PtyEvent> {
        let event = self.rx.recv().await?;
        if let PtyEvent::Output(ref bytes) = event {
            let mut state = self.session.state.lock().unwrap();
            self.queued_bytes.fetch_sub(bytes.len(), Ordering::AcqRel);
            self.session.space_available.notify_all();
            state
                .viewers
                .retain(|id, viewer| *id != self.viewer_id || !viewer.sender.is_closed());
        }
        Some(event)
    }
}

impl Drop for PtyAttachment {
    fn drop(&mut self) {
        let mut state = self.session.state.lock().unwrap();
        state.viewers.remove(&self.viewer_id);
        if state.lease == Some(self.viewer_id) {
            state.lease = None;
        }
        self.session.space_available.notify_all();
    }
}

impl PtyManager {
    pub fn new(limits: PtyLimits) -> Self {
        Self {
            limits,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            next_viewer: Arc::new(AtomicUsize::new(1)),
        }
    }

    pub fn open(&self, id: PtySessionId, spec: PtySpawn) -> Result<(), PtyError> {
        let mut sessions = self.sessions.lock().unwrap();
        if sessions.contains_key(&id) {
            return Err(PtyError::AlreadyExists);
        }

        let pty_system = native_pty_system();
        let size = spec.size.unwrap_or(self.limits.default_size);
        let pair = pty_system
            .openpty(PtySize {
                rows: size.1,
                cols: size.0,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| PtyError::Operation(error.to_string()))?;
        let command_env = spec.env;
        let mut command = CommandBuilder::new("/usr/bin/env");
        command.arg("-i");
        for (key, value) in command_env {
            command.arg(format!("{key}={value}"));
        }
        command.arg("TERM=xterm-256color");
        command.arg(&spec.program);
        command.args(&spec.args);
        command.cwd(&spec.cwd);
        let child = pair
            .slave
            .spawn_command(command)
            .map_err(|error| PtyError::Operation(error.to_string()))?;
        drop(pair.slave);

        let master = Arc::new(Mutex::new(pair.master));
        let reader = master
            .lock()
            .unwrap()
            .try_clone_reader()
            .map_err(|error| PtyError::Operation(error.to_string()))?;
        let writer = master
            .lock()
            .unwrap()
            .take_writer()
            .map_err(|error| PtyError::Operation(error.to_string()))?;
        let killer = child.clone_killer();
        let session = Arc::new(Session {
            state: Mutex::new(SessionState {
                scrollback: VecDeque::new(),
                viewers: HashMap::new(),
                lease: None,
                status: PtyStatus::Running,
            }),
            space_available: Condvar::new(),
            master,
            writer: Mutex::new(writer),
            killer: Mutex::new(killer),
            scrollback_limit: self.limits.scrollback_bytes,
            viewer_limit: self.limits.client_buffer_bytes,
        });
        sessions.insert(id, Arc::clone(&session));

        let reader_session = Arc::clone(&session);
        thread::spawn(move || read_output(reader, reader_session));
        let wait_session = Arc::clone(&session);
        thread::spawn(move || wait_for_exit(child, wait_session));
        Ok(())
    }

    pub fn write(&self, id: &PtySessionId, bytes: &[u8]) -> Result<(), PtyError> {
        let session = self.session(id)?;
        write_to_session(&session, bytes)
    }

    pub fn write_with_lease(
        &self,
        id: &PtySessionId,
        viewer: ViewerId,
        bytes: &[u8],
    ) -> Result<(), PtyError> {
        let session = self.session(id)?;
        {
            let mut state = session.state.lock().unwrap();
            if state.status != PtyStatus::Running {
                return Err(PtyError::Exited);
            }
            match state.lease {
                Some(owner) if owner != viewer => return Err(PtyError::LeaseHeld),
                Some(_) => {}
                None => state.lease = Some(viewer),
            }
        }
        write_to_session(&session, bytes)
    }

    pub fn release_lease(&self, id: &PtySessionId, viewer: ViewerId) -> Result<(), PtyError> {
        let session = self.session(id)?;
        let mut state = session.state.lock().unwrap();
        if state.lease == Some(viewer) {
            state.lease = None;
        }
        Ok(())
    }

    pub fn resize(&self, id: &PtySessionId, cols: u16, rows: u16) -> Result<(), PtyError> {
        let session = self.session(id)?;
        session
            .master
            .lock()
            .unwrap()
            .resize(PtySize {
                rows,
                cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|error| PtyError::Operation(error.to_string()))?;
        Ok(())
    }

    pub fn kill(&self, id: &PtySessionId) -> Result<(), PtyError> {
        let session = self.session(id)?;
        session.killer.lock().unwrap().kill()?;
        Ok(())
    }

    pub fn attach(&self, id: &PtySessionId) -> Result<PtyAttachment, PtyError> {
        let session = self.session(id)?;
        let (sender, rx) = mpsc::unbounded_channel();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let mut state = session.state.lock().unwrap();
        let scrollback = state.scrollback.iter().copied().collect();
        let viewer = ViewerId(self.next_viewer.fetch_add(1, Ordering::Relaxed) as u64);
        state.viewers.insert(
            viewer,
            Viewer {
                sender,
                queued_bytes: Arc::clone(&queued_bytes),
            },
        );
        drop(state);
        Ok(PtyAttachment {
            viewer_id: viewer,
            scrollback,
            rx,
            queued_bytes,
            session,
        })
    }

    pub fn status(&self, id: &PtySessionId) -> Result<PtyStatus, PtyError> {
        Ok(self.session(id)?.state.lock().unwrap().status)
    }

    pub fn remove(&self, id: &PtySessionId) -> Result<(), PtyError> {
        self.sessions
            .lock()
            .unwrap()
            .remove(id)
            .map(|_| ())
            .ok_or(PtyError::NotFound)
    }

    fn session(&self, id: &PtySessionId) -> Result<Arc<Session>, PtyError> {
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or(PtyError::NotFound)
    }
}

fn write_to_session(session: &Session, bytes: &[u8]) -> Result<(), PtyError> {
    if session.state.lock().unwrap().status != PtyStatus::Running {
        return Err(PtyError::Exited);
    }
    session.writer.lock().unwrap().write_all(bytes)?;
    Ok(())
}

fn read_output(mut reader: Box<dyn Read + Send>, session: Arc<Session>) {
    let mut buffer = vec![0u8; session.viewer_limit.clamp(1, 4096)];
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) | Err(_) => {
                let mut state = session.state.lock().unwrap();
                while state.status == PtyStatus::Running {
                    state = session.space_available.wait(state).unwrap();
                }
                let code = match state.status {
                    PtyStatus::Exited(code) => code,
                    PtyStatus::Running => unreachable!(),
                };
                state
                    .viewers
                    .retain(|_, viewer| viewer.sender.send(PtyEvent::Exited(code)).is_ok());
                session.space_available.notify_all();
                break;
            }
            Ok(count) => count,
        };
        let chunk = buffer[..count].to_vec();
        let mut state = session.state.lock().unwrap();
        loop {
            state.viewers.retain(|_, viewer| !viewer.sender.is_closed());
            let saturated = state.viewers.values().any(|viewer| {
                viewer
                    .queued_bytes
                    .load(Ordering::Acquire)
                    .saturating_add(count)
                    > session.viewer_limit
            });
            if !saturated || state.viewers.is_empty() {
                break;
            }
            state = session.space_available.wait(state).unwrap();
        }
        for byte in &chunk {
            state.scrollback.push_back(*byte);
            while state.scrollback.len() > session.scrollback_limit {
                state.scrollback.pop_front();
            }
        }
        state.viewers.retain(|_, viewer| {
            viewer.queued_bytes.fetch_add(count, Ordering::AcqRel);
            match viewer.sender.send(PtyEvent::Output(chunk.clone())) {
                Ok(()) => true,
                Err(_) => {
                    viewer.queued_bytes.fetch_sub(count, Ordering::AcqRel);
                    false
                }
            }
        });
    }
}

fn wait_for_exit(mut child: Box<dyn Child + Send + Sync>, session: Arc<Session>) {
    let code = child.wait().ok().map(|status| status.exit_code() as i32);
    let mut state = session.state.lock().unwrap();
    state.status = PtyStatus::Exited(code);
    session.space_available.notify_all();
}
