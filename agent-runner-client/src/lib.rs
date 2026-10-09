use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agent_runner_protocol::{
    FrameDecoder, FrameId, GitOpKind, IssuedIds, PROTOCOL_VERSION, ProtocolViolation, PtySessionId,
    RunnerBody, RunnerFrame, encode_frame,
};
pub use agent_runner_protocol::{
    CallId, ContextDoc, EnvironmentSpec, SkillEntry, ThreadId, ToolOutput, TurnId,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot};
use tokio::time;

const QUEUE_CAPACITY: usize = 256;

#[derive(Debug, Clone)]
pub struct RunnerInfo {
    pub protocol_version: u32,
    pub capabilities: Value,
    pub tools: Value,
    pub os: String,
    pub sandboxes: Value,
    pub harnesses: Value,
    pub orphaned_calls: Vec<CallId>,
}

#[derive(Debug, Clone, Error)]
pub enum ClientError {
    #[error("runner I/O error: {0}")]
    Io(String),
    #[error("runner frame error: {0}")]
    Frame(String),
    #[error("runner handshake failed: {0}")]
    Handshake(String),
    #[error("runner protocol violation: {0}")]
    Protocol(Arc<ProtocolViolation>),
    #[error("runner disconnected")]
    Disconnected,
    #[error("runner request timed out")]
    Timeout,
    #[error("runner error {code}: {message}")]
    Runner { code: String, message: String },
}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub request_timeout: Duration,
    pub heartbeat_timeout: Duration,
    /// Clones and pushes of large repositories outlast ordinary requests.
    pub git_timeout: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(60),
            heartbeat_timeout: Duration::from_secs(15),
            git_timeout: Duration::from_secs(600),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exited(Option<i32>),
}

pub struct HarnessStream {
    receiver: mpsc::Receiver<Result<Value, ClientError>>,
}

impl HarnessStream {
    pub async fn recv(&mut self) -> Option<Result<Value, ClientError>> {
        self.receiver.recv().await
    }
}

pub struct PtyStream {
    receiver: mpsc::Receiver<PtyEvent>,
}

impl PtyStream {
    pub async fn recv(&mut self) -> Option<PtyEvent> {
        self.receiver.recv().await
    }
}

struct Outbound {
    frame: RunnerFrame,
}

struct Inner {
    next_id: AtomicU64,
    connected: AtomicBool,
    last_frame: Mutex<Instant>,
    pending: AsyncMutex<HashMap<FrameId, oneshot::Sender<Result<RunnerBody, ClientError>>>>,
    ptys: AsyncMutex<HashMap<PtySessionId, mpsc::Sender<PtyEvent>>>,
    harnesses: AsyncMutex<HashMap<agent_runner_protocol::HarnessSessionId, mpsc::Sender<Result<Value, ClientError>>>>,
    harness_starts: Mutex<HashMap<FrameId, agent_runner_protocol::HarnessSessionId>>,
    issued: Mutex<IssuedIds>,
    writer: mpsc::Sender<Outbound>,
    errors: broadcast::Sender<ClientError>,
    closed: Notify,
}

#[derive(Clone)]
pub struct RunnerClient {
    inner: Arc<Inner>,
    request_timeout: Duration,
    git_timeout: Duration,
}

impl RunnerClient {
    pub async fn connect<S>(
        stream: S,
        credential: &str,
        opts: ClientOptions,
    ) -> Result<(Self, RunnerInfo), ClientError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let hello_id = FrameId(1);
        write_one(
            &mut writer,
            RunnerFrame {
                id: hello_id,
                reply_to: None,
                body: RunnerBody::Hello {
                    protocol_version: PROTOCOL_VERSION,
                    runner_credential: credential.to_owned(),
                },
            },
        )
        .await?;

        let mut decoder = FrameDecoder::default();
        let response = time::timeout(
            opts.request_timeout,
            read_one_with_decoder(&mut reader, &mut decoder),
        )
        .await
        .map_err(|_| ClientError::Timeout)??;
        if response.reply_to != Some(hello_id) {
            return Err(ClientError::Handshake(
                "hello reply did not reference the handshake frame".to_owned(),
            ));
        }
        let info = match response.body {
            RunnerBody::HelloReply {
                protocol_version,
                capabilities,
                tools,
                os,
                sandboxes,
                harnesses,
                orphaned_calls,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    return Err(ClientError::Handshake(format!(
                        "unsupported protocol version {protocol_version}"
                    )));
                }
                RunnerInfo {
                    protocol_version,
                    capabilities,
                    tools,
                    os,
                    sandboxes,
                    harnesses,
                    orphaned_calls,
                }
            }
            RunnerBody::Error { code, message } => {
                return Err(ClientError::Handshake(format!("{code}: {message}")));
            }
            _ => return Err(ClientError::Handshake("expected hello reply".to_owned())),
        };

        let (writer_tx, mut writer_rx) = mpsc::channel::<Outbound>(QUEUE_CAPACITY);
        let (errors, _) = broadcast::channel(QUEUE_CAPACITY);
        let inner = Arc::new(Inner {
            next_id: AtomicU64::new(2),
            connected: AtomicBool::new(true),
            last_frame: Mutex::new(Instant::now()),
            pending: AsyncMutex::new(HashMap::new()),
            ptys: AsyncMutex::new(HashMap::new()),
            harnesses: AsyncMutex::new(HashMap::new()),
            harness_starts: Mutex::new(HashMap::new()),
            issued: Mutex::new(IssuedIds::default()),
            writer: writer_tx,
            errors,
            closed: Notify::new(),
        });
        let client = Self {
            inner: inner.clone(),
            request_timeout: opts.request_timeout,
            git_timeout: opts.git_timeout,
        };

        let writer_inner = inner.clone();
        tokio::spawn(async move {
            let result = async {
                while let Some(outbound) = writer_rx.recv().await {
                    let bytes = encode_frame(&outbound.frame)
                        .map_err(|error| ClientError::Frame(error.to_string()))?;
                    writer.write_all(&bytes).await?;
                }
                Ok::<(), ClientError>(())
            }
            .await;
            if let Err(error) = result {
                disconnect(&writer_inner, error).await;
            }
        });

        let reader_inner = inner.clone();
        tokio::spawn(async move {
            let result = reader_loop(&mut reader, decoder, &reader_inner).await;
            disconnect(
                &reader_inner,
                result.err().unwrap_or(ClientError::Disconnected),
            )
            .await;
        });

        let watchdog_inner = inner.clone();
        tokio::spawn(async move {
            let interval = (opts.heartbeat_timeout / 3).max(Duration::from_millis(10));
            loop {
                time::sleep(interval).await;
                if !watchdog_inner.connected.load(Ordering::Acquire) {
                    break;
                }
                let last = *watchdog_inner.last_frame.lock().unwrap();
                if last.elapsed() >= opts.heartbeat_timeout {
                    disconnect(&watchdog_inner, ClientError::Disconnected).await;
                    break;
                }
            }
        });

        Ok((client, info))
    }

    pub async fn connect_unix(
        path: &Path,
        credential: &str,
        opts: ClientOptions,
    ) -> Result<(Self, RunnerInfo), ClientError> {
        let stream = tokio::net::UnixStream::connect(path).await?;
        Self::connect(stream, credential, opts).await
    }

    pub async fn request(&self, body: RunnerBody) -> Result<RunnerBody, ClientError> {
        self.request_within(body, self.request_timeout).await
    }

    async fn request_within(
        &self,
        body: RunnerBody,
        limit: Duration,
    ) -> Result<RunnerBody, ClientError> {
        self.ensure_connected()?;
        let id = self.next_id();
        let (tx, rx) = oneshot::channel();
        self.inner.pending.lock().await.insert(id, tx);
        if let Err(error) = self.send(id, body).await {
            self.inner.pending.lock().await.remove(&id);
            return Err(error);
        }
        match time::timeout(limit, rx).await {
            Err(_) => {
                self.inner.pending.lock().await.remove(&id);
                Err(ClientError::Timeout)
            }
            Ok(Err(_)) => Err(ClientError::Disconnected),
            Ok(Ok(result)) => result,
        }
    }

    pub async fn tool_call(
        &self,
        thread_id: ThreadId,
        turn_id: TurnId,
        call_id: CallId,
        tool: impl Into<String>,
        input: Value,
        env: EnvironmentSpec,
        limit: Duration,
    ) -> Result<ToolOutput, ClientError> {
        self.inner.issued.lock().unwrap().issue_call(call_id.clone());
        let result = self.request_within(
            RunnerBody::ToolCall {
                thread_id,
                turn_id,
                call_id: call_id.clone(),
                tool: tool.into(),
                input,
                env,
                deadline: Value::Null,
            },
            limit,
        ).await;
        self.inner.issued.lock().unwrap().complete_call(&call_id);
        match result? {
            RunnerBody::ToolResult { output, .. } => Ok(output),
            _ => Err(ClientError::Frame("unexpected tool reply".to_owned())),
        }
    }

    pub async fn tool_cancel(&self, call_id: CallId) -> Result<(), ClientError> {
        self.fire_and_forget_body(RunnerBody::ToolCancel { call_id }).await
    }

    pub async fn snapshot(
        &self,
        worktree: impl Into<String>,
        ref_name: impl Into<String>,
    ) -> Result<(String, Vec<String>), ClientError> {
        match self
            .request(RunnerBody::Snapshot {
                worktree: worktree.into(),
                ref_name: ref_name.into(),
            })
            .await?
        {
            RunnerBody::SnapshotTaken {
                commit,
                not_restorable,
            } => Ok((commit, not_restorable)),
            _ => Err(ClientError::Frame("unexpected snapshot reply".to_owned())),
        }
    }

    pub async fn restore(
        &self,
        worktree: impl Into<String>,
        snapshot: impl Into<String>,
        keep: Vec<String>,
    ) -> Result<(Vec<String>, Vec<String>, Vec<String>), ClientError> {
        match self
            .request(RunnerBody::Restore {
                worktree: worktree.into(),
                snapshot: snapshot.into(),
                keep,
            })
            .await?
        {
            RunnerBody::Restored {
                restored,
                deleted,
                skipped,
            } => Ok((restored, deleted, skipped)),
            _ => Err(ClientError::Frame("unexpected restore reply".to_owned())),
        }
    }

    /// `(paths, patch)` between two snapshot commits.
    pub async fn snapshot_diff(
        &self,
        worktree: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
    ) -> Result<(Vec<String>, String), ClientError> {
        match self
            .request(RunnerBody::SnapshotDiff {
                worktree: worktree.into(),
                from: from.into(),
                to: to.into(),
            })
            .await?
        {
            RunnerBody::SnapshotDiffReport { paths, patch } => Ok((paths, patch)),
            _ => Err(ClientError::Frame("unexpected snapshot diff reply".to_owned())),
        }
    }

    pub async fn snapshot_changes(
        &self,
        worktree: impl Into<String>,
        snapshot: impl Into<String>,
    ) -> Result<Vec<String>, ClientError> {
        match self
            .request(RunnerBody::SnapshotChanges {
                worktree: worktree.into(),
                snapshot: snapshot.into(),
            })
            .await?
        {
            RunnerBody::SnapshotChangesReport { paths } => Ok(paths),
            _ => Err(ClientError::Frame("unexpected snapshot changes reply".to_owned())),
        }
    }

    pub async fn prune_snapshots(
        &self,
        worktree: impl Into<String>,
        prefix: impl Into<String>,
        keep_latest: u32,
        max_age_secs: u64,
    ) -> Result<Vec<String>, ClientError> {
        match self
            .request(RunnerBody::PruneSnapshots {
                worktree: worktree.into(),
                prefix: prefix.into(),
                keep_latest,
                max_age_secs,
            })
            .await?
        {
            RunnerBody::SnapshotsPruned { deleted } => Ok(deleted),
            _ => Err(ClientError::Frame("unexpected prune reply".to_owned())),
        }
    }

    /// `(project_root, docs, skills, config, rules)` for `cwd`; see
    /// [`RunnerBody::ContextFilesReport`].
    pub async fn read_context_files(
        &self,
        cwd: impl Into<String>,
        max_bytes: u32,
    ) -> Result<(Option<String>, Vec<ContextDoc>, Vec<SkillEntry>, Option<String>, Vec<(String, String)>), ClientError> {
        match self
            .request(RunnerBody::ReadContextFiles {
                cwd: cwd.into(),
                max_bytes,
            })
            .await?
        {
            RunnerBody::ContextFilesReport {
                project_root,
                docs,
                skills,
                config,
                rules,
            } => Ok((project_root, docs, skills, config, rules)),
            _ => Err(ClientError::Frame("unexpected context files reply".to_owned())),
        }
    }

    /// `(branch, ahead, behind, changed)` for a worktree; see
    /// [`RunnerBody::GitStatusReport`].
    pub async fn git_status(
        &self,
        worktree: impl Into<String>,
        base: Option<String>,
    ) -> Result<(Option<String>, Option<u32>, Option<u32>, u32), ClientError> {
        match self
            .request(RunnerBody::GitStatus {
                worktree: worktree.into(),
                base,
            })
            .await?
        {
            RunnerBody::GitStatusReport {
                branch,
                ahead,
                behind,
                changed,
            } => Ok((branch, ahead, behind, changed)),
            _ => Err(ClientError::Frame("unexpected git status reply".to_owned())),
        }
    }

    pub async fn git_op(&self, op: GitOpKind, token: &str) -> Result<(), ClientError> {
        self.git_op_with_ssh(op, token, None).await
    }

    pub async fn git_op_with_ssh(
        &self,
        op: GitOpKind,
        token: &str,
        ssh_credential: Option<agent_runner_protocol::SshCredential>,
    ) -> Result<(), ClientError> {
        match self
            .request_within(
                RunnerBody::GitOp {
                    op,
                    token_ref: token.to_owned(),
                    ssh_credential,
                },
                self.git_timeout,
            )
            .await?
        {
            RunnerBody::GitOpDone => Ok(()),
            _ => Err(ClientError::Frame(
                "unexpected git operation reply".to_owned(),
            )),
        }
    }

    pub async fn pty_open(
        &self,
        session_id: impl Into<String>,
        cwd: impl Into<String>,
        rows: u16,
        cols: u16,
    ) -> Result<PtyStream, ClientError> {
        self.ensure_connected()?;
        let session_id = PtySessionId(session_id.into());
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        self.inner
            .issued
            .lock()
            .unwrap()
            .issue_pty(session_id.clone());
        self.inner.ptys.lock().await.insert(session_id.clone(), tx);
        let id = self.next_id();
        self.send(
            id,
            RunnerBody::PtyOpen {
                session_id: session_id.clone(),
                cwd: cwd.into(),
                rows,
                cols,
            },
        )
        .await?;
        Ok(PtyStream { receiver: rx })
    }

    pub async fn harness_start(
        &self,
        id: impl Into<String>,
        harness: &str,
        payload: Value,
    ) -> Result<HarnessStream, ClientError> {
        self.ensure_connected()?;
        let session_id = agent_runner_protocol::HarnessSessionId(id.into());
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        self.inner.issued.lock().unwrap().issue_harness(session_id.clone());
        self.inner.harnesses.lock().await.insert(session_id.clone(), tx);
        let frame_id = self.next_id();
        self.inner.harness_starts.lock().unwrap().insert(frame_id, session_id.clone());
        if let Err(error) = self.send(frame_id, RunnerBody::HarnessStart {
            harness_session_id: session_id.clone(),
            harness: harness.to_owned(),
            payload,
        }).await {
            self.inner.harnesses.lock().await.remove(&session_id);
            self.inner.harness_starts.lock().unwrap().remove(&frame_id);
            self.inner.issued.lock().unwrap().close_harness(&session_id);
            return Err(error);
        }
        Ok(HarnessStream { receiver: rx })
    }

    pub async fn harness_answer(&self, id: impl Into<String>, request_id: &str, answer: Value) -> Result<(), ClientError> {
        self.fire_and_forget_body(RunnerBody::HarnessAnswer {
            harness_session_id: agent_runner_protocol::HarnessSessionId(id.into()),
            request_id: request_id.to_owned(),
            answer,
        }).await
    }

    pub async fn harness_stop(&self, id: impl Into<String>) -> Result<(), ClientError> {
        self.fire_and_forget_body(RunnerBody::HarnessStop {
            harness_session_id: agent_runner_protocol::HarnessSessionId(id.into()),
        }).await
    }

    pub async fn pty_write(
        &self,
        session_id: impl Into<String>,
        bytes: &[u8],
    ) -> Result<(), ClientError> {
        self.fire_and_forget_body(RunnerBody::PtyWrite {
            session_id: PtySessionId(session_id.into()),
            bytes: STANDARD.encode(bytes),
        })
        .await
    }

    pub async fn pty_resize(
        &self,
        session_id: impl Into<String>,
        rows: u16,
        cols: u16,
    ) -> Result<(), ClientError> {
        self.fire_and_forget_body(RunnerBody::PtyResize {
            session_id: PtySessionId(session_id.into()),
            rows,
            cols,
        })
        .await
    }

    pub async fn pty_kill(&self, session_id: impl Into<String>) -> Result<(), ClientError> {
        self.fire_and_forget_body(RunnerBody::PtyKill {
            session_id: PtySessionId(session_id.into()),
        })
        .await
    }

    /// Receives runner errors for fire-and-forget operations (including unknown PTY ids).
    pub fn errors(&self) -> broadcast::Receiver<ClientError> {
        self.inner.errors.subscribe()
    }

    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::Acquire)
    }

    pub fn last_heartbeat(&self) -> Option<Instant> {
        self.is_connected()
            .then(|| *self.inner.last_frame.lock().unwrap())
    }

    pub async fn closed(&self) {
        let notified = self.inner.closed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_connected() {
            return;
        }
        notified.await;
    }

    async fn fire_and_forget_body(&self, body: RunnerBody) -> Result<(), ClientError> {
        let id = self.next_id();
        self.send(id, body).await
    }

    async fn send(&self, id: FrameId, body: RunnerBody) -> Result<(), ClientError> {
        self.ensure_connected()?;
        self.inner
            .writer
            .send(Outbound {
                frame: RunnerFrame {
                    id,
                    reply_to: None,
                    body,
                },
            })
            .await
            .map_err(|_| ClientError::Disconnected)
    }

    fn next_id(&self) -> FrameId {
        FrameId(self.inner.next_id.fetch_add(1, Ordering::Relaxed))
    }

    fn ensure_connected(&self) -> Result<(), ClientError> {
        self.is_connected()
            .then_some(())
            .ok_or(ClientError::Disconnected)
    }
}

async fn reader_loop<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut decoder: FrameDecoder,
    inner: &Arc<Inner>,
) -> Result<(), ClientError> {
    loop {
        let frame = read_one_with_decoder(reader, &mut decoder).await?;
        *inner.last_frame.lock().unwrap() = Instant::now();
        inner
            .issued
            .lock()
            .unwrap()
            .validate_inbound(&frame.body)
            .map_err(|error| ClientError::Protocol(Arc::new(error)))?;

        if let RunnerBody::HarnessEvent { harness_session_id, envelope } = &frame.body {
            let session_id = harness_session_id.clone();
            let exited = envelope.get("exited").is_some();
            let sender = inner.harnesses.lock().await.get(&session_id).cloned();
            if let Some(sender) = sender {
                if sender.send(Ok(envelope.clone())).await.is_err() {
                    inner.harnesses.lock().await.remove(&session_id);
                    inner.issued.lock().unwrap().close_harness(&session_id);
                }
            }
            if let Some(reply_to) = frame.reply_to {
                inner.harness_starts.lock().unwrap().remove(&reply_to);
            }
            if exited {
                inner.harnesses.lock().await.remove(&session_id);
                inner.issued.lock().unwrap().close_harness(&session_id);
            }
            continue;
        }

        if let Some(reply_to) = frame.reply_to {
            if let RunnerBody::Error { code, message } = &frame.body {
                let session_id = inner.harness_starts.lock().unwrap().remove(&reply_to);
                if let Some(session_id) = session_id {
                    let sender = inner.harnesses.lock().await.remove(&session_id);
                    inner.issued.lock().unwrap().close_harness(&session_id);
                    if let Some(sender) = sender {
                        let _ = sender.send(Err(ClientError::Runner { code: code.clone(), message: message.clone() })).await;
                    }
                }
            }
            let pending = inner.pending.lock().await.remove(&reply_to);
            let result = match frame.body {
                RunnerBody::Error { code, message } => Err(ClientError::Runner { code, message }),
                body => Ok(body),
            };
            match (pending, result) {
                (Some(pending), result) => {
                    let _ = pending.send(result);
                }
                (None, Err(error)) => {
                    let _ = inner.errors.send(error);
                }
                (None, Ok(_)) => {}
            }
            continue;
        }

        match frame.body {
            RunnerBody::Heartbeat { .. } => {}
            RunnerBody::PtyOutput { session_id, bytes } => {
                let output = STANDARD
                    .decode(bytes)
                    .map_err(|error| ClientError::Frame(error.to_string()))?;
                let sender = inner.ptys.lock().await.get(&session_id).cloned();
                if let Some(sender) = sender {
                    if sender.send(PtyEvent::Output(output)).await.is_err() {
                        inner.ptys.lock().await.remove(&session_id);
                    }
                }
            }
            RunnerBody::PtyExited {
                session_id,
                exit_code,
            } => {
                let sender = inner.ptys.lock().await.remove(&session_id);
                inner.issued.lock().unwrap().close_pty(&session_id);
                if let Some(sender) = sender {
                    let _ = sender.send(PtyEvent::Exited(exit_code)).await;
                }
            }
            _ => {}
        }
    }
}

async fn disconnect(inner: &Arc<Inner>, error: ClientError) {
    if !inner.connected.swap(false, Ordering::AcqRel) {
        return;
    }
    let mut pending = inner.pending.lock().await;
    for (_, tx) in pending.drain() {
        let _ = tx.send(Err(ClientError::Disconnected));
    }
    inner.ptys.lock().await.clear();
    let mut harnesses = inner.harnesses.lock().await;
    for (_, sender) in harnesses.drain() {
        let _ = sender.send(Err(ClientError::Disconnected)).await;
    }
    inner.harness_starts.lock().unwrap().clear();
    inner.closed.notify_waiters();
    let _ = inner.errors.send(error);
}

async fn write_one<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: RunnerFrame,
) -> Result<(), ClientError> {
    let bytes = encode_frame(&frame).map_err(|error| ClientError::Frame(error.to_string()))?;
    writer.write_all(&bytes).await?;
    Ok(())
}

async fn read_one_with_decoder<R: AsyncRead + Unpin>(
    reader: &mut R,
    decoder: &mut FrameDecoder,
) -> Result<RunnerFrame, ClientError> {
    loop {
        if let Some(frame) = decoder
            .next()
            .map_err(|error| ClientError::Frame(error.to_string()))?
        {
            return Ok(frame);
        }
        let mut bytes = [0; 8192];
        let count = reader.read(&mut bytes).await?;
        if count == 0 {
            return Err(ClientError::Disconnected);
        }
        decoder.push(&bytes[..count]);
    }
}
