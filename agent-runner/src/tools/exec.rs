use super::ToolOutcome;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::time::{Duration, timeout};
use crate::limits::{CgroupLimiter, CommandLimit, ResourceLimits};
use crate::proxy::{Allowlist, EgressProxy};
use crate::sandbox::{self, NetworkMode, SandboxMode, SandboxProfile};

#[derive(Debug, Clone)]
pub struct ExecContext {
    pub sandbox: SandboxMode,
    pub profile: SandboxProfile,
    pub network: NetworkMode,
    pub env: BTreeMap<String, String>,
    pub hidden: Vec<std::path::PathBuf>,
    pub probe_error: Option<String>,
    pub limits: ResourceLimits,
}

const MAX_SESSIONS: usize = 64;
const BUFFER_LIMIT: usize = 1024 * 1024;

enum Process {
    Pipe {
        child: Child,
        stdin: tokio::process::ChildStdin,
        _limit: CommandLimit,
    },
    Pty {
        writer: Box<dyn Write + Send>,
        _master: Box<dyn MasterPty + Send>,
        killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
        status: tokio::sync::oneshot::Receiver<Result<i32, String>>,
        reader: Option<std::thread::JoinHandle<()>>,
        _limit: CommandLimit,
    },
}

struct Session {
    process: Process,
    output: Arc<Mutex<VecDeque<u8>>>,
    readers: Vec<tokio::task::JoinHandle<()>>,
    last_used: Instant,
    started: Instant,
}

#[derive(Clone)]
pub struct ExecSessions {
    state: Arc<tokio::sync::Mutex<State>>,
    idle_timeout: Duration,
    proxy_forwarder: std::path::PathBuf,
}

struct State {
    sessions: HashMap<u64, Session>,
    next_id: u64,
    proxies: HashMap<(Vec<String>, bool), Arc<EgressProxy>>,
}

impl Default for ExecSessions {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecSessions {
    pub fn new() -> Self {
        Self::with_idle_timeout(Duration::from_secs(300))
    }

    pub fn with_idle_timeout(idle: Duration) -> Self {
        Self::with_idle_timeout_and_proxy_forwarder(idle, std::env::current_exe().unwrap_or_else(|_| Path::new("/proc/self/exe").to_path_buf()))
    }

    pub fn with_proxy_forwarder(path: std::path::PathBuf) -> Self {
        Self::with_idle_timeout_and_proxy_forwarder(Duration::from_secs(300), path)
    }

    fn with_idle_timeout_and_proxy_forwarder(idle: Duration, proxy_forwarder: std::path::PathBuf) -> Self {
        let state = Arc::new(tokio::sync::Mutex::new(State {
            sessions: HashMap::new(),
            next_id: 1,
            proxies: HashMap::new(),
        }));
        let weak = Arc::downgrade(&state);
        let sweep_interval = (idle / 2).min(Duration::from_secs(30)).max(Duration::from_millis(1));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(sweep_interval);
            loop {
                interval.tick().await;
                let Some(state) = weak.upgrade() else {
                    break;
                };
                reap_idle(&state, idle).await;
            }
        });
        Self { state, idle_timeout: idle, proxy_forwarder }
    }

    pub async fn exec_command(&self, input: Value, root: &Path, default_cwd: &Path) -> ToolOutcome {
        self.exec_command_with_context(input, root, default_cwd, &ExecContext { sandbox: SandboxMode::Disabled, profile: SandboxProfile::DangerFullAccess, network: NetworkMode::Full, env: std::env::vars().collect(), hidden: Vec::new(), probe_error: None, limits: ResourceLimits::default() }).await
    }

    pub async fn exec_command_with_context(&self, input: Value, root: &Path, default_cwd: &Path, context: &ExecContext) -> ToolOutcome {
        reap_idle(&self.state, self.idle_timeout).await;
        let ExecContext { sandbox: sandbox_mode, profile, network, env, hidden, probe_error, limits } = context;
        let mut command_env = env.clone();
        let mut proxy_socket_dir = None;
        let mut proxy_socket = None;
        if let NetworkMode::Proxy { allow } = network {
            let bwrap_proxy = matches!(sandbox_mode, SandboxMode::Bwrap { .. }) && *profile != SandboxProfile::DangerFullAccess;
            let proxy = {
                let key = (allow.clone(), bwrap_proxy);
                let mut state = self.state.lock().await;
                if let Some(proxy) = state.proxies.get(&key) {
                    proxy.clone()
                } else {
                    let allowlist = match Allowlist::parse(allow) {
                        Ok(allowlist) => allowlist,
                        Err(error) => return ToolOutcome::new(error, false),
                    };
                    let proxy = match if bwrap_proxy {
                        EgressProxy::start_with_unix(allowlist).await
                    } else {
                        EgressProxy::start(allowlist).await
                    } {
                        Ok(proxy) => Arc::new(proxy),
                        Err(error) => return ToolOutcome::new(format!("failed to start egress proxy: {error}"), false),
                    };
                    state.proxies.insert(key, proxy.clone());
                    proxy
                }
            };
            let address = if bwrap_proxy {
                proxy_socket_dir = proxy.unix_socket().and_then(|socket| socket.parent().map(Path::to_path_buf));
                proxy_socket = proxy.unix_socket().map(Path::to_path_buf);
                "http://127.0.0.1:18765".to_owned()
            } else {
                format!("http://{}", proxy.local_addr())
            };
            for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"] {
                command_env.insert(key.into(), address.clone());
            }
            command_env.insert("NO_PROXY".into(), String::new());
            command_env.insert("no_proxy".into(), String::new());
        }
        let env = &command_env;
        let parsed = match parse_exec(&input) {
            Ok(value) => value,
            Err(error) => return ToolOutcome::new(error, false),
        };
        let cwd_input = parsed
            .workdir
            .as_deref()
            .map(Path::new)
            .unwrap_or(default_cwd);
        let cwd = match resolve(cwd_input, default_cwd, root) {
            Ok(path) => path,
            Err(error) => return ToolOutcome::new(error, false),
        };
        if *profile != SandboxProfile::DangerFullAccess && matches!(sandbox_mode, SandboxMode::Bwrap { .. }) {
            if let Some(reason) = probe_error {
                return ToolOutcome::new(format!("sandbox_unavailable: {reason}"), false);
            }
        }
        let (program, mut args): (OsString, Vec<OsString>) = match sandbox_mode {
            SandboxMode::Bwrap { program } if *profile != SandboxProfile::DangerFullAccess => {
                let roots = if *profile == SandboxProfile::WorkspaceWrite { vec![cwd.clone()] } else { Vec::new() };
                let mut args = sandbox::bwrap_args(*profile, network, &cwd, &roots, hidden, proxy_socket_dir.as_deref());
                if let Some(socket) = &proxy_socket {
                    let runner = self.proxy_forwarder.clone();
                    args.extend(["--".into(), runner.into_os_string(), "proxy-forward".into(), socket.as_os_str().into(), "18765".into(), "--".into(), "bash".into(), if parsed.login { "-lc".into() } else { "-c".into() }, parsed.cmd.clone().into()]);
                } else {
                    args.extend(["--".into(), "bash".into(), if parsed.login { "-lc".into() } else { "-c".into() }, parsed.cmd.clone().into()]);
                }
                (program.as_os_str().into(), args)
            }
            _ => (
                "bash".into(),
                vec![
                    if parsed.login { "-lc".into() } else { "-c".into() },
                    parsed.cmd.clone().into(),
                ],
            ),
        };
        let seccomp = if matches!(sandbox_mode, SandboxMode::Bwrap { .. })
            && *profile != SandboxProfile::DangerFullAccess
        {
            match sandbox::seccomp_fd() {
                Ok(fd) => {
                    let seccomp_args = ["--seccomp".into(), fd.as_raw_fd().to_string().into()];
                    let separator = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
                    args.splice(separator..separator, seccomp_args);
                    Some(fd)
                }
                Err(error) => return ToolOutcome::new(error, false),
            }
        } else {
            None
        };
        let cgroup_limiter = CgroupLimiter::current();
        if parsed.tty {
            let pty_system = native_pty_system();
            let pair = match pty_system.openpty(PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            }) {
                Ok(pair) => pair,
                Err(error) => return ToolOutcome::new(format!("failed to open PTY: {error}"), false),
            };
            let limit = cgroup_limiter.create_command(limits).unwrap_or_else(|_| CommandLimit::Rlimit(limits.clone()));
            let mut command = CommandBuilder::new(program.to_string_lossy().as_ref());
            command.args(args.iter().map(|arg| arg.to_string_lossy().into_owned()));
            command.cwd(cwd.to_string_lossy().as_ref());
            command.env_clear();
            for (key, value) in env.iter() {
                command.env(key, value);
            }
            command.env("TERM", "xterm-256color");
            let child = match pair.slave.spawn_command(command) {
                Ok(child) => child,
                Err(error) => return ToolOutcome::new(format!("failed to spawn command: {error}"), false),
            };
            let pid = child.process_id().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::Other, "PTY child has no process id")
            });
            if let Err(error) = pid.and_then(|pid| limit.apply_pty(pid)) {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
                return ToolOutcome::new(format!("failed to apply command limits: {error}"), false);
            }
            drop(seccomp);
            drop(pair.slave);
            let master = pair.master;
            let reader = match master.try_clone_reader() {
                Ok(reader) => reader,
                Err(error) => return ToolOutcome::new(format!("failed to open PTY reader: {error}"), false),
            };
            let writer = match master.take_writer() {
                Ok(writer) => writer,
                Err(error) => return ToolOutcome::new(format!("failed to open PTY writer: {error}"), false),
            };
            let output = Arc::new(Mutex::new(VecDeque::new()));
            let reader_output = Arc::clone(&output);
            let reader = std::thread::spawn(move || {
                let mut reader = reader;
                let mut buffer = [0u8; 8192];
                loop {
                    match reader.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            let mut out = reader_output.lock().unwrap();
                            out.extend(&buffer[..count]);
                            while out.len() > BUFFER_LIMIT {
                                out.pop_front();
                            }
                        }
                    }
                }
            });
            let killer = child.clone_killer();
            let (status_tx, status) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                let mut child = child;
                let result = child.wait().map(|status| status.exit_code() as i32).map_err(|error| error.to_string());
                let _ = status_tx.send(result);
            });
            let mut process = Process::Pty {
                writer,
                _master: master,
                killer,
                status,
                reader: Some(reader),
                _limit: limit,
            };
            let started = Instant::now();
            let status_result = match &mut process {
                Process::Pty { status, .. } => timeout(Duration::from_millis(parsed.yield_ms), status).await,
                _ => unreachable!(),
            };
            match status_result {
                Ok(Ok(Ok(code))) => {
                    if let Process::Pty { reader, .. } = &mut process {
                        if let Some(reader) = reader.take() {
                            let _ = reader.join();
                        }
                    }
                    let text = drain(&output);
                    return format_output(text, started.elapsed(), format!("Process exited with code {code}"), parsed.max_tokens, code == 0);
                }
                Ok(Ok(Err(error))) => return ToolOutcome::new(format!("failed waiting for command: {error}"), false),
                Ok(Err(_)) => return ToolOutcome::new("failed waiting for command", false),
                Err(_) => {
                    let mut state = self.state.lock().await;
                    if state.sessions.len() >= MAX_SESSIONS {
                        let evictable = state.sessions.iter().min_by_key(|(_, session)| session.last_used).map(|(id, _)| *id);
                        if let Some(id) = evictable {
                            if let Some(mut old) = state.sessions.remove(&id) {
                                terminate(&mut old.process).await;
                            }
                        }
                    }
                    let id = state.next_id;
                    state.next_id = state.next_id.wrapping_add(1).max(1);
                    state.sessions.insert(id, Session {
                        process,
                        output: Arc::clone(&output),
                        readers: Vec::new(),
                        last_used: Instant::now(),
                        started,
                    });
                    return format_output(drain(&output), started.elapsed(), format!("Process running with session ID {id}"), parsed.max_tokens, true);
                }
            }
        }
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let limit = cgroup_limiter.create_command(limits).unwrap_or_else(|_| CommandLimit::Rlimit(limits.clone()));
        limit.configure_pipe(cmd.as_std_mut());
        cmd.as_std_mut().process_group(0);
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                return ToolOutcome::new(format!("failed to spawn command: {error}"), false);
            }
        };
        let stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => return ToolOutcome::new("failed to open stdin", false),
        };
        let output = Arc::new(Mutex::new(VecDeque::new()));
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let mut readers = Vec::new();
        if let Some(reader) = stdout {
            readers.push(start_reader(reader, Arc::clone(&output)));
        }
        if let Some(reader) = stderr {
            readers.push(start_reader(reader, Arc::clone(&output)));
        }
        let started = Instant::now();
        let ended = timeout(Duration::from_millis(parsed.yield_ms), child.wait()).await;
        match ended {
            Ok(Ok(status)) => {
                finish_readers(&mut readers).await;
                let text = drain(&output);
                format_output(
                    text,
                    started.elapsed(),
                    format!("Process exited with code {}", status.code().unwrap_or(1)),
                    parsed.max_tokens,
                    status.success(),
                )
            }
            Ok(Err(error)) => {
                ToolOutcome::new(format!("failed waiting for command: {error}"), false)
            }
            Err(_) => {
                let mut state = self.state.lock().await;
                if state.sessions.len() >= MAX_SESSIONS {
                    let evictable = state
                        .sessions
                        .iter()
                        .min_by_key(|(_, s)| s.last_used)
                        .map(|(id, _)| *id);
                    if let Some(id) = evictable {
                        if let Some(mut old) = state.sessions.remove(&id) {
                            terminate(&mut old.process).await;
                        }
                    }
                }
                let id = state.next_id;
                state.next_id = state.next_id.wrapping_add(1).max(1);
                state.sessions.insert(
                    id,
                    Session {
                        process: Process::Pipe { child, stdin, _limit: limit },
                        output: Arc::clone(&output),
                        readers,
                        last_used: Instant::now(),
                        started,
                    },
                );
                format_output(
                    drain(&output),
                    started.elapsed(),
                    format!("Process running with session ID {id}"),
                    parsed.max_tokens,
                    true,
                )
            }
        }
    }

    pub async fn write_stdin(
        &self,
        input: Value,
        _root: &Path,
        _default_cwd: &Path,
    ) -> ToolOutcome {
        let parsed = match parse_stdin(&input) {
            Ok(value) => value,
            Err(error) => return ToolOutcome::new(error, false),
        };
        let mut state = self.state.lock().await;
        reap_idle_locked(&mut state, self.idle_timeout).await;
        let session = match state.sessions.get_mut(&parsed.id) {
            Some(session) => session,
            None => return ToolOutcome::new("session not found", false),
        };
        session.last_used = Instant::now();
        if !parsed.chars.is_empty() {
            let write_result = match &mut session.process {
                Process::Pipe { stdin, .. } => stdin.write_all(parsed.chars.as_bytes()).await.map_err(|error| error.to_string()),
                Process::Pty { writer, .. } => writer.write_all(parsed.chars.as_bytes()).map_err(|error| error.to_string()),
            };
            if let Err(error) = write_result {
                return ToolOutcome::new(format!("stdin write failed: {error}"), false);
            }
        }
        let wait = if parsed.chars.is_empty() {
            parsed.yield_ms.max(5000)
        } else {
            parsed.yield_ms
        };
        let status = match &mut session.process {
            Process::Pipe { child, .. } => {
                match timeout(Duration::from_millis(wait), child.wait()).await {
                    Ok(Ok(status)) => Some(Ok((status.code().unwrap_or(1), status.success()))),
                    Ok(Err(error)) => Some(Err(error.to_string())),
                    Err(_) => None,
                }
            }
            Process::Pty { status, .. } => {
                match timeout(Duration::from_millis(wait), status).await {
                    Ok(Ok(Ok(code))) => Some(Ok((code, code == 0))),
                    Ok(Ok(Err(error))) => Some(Err(error)),
                    Ok(Err(_)) => Some(Err("process status channel closed".into())),
                    Err(_) => None,
                }
            }
        };
        let (text, elapsed, message, success, remove) = match status {
            Some(Ok((code, success))) => {
                finish_readers(&mut session.readers).await;
                if let Process::Pty { reader, .. } = &mut session.process {
                    if let Some(reader) = reader.take() {
                        let _ = reader.join();
                    }
                }
                (
                    drain(&session.output),
                    session.started.elapsed(),
                    format!("Process exited with code {code}"),
                    success,
                    true,
                )
            }
            Some(Err(error)) => return ToolOutcome::new(format!("failed waiting for command: {error}"), false),
            None => (
                drain(&session.output),
                session.started.elapsed(),
                format!("Process running with session ID {}", parsed.id),
                true,
                false,
            ),
        };
        if remove {
            state.sessions.remove(&parsed.id);
        }
        format_output(text, elapsed, message, parsed.max_tokens, success)
    }

    pub async fn kill_all(&self) {
        let mut state = self.state.lock().await;
        for session in state.sessions.values_mut() {
            terminate(&mut session.process).await;
        }
        state.sessions.clear();
    }
}

struct ExecArgs {
    cmd: String,
    workdir: Option<String>,
    tty: bool,
    yield_ms: u64,
    max_tokens: usize,
    login: bool,
}
fn parse_exec(v: &Value) -> Result<ExecArgs, String> {
    let object = v.as_object().ok_or("input must be an object")?;
    reject_unknown(
        object,
        &[
            "cmd",
            "workdir",
            "tty",
            "yield_time_ms",
            "max_output_tokens",
            "login",
        ],
    )?;
    let cmd = object
        .get("cmd")
        .and_then(Value::as_str)
        .ok_or("cmd is required and must be a string")?
        .to_owned();
    Ok(ExecArgs {
        cmd,
        workdir: object
            .get("workdir")
            .and_then(Value::as_str)
            .map(str::to_owned),
        tty: bool_field(object, "tty", false)?,
        yield_ms: integer_field(object, "yield_time_ms", 10000)?.clamp(250, 30000),
        max_tokens: integer_field(object, "max_output_tokens", 10000)?.max(1) as usize,
        login: bool_field(object, "login", true)?,
    })
}
struct StdinArgs {
    id: u64,
    chars: String,
    yield_ms: u64,
    max_tokens: usize,
}
fn parse_stdin(v: &Value) -> Result<StdinArgs, String> {
    let object = v.as_object().ok_or("input must be an object")?;
    reject_unknown(
        object,
        &["session_id", "chars", "yield_time_ms", "max_output_tokens"],
    )?;
    Ok(StdinArgs {
        id: object
            .get("session_id")
            .and_then(Value::as_u64)
            .ok_or("session_id is required and must be an integer")?,
        chars: object
            .get("chars")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        yield_ms: integer_field(object, "yield_time_ms", 10000)?.clamp(250, 30000),
        max_tokens: integer_field(object, "max_output_tokens", 10000)?.max(1) as usize,
    })
}
fn reject_unknown(object: &serde_json::Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        Err(format!("unknown field: {key}"))
    } else {
        Ok(())
    }
}
fn bool_field(
    object: &serde_json::Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, String> {
    match object.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_bool()
            .ok_or_else(|| format!("{key} must be a boolean")),
    }
}
fn integer_field(
    object: &serde_json::Map<String, Value>,
    key: &str,
    default: u64,
) -> Result<u64, String> {
    match object.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("{key} must be a nonnegative integer")),
    }
}
fn resolve(path: &Path, cwd: &Path, root: &Path) -> Result<std::path::PathBuf, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("workspace unavailable: {e}"))?;
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let path = path
        .canonicalize()
        .map_err(|e| format!("path unavailable: {e}"))?;
    if !path.starts_with(root) {
        return Err("path outside workspace".into());
    }
    Ok(path)
}
fn start_reader<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    output: Arc<Mutex<VecDeque<u8>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut out = output.lock().unwrap();
                    out.extend(&buf[..n]);
                    while out.len() > BUFFER_LIMIT {
                        out.pop_front();
                    }
                }
            }
        }
    })
}
/// Output still in the pipes after exit is collected for up to 2 s.
async fn finish_readers(readers: &mut Vec<tokio::task::JoinHandle<()>>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    for reader in readers.drain(..) {
        let _ = tokio::time::timeout_at(deadline, reader).await;
    }
}
fn drain(output: &Arc<Mutex<VecDeque<u8>>>) -> String {
    String::from_utf8_lossy(&output.lock().unwrap().drain(..).collect::<Vec<_>>()).into_owned()
}
fn format_output(
    output: String,
    elapsed: Duration,
    status: String,
    cap: usize,
    success: bool,
) -> ToolOutcome {
    let bytes = output.as_bytes();
    let total_tokens = bytes.len() / 4;
    let (output, truncated) = if total_tokens > cap {
        let head = (cap / 2) * 4;
        let tail = (cap - cap / 2) * 4;
        let marker = format!("…{} tokens truncated…", total_tokens - cap);
        let mut s = String::from_utf8_lossy(&bytes[..head.min(bytes.len())]).into_owned();
        s.push_str(&marker);
        if tail > 0 {
            s.push_str(&String::from_utf8_lossy(
                &bytes[bytes.len().saturating_sub(tail)..],
            ));
        }
        (s, true)
    } else {
        (output, false)
    };
    let chunk = format!("{:04x}", (elapsed.as_nanos() as u16));
    let mut text = format!(
        "Chunk ID: {chunk}\nWall time: {:.4} seconds\n{status}\n",
        elapsed.as_secs_f64()
    );
    if truncated {
        text.push_str(&format!("Original token count: {total_tokens}\n"));
    }
    text.push_str("Output:\n");
    text.push_str(&output);
    ToolOutcome::new(text, success)
}
async fn reap_idle(state: &Arc<tokio::sync::Mutex<State>>, idle: Duration) {
    let mut state = state.lock().await;
    reap_idle_locked(&mut state, idle).await;
}

async fn reap_idle_locked(state: &mut State, idle: Duration) {
    let expired: Vec<u64> = state
        .sessions
        .iter()
        .filter(|(_, session)| session.last_used.elapsed() >= idle)
        .map(|(id, _)| *id)
        .collect();
    for id in expired {
        if let Some(mut session) = state.sessions.remove(&id) {
            terminate(&mut session.process).await;
        }
    }
}

async fn terminate(process: &mut Process) {
    match process {
        Process::Pipe { child, .. } => {
            #[cfg(unix)]
            {
                if let Some(pid) = child.id() {
                    let _ = std::process::Command::new("kill")
                        .args(["-TERM", &format!("-{pid}")])
                        .status();
                }
            }
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            if child.try_wait().ok().flatten().is_none() {
                #[cfg(unix)]
                {
                    if let Some(pid) = child.id() {
                        let _ = std::process::Command::new("kill")
                            .args(["-KILL", &format!("-{pid}")])
                            .status();
                    }
                }
                let _ = child.wait().await;
            }
        }
        Process::Pty { killer, .. } => {
            let _ = killer.kill();
        }
    }
}
