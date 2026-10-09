use std::collections::{HashMap, HashSet};
use std::io;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStderr, Command};
use tokio::time::Instant;

use super::acp::{AcpLaunchProfile, AcpProcess};
use super::opencode::{OpenCodeClient, OpenCodeSession};

use agent_runner_protocol::{FrameId, HarnessSessionId, RunnerBody};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, Mutex};

use super::approval_mcp::ApprovalServer;
use super::claude::{ClaudeProcess, ClaudeTurn};
use super::codex::{CodexProcess, CodexTurn};
use crate::server::{send, Outbound};

#[derive(Debug, Clone)]
pub struct HarnessPrograms {
    pub claude: String,
    pub codex: String,
    pub opencode: String,
    pub acp: String,
}

impl HarnessPrograms {
    pub fn acp_profile(&self, harness: &str) -> Option<AcpLaunchProfile> {
        match harness {
            "gemini" => Some(AcpLaunchProfile::Gemini),
            "hermes" => Some(AcpLaunchProfile::Hermes),
            "acp" => Some(AcpLaunchProfile::Configured(self.acp.clone())),
            _ => None,
        }
    }
}

impl Default for HarnessPrograms {
    fn default() -> Self {
        Self {
            claude: "claude".to_owned(),
            codex: "codex".to_owned(),
            opencode: "opencode".to_owned(),
            acp: "gemini --acp".to_owned(),
        }
    }
}

type Sink = mpsc::Sender<Outbound>;
type SessionMap = Arc<Mutex<HashMap<HarnessSessionId, mpsc::Sender<SessionControl>>>>;

enum SessionControl {
    Stop,
    Answer {
        request_id: String,
        answer: Value,
        reply_to: FrameId,
    },
}

#[derive(Clone, Default)]
pub struct HarnessSessions {
    sessions: SessionMap,
    /// Approve-for-session grants by Claude session id, kept for the
    /// runner's lifetime so resumed turns inherit them.
    claude_grants: Arc<StdMutex<HashMap<String, Grants>>>,
}

type Grants = Arc<StdMutex<HashSet<String>>>;

#[derive(Deserialize)]
struct ClaudePayload {
    turn_id: String,
    session_id: String,
    first_turn: bool,
    permission_mode: String,
    model: Option<String>,
    append_system_prompt: Option<String>,
    mcp_config: Option<String>,
    /// Route permission prompts to the thread through the runner's
    /// approval MCP server.
    #[serde(default)]
    approvals: bool,
    cwd: Option<String>,
    text: String,
    #[serde(default)]
    images: Vec<String>,
}

#[derive(Deserialize)]
struct CodexPayload {
    turn_id: String,
    thread_id: String,
    cwd: String,
    text: String,
    model: Option<String>,
    approval_policy: Value,
    sandbox: Value,
    #[serde(default)]
    images: Vec<String>,
}

#[derive(Deserialize)]
struct OpenCodePayload {
    turn_id: String,
    cwd: String,
    text: String,
    session_id: Option<String>,
    model: Option<Value>,
    base_url: Option<String>,
    password: Option<String>,
    /// OpenCode `permission` config for a runner-spawned server.
    permission: Option<Value>,
    #[serde(default)]
    images: Vec<String>,
}

#[derive(Deserialize)]
struct AcpPayload {
    turn_id: String,
    cwd: String,
    text: String,
    session_id: Option<String>,
}

enum Process {
    Claude(ClaudeProcess, String),
    Codex(CodexProcess),
    Acp(AcpProcess),
    OpenCode {
        server: Option<OpenCodeServer>,
        session: OpenCodeSession,
        completed: bool,
    },
}

struct OpenCodeServer {
    child: Child,
    stderr: Arc<StdMutex<Vec<u8>>>,
}

impl OpenCodeServer {
    fn stderr_tail(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    async fn shutdown(&mut self) {
        if let Some(pid) = self.child.id() {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .await;
        }
        if tokio::time::timeout(Duration::from_secs(5), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.kill().await;
        }
    }

    async fn wait(&mut self) -> io::Result<Option<i32>> {
        self.child.wait().await.map(|status| status.code())
    }
}

enum PayloadError {
    Invalid(String),
    Spawn(io::Error),
}

impl HarnessSessions {
    pub(crate) async fn start(
        &self,
        id: HarnessSessionId,
        harness: String,
        payload: Value,
        programs: &HarnessPrograms,
        sink: Sink,
        reply_to: FrameId,
    ) {
        let (control_tx, control_rx) = mpsc::channel(8);
        {
            let mut sessions = self.sessions.lock().await;
            if sessions.contains_key(&id) {
                error(
                    &sink,
                    Some(reply_to),
                    "harness_exists",
                    "harness session already exists",
                )
                .await;
                return;
            }
            sessions.insert(id.clone(), control_tx);
        }

        if harness == "opencode" {
            let payload = match serde_json::from_value::<OpenCodePayload>(payload) {
                Ok(payload) => payload,
                Err(err) => {
                    self.remove(&id).await;
                    error(&sink, Some(reply_to), "invalid_payload", &err.to_string()).await;
                    return;
                }
            };
            tokio::spawn(run_opencode_start(
                id,
                payload,
                programs.opencode.clone(),
                control_rx,
                self.sessions.clone(),
                sink,
                reply_to,
            ));
            return;
        }

        let mut approvals = None;
        let process = match harness.as_str() {
            "claude" => match serde_json::from_value::<ClaudePayload>(payload) {
                Ok(payload) => {
                    async {
                        let session_id = payload.session_id.clone();
                        if payload.approvals {
                            if payload.mcp_config.is_some() {
                                return Err(PayloadError::Invalid(
                                    "mcp_config cannot be combined with approvals".into(),
                                ));
                            }
                            approvals =
                                Some(ApprovalServer::start().await.map_err(PayloadError::Spawn)?);
                        }
                        let mcp_config = approvals
                            .as_ref()
                            .map(|server| server.mcp_config().to_owned())
                            .or(payload.mcp_config);
                        ClaudeProcess::spawn(
                            &programs.claude,
                            ClaudeTurn {
                                turn_id: payload.turn_id,
                                session_id: session_id.clone(),
                                first_turn: payload.first_turn,
                                permission_mode: payload.permission_mode,
                                model: payload.model,
                                append_system_prompt: payload.append_system_prompt,
                                mcp_config,
                                cwd: payload.cwd,
                                images: payload.images,
                            },
                            &payload.text,
                        )
                        .await
                        .map(|process| Process::Claude(process, session_id))
                        .map_err(PayloadError::Spawn)
                    }
                    .await
                }
                Err(err) => Err(PayloadError::Invalid(err.to_string())),
            },
            "acp" | "gemini" | "hermes" => match serde_json::from_value::<AcpPayload>(payload) {
                Ok(payload) => {
                    let profile = programs.acp_profile(&harness).unwrap();
                    let program = profile.command();
                    AcpProcess::spawn_session(
                        program,
                        payload.turn_id,
                        payload.cwd,
                        payload.text,
                        payload.session_id,
                    )
                        .await
                        .map(Process::Acp)
                        .map_err(PayloadError::Spawn)
                }
                Err(err) => Err(PayloadError::Invalid(err.to_string())),
            },
            "codex" => match serde_json::from_value::<CodexPayload>(payload) {
                Ok(payload) => CodexProcess::spawn(
                    &programs.codex,
                    Vec::new(),
                    CodexTurn {
                        turn_id: payload.turn_id,
                        thread_id: payload.thread_id,
                        cwd: payload.cwd,
                        text: payload.text,
                        model: payload.model,
                        approval_policy: payload.approval_policy,
                        sandbox: payload.sandbox,
                        images: payload.images,
                    },
                )
                .await
                .map(Process::Codex)
                .map_err(PayloadError::Spawn),
                Err(err) => Err(PayloadError::Invalid(err.to_string())),
            },
            _ => {
                self.remove(&id).await;
                error(
                    &sink,
                    Some(reply_to),
                    "harness_unavailable",
                    "unknown harness",
                )
                .await;
                return;
            }
        };

        let process = match process {
            Ok(process) => process,
            Err(PayloadError::Invalid(message)) => {
                self.remove(&id).await;
                error(&sink, Some(reply_to), "invalid_payload", &message).await;
                return;
            }
            Err(PayloadError::Spawn(err)) => {
                self.remove(&id).await;
                error(
                    &sink,
                    Some(reply_to),
                    "harness_unavailable",
                    &err.to_string(),
                )
                .await;
                return;
            }
        };
        let sessions = self.sessions.clone();
        let approvals = approvals.map(|server| ClaudeApprovals {
            server,
            pending: HashMap::new(),
            granted: match &process {
                Process::Claude(_, session_id) => self
                    .claude_grants
                    .lock()
                    .unwrap()
                    .entry(session_id.clone())
                    .or_default()
                    .clone(),
                _ => Grants::default(),
            },
            next: 0,
        });
        tokio::spawn(run_session(
            id, process, approvals, control_rx, sessions, sink, reply_to,
        ));
    }

    pub(crate) async fn input(
        &self,
        id: &HarnessSessionId,
        _input: Value,
        sink: &Sink,
        reply_to: FrameId,
    ) {
        self.unsupported(id, sink, reply_to, "harness_input_unsupported")
            .await;
    }

    /// Forwards an approval decision to a harness that holds its request
    /// open: Codex server requests, OpenCode permissions and Claude
    /// permission prompts.
    pub(crate) async fn answer(
        &self,
        id: &HarnessSessionId,
        request_id: String,
        answer: Value,
        sink: &Sink,
        reply_to: FrameId,
    ) {
        let sender = self.sessions.lock().await.get(id).cloned();
        match sender {
            Some(sender)
                if sender
                    .send(SessionControl::Answer {
                        request_id,
                        answer,
                        reply_to,
                    })
                    .await
                    .is_ok() => {}
            _ => {
                error(
                    sink,
                    Some(reply_to),
                    "harness_not_found",
                    "harness session not found",
                )
                .await;
            }
        }
    }

    pub(crate) async fn stop(&self, id: &HarnessSessionId, sink: &Sink, reply_to: FrameId) {
        let sender = self.sessions.lock().await.remove(id);
        match sender {
            Some(sender) => {
                let _ = sender.send(SessionControl::Stop).await;
            }
            None => {
                error(
                    sink,
                    Some(reply_to),
                    "harness_not_found",
                    "harness session not found",
                )
                .await
            }
        }
    }

    pub async fn stop_all(&self) {
        let senders = {
            let mut sessions = self.sessions.lock().await;
            sessions
                .drain()
                .map(|(_, sender)| sender)
                .collect::<Vec<_>>()
        };
        for sender in senders {
            let _ = sender.send(SessionControl::Stop).await;
        }
    }

    async fn unsupported(&self, id: &HarnessSessionId, sink: &Sink, reply_to: FrameId, code: &str) {
        if self.sessions.lock().await.contains_key(id) {
            error(
                sink,
                Some(reply_to),
                code,
                "harness operation is unsupported",
            )
            .await;
        } else {
            error(
                sink,
                Some(reply_to),
                "harness_not_found",
                "harness session not found",
            )
            .await;
        }
    }

    async fn remove(&self, id: &HarnessSessionId) {
        self.sessions.lock().await.remove(id);
    }
}

async fn run_opencode_start(
    id: HarnessSessionId,
    payload: OpenCodePayload,
    program: String,
    control: mpsc::Receiver<SessionControl>,
    sessions: SessionMap,
    sink: Sink,
    reply_to: FrameId,
) {
    let (client, mut server) = if let Some(base) = payload.base_url.clone() {
        (OpenCodeClient::new(base, payload.password.clone()), None)
    } else {
        let port = match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => listener.local_addr().map(|addr| addr.port()).unwrap_or(0),
            Err(err) => {
                send_start_error(
                    &id,
                    &sessions,
                    &sink,
                    reply_to,
                    "harness_unavailable",
                    &err.to_string(),
                )
                .await;
                return;
            }
        };
        let mut random = [0u8; 32];
        let password_result = std::fs::File::open("/dev/urandom").and_then(|mut file| {
            use std::io::Read;
            file.read_exact(&mut random)
        });
        if let Err(err) = password_result {
            send_start_error(
                &id,
                &sessions,
                &sink,
                reply_to,
                "harness_unavailable",
                &err.to_string(),
            )
            .await;
            return;
        }
        let password = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let mut command = Command::new(&program);
        if let Some(permission) = &payload.permission {
            command.env(
                "OPENCODE_CONFIG_CONTENT",
                serde_json::json!({"permission":permission}).to_string(),
            );
        }
        let mut child = match command
            .args([
                "serve",
                "--hostname",
                "127.0.0.1",
                "--port",
                &port.to_string(),
            ])
            .env("OPENCODE_SERVER_PASSWORD", &password)
            .current_dir(&payload.cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                send_start_error(
                    &id,
                    &sessions,
                    &sink,
                    reply_to,
                    "harness_unavailable",
                    &err.to_string(),
                )
                .await;
                return;
            }
        };
        let stderr = Arc::new(StdMutex::new(Vec::new()));
        let mut stderr_drain = child
            .stderr
            .take()
            .map(|stream| tokio::spawn(drain_stderr(stream, stderr.clone())));
        // stdout must be drained as well, otherwise the server can block on a full pipe.
        if let Some(mut stream) = child.stdout.take() {
            tokio::spawn(async move {
                let mut buffer = [0u8; 8192];
                while stream.read(&mut buffer).await.unwrap_or(0) != 0 {}
            });
        }
        let mut server = OpenCodeServer { child, stderr };
        let base = format!("http://127.0.0.1:{port}");
        let client = OpenCodeClient::new(base.clone(), Some(password));
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = server.child.try_wait().ok().flatten() {
                if let Some(drain) = stderr_drain.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(1), drain).await;
                }
                let message = format!(
                    "OpenCode server exited with {}: {}",
                    status,
                    server.stderr_tail()
                );
                send_start_error(
                    &id,
                    &sessions,
                    &sink,
                    reply_to,
                    "harness_unavailable",
                    &message,
                )
                .await;
                return;
            }
            if client.health().await.is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                let message = format!(
                    "OpenCode server did not become healthy: {}",
                    server.stderr_tail()
                );
                send_start_error(
                    &id,
                    &sessions,
                    &sink,
                    reply_to,
                    "harness_unavailable",
                    &message,
                )
                .await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        (client, Some(server))
    };

    let session_id = match payload.session_id {
        Some(session_id) => session_id,
        None => match client.create_session(&payload.turn_id).await {
            Ok(session_id) if !session_id.is_empty() => session_id,
            Ok(_) => {
                if let Some(server) = &mut server {
                    server.shutdown().await;
                }
                send_start_error(
                    &id,
                    &sessions,
                    &sink,
                    reply_to,
                    "harness_unavailable",
                    "OpenCode returned an empty session id",
                )
                .await;
                return;
            }
            Err(err) => {
                if let Some(server) = &mut server {
                    server.shutdown().await;
                }
                send_start_error(
                    &id,
                    &sessions,
                    &sink,
                    reply_to,
                    "harness_unavailable",
                    &err.to_string(),
                )
                .await;
                return;
            }
        },
    };
    let session = match OpenCodeSession::start(
        client,
        &session_id,
        &payload.turn_id,
        &payload.text,
        payload.images,
        payload.model,
    )
    .await
    {
        Ok(session) => session,
        Err(err) => {
            if let Some(server) = &mut server {
                server.shutdown().await;
            }
            send_start_error(
                &id,
                &sessions,
                &sink,
                reply_to,
                "harness_unavailable",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    let first = super::NormalizedEvent::new(
        json!({"type":"harness_session","session":session_id}),
        json!({"session":session_id}),
        None,
    );
    let process = Process::OpenCode {
        server,
        session,
        completed: false,
    };
    let _ = send(&sink, Some(reply_to), RunnerBody::HarnessEvent {
        harness_session_id: id.clone(),
        envelope: serde_json::json!({"body":first.body,"provider_ids":first.provider_ids,"raw":first.raw}),
    }).await;
    run_session(id, process, None, control, sessions, sink, reply_to).await;
}

async fn drain_stderr(mut stderr: ChildStderr, tail: Arc<StdMutex<Vec<u8>>>) {
    let mut buffer = [0u8; 8192];
    loop {
        match stderr.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                let mut tail = tail.lock().unwrap();
                tail.extend_from_slice(&buffer[..count]);
                if tail.len() > 256 * 1024 {
                    let excess = tail.len() - 256 * 1024;
                    tail.drain(..excess);
                }
            }
        }
    }
}

async fn send_start_error(
    id: &HarnessSessionId,
    sessions: &SessionMap,
    sink: &Sink,
    reply_to: FrameId,
    code: &str,
    message: &str,
) {
    error(sink, Some(reply_to), code, message).await;
    sessions.lock().await.remove(id);
}

async fn run_session(
    id: HarnessSessionId,
    mut process: Process,
    mut approvals: Option<ClaudeApprovals>,
    mut control: mpsc::Receiver<SessionControl>,
    sessions: SessionMap,
    sink: Sink,
    reply_to: FrameId,
) {
    // Claude only creates its session once it starts the turn; a process that
    // fails before then leaves nothing to resume.
    let mut pending_session = match &process {
        Process::Claude(_, session_id) => Some(session_id.clone()),
        _ => None,
    };
    loop {
        tokio::select! {
            event = recv(&mut process) => match event {
                Some(event) => {
                    let completed = event.body["type"] == "turn_completed";
                    if let Some(session_id) = pending_session.take_if(|_| !completed) {
                        let _ = send(
                            &sink,
                            Some(reply_to),
                            RunnerBody::HarnessEvent {
                                harness_session_id: id.clone(),
                                envelope: serde_json::json!({"body":{"type":"harness_session","session":session_id},"provider_ids":{"session":session_id},"raw":null}),
                            },
                        ).await;
                    }
                    let envelope = serde_json::json!({"body":event.body,"provider_ids":event.provider_ids,"raw":event.raw});
                    if send(&sink, Some(reply_to), RunnerBody::HarnessEvent { harness_session_id: id.clone(), envelope }).await.is_err() {
                        shutdown(&mut process).await;
                        break;
                    }
                    if completed && matches!(process, Process::OpenCode { .. }) {
                        shutdown(&mut process).await;
                        break;
                    }
                }
                None => break,
            },
            body = next_permission(&mut approvals) => {
                let envelope = serde_json::json!({"body":body,"provider_ids":{},"raw":null});
                if send(&sink, Some(reply_to), RunnerBody::HarnessEvent { harness_session_id: id.clone(), envelope }).await.is_err() {
                    shutdown(&mut process).await;
                    break;
                }
            }
            command = control.recv() => match command {
                Some(SessionControl::Answer { request_id, answer, reply_to }) => {
                    if let Process::Codex(process) = &process {
                        let _ = process.answer(request_id, answer).await;
                    } else if let Process::Acp(process) = &process {
                        let _ = process.answer(request_id, answer).await;
                    } else if let Process::OpenCode { session, .. } = &process {
                        let _ = session.answer(&request_id, &answer).await;
                    } else if let Some(approvals) = &mut approvals {
                        match approvals.pending.remove(&request_id) {
                            Some((grant, input, reply)) => {
                                if answer["decision"] == "acceptForSession" {
                                    approvals.granted.lock().unwrap().insert(grant);
                                }
                                let _ = reply.send(permission_result(&answer, input));
                            }
                            None => {
                                error(
                                    &sink,
                                    Some(reply_to),
                                    "harness_request_not_found",
                                    "approval request not found",
                                )
                                .await;
                            }
                        }
                    } else {
                        error(
                            &sink,
                            Some(reply_to),
                            "harness_answer_unsupported",
                            "harness operation is unsupported",
                        )
                        .await;
                    }
                }
                Some(SessionControl::Stop) => {
                    interrupt(&mut process).await;
                    shutdown(&mut process).await;
                    break;
                }
                None => break,
            }
        }
    }
    let code = wait(&mut process).await;
    if let Process::Acp(process) = &process {
        if code.unwrap_or_default() != 0 {
            let stderr = process.stderr_tail();
            if !stderr.trim().is_empty() {
                eprintln!("ACP agent exited with {code:?}: {stderr}");
            }
        }
    }
    let _ = send(
        &sink,
        Some(reply_to),
        RunnerBody::HarnessEvent {
            harness_session_id: id.clone(),
            envelope: serde_json::json!({"exited":code}),
        },
    )
    .await;
    sessions.lock().await.remove(&id);
    control.close();
    while let Some(command) = control.recv().await {
        if let SessionControl::Answer { reply_to, .. } = command {
            error(
                &sink,
                Some(reply_to),
                "harness_not_found",
                "harness session not found",
            )
            .await;
        }
    }
}

/// Permission prompts of a Claude session waiting for the user's answer,
/// keyed by request id with their session grant.
struct ClaudeApprovals {
    server: ApprovalServer,
    pending: HashMap<String, (String, Value, oneshot::Sender<Value>)>,
    /// Grants approved for the session; matching prompts are allowed
    /// without asking.
    granted: Grants,
    next: u64,
}

/// Waits for Claude's next permission prompt, holds it until answered and
/// returns its `approval_requested` body.
async fn next_permission(approvals: &mut Option<ClaudeApprovals>) -> Value {
    let Some(approvals) = approvals else {
        return std::future::pending().await;
    };
    loop {
        let Some(request) = approvals.server.next().await else {
            return std::future::pending().await;
        };
        let grant = session_grant(&request.tool_name, &request.input);
        if approvals.granted.lock().unwrap().contains(&grant) {
            let _ = request
                .reply
                .send(json!({"behavior":"allow","updatedInput":request.input}));
            continue;
        }
        approvals.next += 1;
        let request_id = format!("permission-{}", approvals.next);
        let body = permission_approval(&request_id, &request.tool_name, &request.input);
        approvals
            .pending
            .insert(request_id, (grant, request.input, request.reply));
        return body;
    }
}

/// What "approve for session" covers: one Bash command, or every call of
/// any other tool.
fn session_grant(tool: &str, input: &Value) -> String {
    match tool {
        "Bash" => format!("Bash\n{}", input["command"].as_str().unwrap_or_default()),
        _ => tool.to_owned(),
    }
}

/// Bash prompts become exec approvals and file edits patch approvals; any
/// other tool is a `tool` approval naming its MCP server, or `claude` for
/// built-in tools.
fn permission_approval(request_id: &str, tool: &str, input: &Value) -> Value {
    let text = |key: &str| input[key].as_str().unwrap_or_default();
    let lines = |prefix: &str, text: &str| {
        text.lines()
            .map(|line| format!("{prefix}{line}\n"))
            .collect::<String>()
    };
    let change = |path: &str, kind: &str, diff: String| json!({"path":path,"kind":{"type":kind},"unified_diff":diff});
    let changes = match tool {
        "Bash" => {
            return json!({
                "type":"approval_requested",
                "kind":"exec",
                "request_id":request_id,
                "params":{"command":text("command"),"reason":input.get("description")},
            });
        }
        "Edit" => vec![change(
            text("file_path"),
            "update",
            lines("-", text("old_string")) + &lines("+", text("new_string")),
        )],
        "MultiEdit" => vec![change(
            text("file_path"),
            "update",
            input["edits"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|edit| {
                    lines("-", edit["old_string"].as_str().unwrap_or_default())
                        + &lines("+", edit["new_string"].as_str().unwrap_or_default())
                })
                .collect(),
        )],
        "Write" => {
            let path = text("file_path");
            let kind = if std::path::Path::new(path).exists() {
                "update"
            } else {
                "add"
            };
            vec![change(path, kind, lines("+", text("content")))]
        }
        "NotebookEdit" => vec![change(
            text("notebook_path"),
            "update",
            lines("+", text("new_source")),
        )],
        _ => {
            let (server, name) = tool
                .strip_prefix("mcp__")
                .and_then(|rest| rest.split_once("__"))
                .unwrap_or(("claude", tool));
            return json!({
                "type":"approval_requested",
                "kind":"tool",
                "request_id":request_id,
                "params":{"server":server,"tool":name,"input":input},
            });
        }
    };
    json!({
        "type":"approval_requested",
        "kind":"patch",
        "request_id":request_id,
        "params":{},
        "changes":changes,
    })
}

/// Claude's permission result for the user's decision.
fn permission_result(answer: &Value, input: Value) -> Value {
    match answer["decision"].as_str() {
        Some("accept" | "acceptForSession") => json!({"behavior":"allow","updatedInput":input}),
        Some("cancel") => {
            json!({"behavior":"deny","message":"The user stopped the turn","interrupt":true})
        }
        _ => json!({"behavior":"deny","message":"The user denied this tool call"}),
    }
}

async fn recv(process: &mut Process) -> Option<super::NormalizedEvent> {
    match process {
        Process::Claude(process, _) => process.recv().await,
        Process::Codex(process) => process.recv().await,
        Process::Acp(process) => process.recv().await,
        Process::OpenCode { session, .. } => session.recv().await,
    }
}

async fn interrupt(process: &mut Process) {
    match process {
        Process::Claude(process, _) => {
            let _ = process.interrupt().await;
        }
        Process::Codex(process) => {
            let _ = process.interrupt().await;
        }
        Process::Acp(process) => {
            let _ = process.interrupt().await;
        }
        Process::OpenCode { session, .. } => {
            let _ = session.interrupt().await;
        }
    }
}

async fn shutdown(process: &mut Process) {
    match process {
        Process::Claude(process, _) => {
            let _ = process.shutdown().await;
        }
        Process::Codex(process) => {
            let _ = process.shutdown().await;
        }
        Process::Acp(process) => {
            let _ = process.shutdown().await;
        }
        Process::OpenCode {
            server, completed, ..
        } => {
            *completed = true;
            if let Some(server) = server {
                server.shutdown().await;
            }
        }
    }
}

async fn wait(process: &mut Process) -> Option<i32> {
    match process {
        Process::Claude(process, _) => process.wait().await.ok().flatten(),
        Process::Codex(process) => process.wait().await.ok().flatten(),
        Process::Acp(process) => process.wait().await.ok().flatten(),
        Process::OpenCode {
            server: Some(server),
            ..
        } => server.wait().await.ok().flatten(),
        Process::OpenCode { server: None, .. } => None,
    }
}

async fn error(sink: &Sink, reply_to: Option<FrameId>, code: &str, message: &str) {
    let _ = send(
        sink,
        reply_to,
        RunnerBody::Error {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    )
    .await;
}
