use std::collections::HashMap;
use std::io;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;

pub use super::NormalizedEvent;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcpLaunchProfile {
    Gemini,
    Hermes,
    Configured(String),
}

impl AcpLaunchProfile {
    pub fn command(&self) -> &str {
        match self {
            Self::Gemini => "gemini --acp",
            Self::Hermes => "hermes acp",
            Self::Configured(command) => command,
        }
    }
}

pub fn initialize_request() -> Value {
    json!({"id":1,"method":"initialize","params":{"protocolVersion":1,"clientInfo":{"name":"chatbot-rust","version":env!("CARGO_PKG_VERSION")},"clientCapabilities":{"fs":{"readTextFile":false,"writeTextFile":false},"terminal":false}}})
}
pub fn session_new_request(cwd: &str) -> Value {
    json!({"id":2,"method":"session/new","params":{"cwd":cwd,"mcpServers":[]}})
}
pub fn session_load_request(session_id: &str, cwd: &str) -> Value {
    json!({"id":2,"method":"session/load","params":{"sessionId":session_id,"cwd":cwd,"mcpServers":[]}})
}
pub fn session_prompt_request(session_id: &str, text: &str) -> Value {
    json!({"id":3,"method":"session/prompt","params":{"sessionId":session_id,"prompt":[{"type":"text","text":text}]}})
}
pub fn session_cancel_request(session_id: &str) -> Value {
    json!({"method":"session/cancel","params":{"sessionId":session_id}})
}
pub fn permission_response(option_id: Option<&str>) -> Value {
    match option_id {
        Some(option_id) => json!({"outcome":{"outcome":"selected","optionId":option_id}}),
        None => json!({"outcome":{"outcome":"cancelled"}}),
    }
}

pub struct AcpMapper {
    turn_id: String,
    session_id: String,
    text: String,
    next: u64,
    ids: HashMap<String, String>,
    message_id: Option<String>,
    completed: bool,
}
impl AcpMapper {
    pub fn new(turn_id: impl Into<String>) -> Self {
        Self {
            turn_id: turn_id.into(),
            session_id: String::new(),
            text: String::new(),
            next: 0,
            ids: HashMap::new(),
            message_id: None,
            completed: false,
        }
    }
    fn event(&self, body: Value, ids: Value, raw: &Value) -> NormalizedEvent {
        NormalizedEvent::new(body, ids, Some(raw.clone()))
    }
    fn item_id(&mut self, key: &str) -> String {
        if let Some(id) = self.ids.get(key) {
            return id.clone();
        }
        self.next += 1;
        let id = format!("{}:{}", self.turn_id, self.next);
        self.ids.insert(key.into(), id.clone());
        id
    }
    pub fn map(&mut self, msg: &Value) -> Vec<NormalizedEvent> {
        let method = msg["method"].as_str().unwrap_or_default();
        let p = &msg["params"];
        let mut out = Vec::new();
        if method == "session/update" {
            self.session_id = p["sessionId"].as_str().unwrap_or_default().into();
            let u = &p["update"];
            match u["sessionUpdate"].as_str().unwrap_or_default() {
                "agent_message_chunk" => {
                    let d = u
                        .pointer("/content/text")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let id = if let Some(id) = &self.message_id {
                        id.clone()
                    } else {
                        let id = self.item_id("message");
                        self.message_id = Some(id.clone());
                        id
                    };
                    self.text.push_str(d);
                    out.push(self.event(
                        json!({"type":"agent_message_delta","item_id":id,"delta":d}),
                        json!({"session":self.session_id}),
                        msg,
                    ));
                }
                "agent_thought_chunk" => {
                    let id = self.item_id("reasoning");
                    let d = u
                        .pointer("/content/text")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    out.push(self.event(
                        json!({"type":"reasoning_delta","item_id":id,"summary_index":0,"delta":d}),
                        json!({"session":self.session_id}),
                        msg,
                    ));
                }
                "tool_call" | "tool_call_update" => {
                    let provider = u["toolCallId"].as_str().unwrap_or("tool");
                    let id = self.item_id(provider);
                    let status = u["status"].as_str().unwrap_or("in_progress");
                    let kind = u["kind"].as_str().unwrap_or_default();
                    let item = if kind == "execute" {
                        json!({"type":"command_execution","id":id,"command":u.pointer("/rawInput/command"),"cwd":u.get("cwd"),"source":"agent","tty":false,"status":status,"output":{"type":"inline","text":u.get("output").and_then(Value::as_str).unwrap_or("")},"exit_code":u.get("exitCode"),"duration_ms":null,"sandbox":{"profile":"default","network":false}})
                    } else if u.pointer("/content/0/type").and_then(Value::as_str) == Some("diff") {
                        json!({"type":"file_change","id":id,"changes":[{"path":u.pointer("/locations/0/path"),"kind":{"type":"update"},"unified_diff":u.pointer("/content/0/text")}],"status":status})
                    } else {
                        json!({"type":"tool_call","id":id,"tool":u["title"],"namespace":null,"arguments":u.get("rawInput"),"status":status,"duration_ms":null})
                    };
                    out.push(self.event(
                        json!({"type":"item_updated","item":item}),
                        json!({"session":self.session_id,"item":provider}),
                        msg,
                    ));
                }
                "plan" => {
                    let id = self.item_id("plan");
                    let steps = u["entries"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|s| json!({"step":s["content"],"status":s["status"]}))
                        .collect::<Vec<_>>();
                    out.push(self.event(json!({"type":"item_updated","item":{"type":"plan","id":id,"explanation":null,"steps":steps}}),json!({"session":self.session_id}),msg));
                }
                _ => {}
            }
        } else if method == "session/request_permission" {
            let id = &msg["id"];
            let req = id
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| id.to_string());
            out.push(NormalizedEvent::new(json!({"type":"approval_requested","kind":"tool","request_id":req,"method":method,"params":p,"options":p["options"]}),json!({"request":id}),Some(msg.clone())));
        } else if method.is_empty() && msg.get("id") == Some(&json!(3)) && !self.completed {
            let reason = msg
                .pointer("/result/stopReason")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if let Some(id) = self.message_id.take() {
                out.push(self.event(json!({"type":"item_completed","item":{"type":"agent_message","id":id,"text":self.text}}),json!({"session":self.session_id}),msg));
            }
            self.completed = true;
            let status = match reason {
                "end_turn" => json!({"status":"completed"}),
                "cancelled" => json!({"status":"interrupted"}),
                _ => {
                    json!({"status":"failed","error":{"type":"runner_unavailable","message":reason}})
                }
            };
            out.push(self.event(json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":status,"started_at_ms":0,"completed_at_ms":null,"usage":{"input":0,"cached_input":0,"cache_write_input":0,"output":0,"reasoning_output":0},"model":"unknown"}}),json!({"session":self.session_id}),msg));
        }
        out
    }
    pub fn finish_without_result(&mut self, code: Option<i32>) -> Vec<NormalizedEvent> {
        self.finish_with_error("runner_unavailable", None, json!({"exit_code": code}), None)
    }

    fn finish_with_error(
        &mut self,
        error_type: &str,
        message: Option<&str>,
        provider_ids: Value,
        raw: Option<Value>,
    ) -> Vec<NormalizedEvent> {
        if self.completed {
            return Vec::new();
        }
        self.completed = true;
        let mut error = json!({"type": error_type});
        if let Some(message) = message {
            error["message"] = json!(message);
        }
        vec![NormalizedEvent::new(
            json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":{"status":"failed","error":error},"started_at_ms":0,"completed_at_ms":null,"usage":{"input":0,"cached_input":0,"cache_write_input":0,"output":0,"reasoning_output":0},"model":"unknown"}}),
            provider_ids,
            raw,
        )]
    }
}

enum Control {
    Stop,
    Answer { request_id: String, answer: Value },
}

/// A running ACP agent process and its normalized event stream.
pub struct AcpProcess {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    events: mpsc::Receiver<NormalizedEvent>,
    control: mpsc::Sender<Control>,
}

impl AcpProcess {
    /// Starts an ACP agent. `program` may contain a command and arguments.
    pub async fn spawn(
        program: &str,
        turn_id: String,
        cwd: String,
        text: String,
    ) -> io::Result<Self> {
        Self::spawn_session(program, turn_id, cwd, text, None).await
    }

    pub async fn spawn_session(
        program: &str,
        turn_id: String,
        cwd: String,
        text: String,
        resume_session: Option<String>,
    ) -> io::Result<Self> {
        let mut command_parts = program.split_whitespace();
        let executable = command_parts
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ACP program is empty"))?;
        let mut child = Command::new(executable)
            .args(command_parts)
            .current_dir(cwd.clone())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr_stream = child.stderr.take().expect("piped stderr");
        let (tx, events) = mpsc::channel(128);
        let (control, rx) = mpsc::channel(8);
        let stderr = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(read_stderr(stderr_stream, stderr.clone()));
        tokio::spawn(run_protocol(
            stdin,
            stdout,
            tx,
            rx,
            turn_id,
            cwd,
            text,
            resume_session,
            stderr.clone(),
        ));
        Ok(Self {
            child,
            stderr,
            events,
            control,
        })
    }

    /// Returns the captured tail of the agent's stderr.
    pub fn stderr_tail(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    /// Receives the next normalized ACP event.
    pub async fn recv(&mut self) -> Option<NormalizedEvent> {
        self.events.recv().await
    }

    /// Waits for the agent process to exit.
    pub async fn wait(&mut self) -> io::Result<Option<i32>> {
        Ok(self.child.wait().await?.code())
    }

    /// Requests cancellation of the current ACP session.
    pub async fn interrupt(&self) -> io::Result<()> {
        self.control
            .send(Control::Stop)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "ACP protocol ended"))
    }

    /// Replies to an outstanding ACP permission request.
    pub async fn answer(&self, request_id: String, answer: Value) -> io::Result<()> {
        self.control
            .send(Control::Answer { request_id, answer })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "ACP protocol ended"))
    }

    /// Terminates the agent process, escalating to a kill after five seconds.
    pub async fn shutdown(&mut self) -> io::Result<()> {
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
            self.child.kill().await?;
        }
        Ok(())
    }
}

async fn write_msg(writer: &mut BufWriter<ChildStdin>, value: &Value) -> io::Result<()> {
    writer
        .write_all(serde_json::to_string(value)?.as_bytes())
        .await?;
    writer.write_all(b"\n").await?;
    writer.flush().await
}

async fn read_stderr(mut stderr: ChildStderr, tail: Arc<Mutex<Vec<u8>>>) {
    const STDERR_LIMIT: usize = 256 * 1024;
    let mut chunk = [0u8; 8192];
    loop {
        match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(count) => {
                let mut tail = tail.lock().unwrap();
                tail.extend_from_slice(&chunk[..count]);
                if tail.len() > STDERR_LIMIT {
                    let excess = tail.len() - STDERR_LIMIT;
                    tail.drain(..excess);
                }
            }
        }
    }
}

async fn run_protocol(
    stdin: ChildStdin,
    stdout: ChildStdout,
    tx: mpsc::Sender<NormalizedEvent>,
    mut control: mpsc::Receiver<Control>,
    turn_id: String,
    cwd: String,
    text: String,
    resume_session: Option<String>,
    stderr: Arc<Mutex<Vec<u8>>>,
) {
    let mut input = BufWriter::new(stdin);
    let mut lines = BufReader::new(stdout).lines();
    let mut mapper = AcpMapper::new(turn_id);
    let mut session = String::new();
    let mut awaiting: HashMap<String, Value> = HashMap::new();
    let mut load_supported = false;
    let mut session_request_id = 2;
    let _ = write_msg(&mut input, &initialize_request()).await;

    loop {
        let line = tokio::select! {
            result = lines.next_line() => match result {
                Ok(Some(line)) => line,
                Ok(None) | Err(_) => break,
            },
            command = control.recv() => match command {
                Some(Control::Stop) => {
                    if !session.is_empty() {
                        let _ = write_msg(&mut input, &session_cancel_request(&session)).await;
                    }
                    continue;
                }
                Some(Control::Answer { request_id, answer }) => {
                    if let Some(request) = awaiting.remove(&request_id) {
                        let option_id = answer
                            .get("optionId")
                            .and_then(Value::as_str)
                            .or_else(|| {
                                let decision = answer.get("decision").and_then(Value::as_str)?;
                                let options = request.pointer("/params/options")?.as_array()?;
                                let preferred = match decision {
                                    "accept" => &["allow_once"][..],
                                    "acceptForSession" => &["allow_always", "allow_once"][..],
                                    "decline" => &["reject_once", "reject_always"][..],
                                    _ => return None,
                                };
                                preferred.iter().find_map(|kind| {
                                    options.iter().find_map(|option| {
                                        (option.get("kind").and_then(Value::as_str) == Some(kind))
                                            .then(|| option.get("optionId").and_then(Value::as_str))
                                            .flatten()
                                    })
                                })
                            });
                        let request_id_value = request["id"].clone();
                        let result = permission_response(option_id);
                        let _ = write_msg(&mut input, &json!({"id":request_id_value,"result":result})).await;
                    }
                    continue;
                }
                None => break,
            }
        };
        let Ok(value) = serde_json::from_str::<Value>(&line) else {
            continue;
        };

        if value["method"] == "session/request_permission" {
            let id = value["id"].clone();
            let key = id
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| id.to_string());
            awaiting.insert(key, value.clone());
        } else if value.get("method").is_some() && value.get("id").is_some() {
            let _ = write_msg(
                &mut input,
                &json!({"id":value["id"],"error":{"code":-32601,"message":"Method not found"}}),
            )
            .await;
        } else if value.get("id") == Some(&json!(1)) {
            if let Some(error) = value.get("error") {
                let message = error["message"].as_str().unwrap_or("ACP initialize failed");
                for event in mapper.finish_with_error(
                    "runner_unavailable",
                    Some(message),
                    json!({"request":1}),
                    Some(value.clone()),
                ) {
                    let _ = tx.send(event).await;
                }
                return;
            }
            if value.get("result").is_some() {
                load_supported = value.pointer("/result/agentCapabilities/loadSession")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(session_id) = resume_session.as_deref().filter(|_| load_supported) {
                    session_request_id = 2;
                    let _ = write_msg(&mut input, &session_load_request(session_id, &cwd)).await;
                } else {
                    session_request_id = 2;
                    let _ = write_msg(&mut input, &session_new_request(&cwd)).await;
                }
            }
        }
        if value.get("id") == Some(&json!(session_request_id)) {
            if let Some(error) = value.get("error") {
                if error["code"] == -32601 && resume_session.is_some() {
                    let _ = write_msg(&mut input, &session_new_request(&cwd)).await;
                    continue;
                }
                let message = error["message"]
                    .as_str()
                    .unwrap_or("ACP session creation failed");
                for event in mapper.finish_with_error(
                    "runner_unavailable",
                    Some(message),
                    json!({"request":2}),
                    Some(value.clone()),
                ) {
                    let _ = tx.send(event).await;
                }
                return;
            }
            if value.get("result").is_some() {
                session = value
                    .pointer("/result/sessionId")
                    .and_then(Value::as_str)
                    .or(resume_session.as_deref().filter(|_| load_supported))
                    .unwrap_or_default()
                    .to_owned();
                let _ = tx
                    .send(NormalizedEvent::new(
                        json!({"type":"harness_session","session":session}),
                        json!({"session":session}),
                        Some(value.clone()),
                    ))
                    .await;
                let _ = write_msg(&mut input, &session_prompt_request(&session, &text)).await;
            }
        } else if value.get("id") == Some(&json!(3)) {
            if let Some(error) = value.get("error") {
                let message = error["message"]
                    .as_str()
                    .unwrap_or("ACP session/prompt failed");
                for event in mapper.finish_with_error(
                    "runner_unavailable",
                    Some(message),
                    json!({"session":session}),
                    Some(value.clone()),
                ) {
                    let _ = tx.send(event).await;
                }
                return;
            }
        }

        for event in mapper.map(&value) {
            let _ = tx.send(event).await;
        }
    }

    for event in mapper.finish_without_result(None) {
        let _ = tx.send(event).await;
    }
    let stderr = stderr.lock().unwrap().clone();
    let stderr = String::from_utf8_lossy(&stderr);
    if !stderr.trim().is_empty() {
        eprintln!("ACP agent process ended before a response: {stderr}");
    }
}
