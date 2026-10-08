use std::collections::HashMap;
use std::io;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;

pub use super::NormalizedEvent;
use super::jsonl::{JsonlDecoder, JsonlError};

const STDERR_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct CodexTurn {
    pub turn_id: String,
    pub thread_id: String,
    pub cwd: String,
    pub text: String,
    pub model: Option<String>,
    pub approval_policy: Value,
    pub sandbox: Value,
    /// Image URLs (`data:` or remote) sent after the text.
    pub images: Vec<String>,
}

pub fn initialize_request() -> Value {
    json!({"id":1,"method":"initialize","params":{"clientInfo":{"name":"chatbot-rust","version":env!("CARGO_PKG_VERSION")},"capabilities":{"experimentalApi":false}}})
}

pub fn initialized_notification() -> Value {
    json!({"method":"initialized","params":{}})
}

pub fn thread_start_request(turn: &CodexTurn) -> Value {
    let mut params =
        json!({"cwd":turn.cwd,"approvalPolicy":turn.approval_policy,"sandbox":turn.sandbox});
    if let Some(model) = &turn.model {
        params["model"] = json!(model);
    }
    json!({"id":2,"method":"thread/start","params":params})
}

pub fn thread_resume_request(turn: &CodexTurn) -> Value {
    json!({"id":2,"method":"thread/resume","params":{"threadId":turn.thread_id}})
}

pub fn turn_start_request(turn: &CodexTurn, thread_id: &str) -> Value {
    let mut input = vec![json!({"type":"text","text":turn.text,"textElements":[]})];
    input.extend(
        turn.images
            .iter()
            .map(|url| json!({"type":"image","url":url})),
    );
    let mut params = json!({"threadId":thread_id,"input":input});
    if let Some(model) = &turn.model {
        params["model"] = json!(model);
    }
    json!({"id":3,"method":"turn/start","params":params})
}

/// `{"action": "accept" | "decline" | "cancel", "content"?: {..}}`; content
/// only accompanies an accepted form.
fn elicitation_response(answer: &Value) -> Value {
    match answer["action"].as_str() {
        Some("accept") => match answer.get("content").filter(|content| content.is_object()) {
            Some(content) => json!({"action":"accept","content":content}),
            None => json!({"action":"accept"}),
        },
        Some("cancel") => json!({"action":"cancel"}),
        _ => json!({"action":"decline"}),
    }
}

pub fn approval_response(method: &str, decision: &str) -> Value {
    let response = match method {
        "item/commandExecution/requestApproval" => json!({"decision":decision}),
        "item/fileChange/requestApproval" => json!({"decision":decision}),
        "item/permissions/requestApproval" => permissions_response(&Value::Null, "decline"),
        "mcpServer/elicitation/request" => json!({"action":"decline"}),
        _ => json!({"error":{"code":-32601,"message":"unsupported Codex server request"}}),
    };
    response
}

/// Grants the non-null parts of a `RequestPermissionProfile` for the turn or,
/// with `acceptForSession`, the session; any other decision grants nothing.
pub fn permissions_response(requested: &Value, decision: &str) -> Value {
    let scope = if decision == "acceptForSession" {
        "session"
    } else {
        "turn"
    };
    let permissions = match decision {
        "accept" | "acceptForSession" => requested
            .as_object()
            .map(|profile| {
                profile
                    .iter()
                    .filter(|(_, value)| !value.is_null())
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            })
            .unwrap_or_default(),
        _ => serde_json::Map::new(),
    };
    json!({"permissions":permissions,"scope":scope})
}

pub struct CodexMapper {
    turn_id: String,
    model: String,
    item_ids: HashMap<String, String>,
    started_items: HashMap<String, Value>,
    next_item: u64,
    completed: bool,
    usage: Value,
}

impl CodexMapper {
    pub fn new(turn_id: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            turn_id: turn_id.into(),
            model: model.into(),
            item_ids: HashMap::new(),
            started_items: HashMap::new(),
            next_item: 0,
            completed: false,
            usage: json!({"input":0,"cached_input":0,"cache_write_input":0,"output":0,"reasoning_output":0}),
        }
    }

    fn item_id(&mut self, provider: &str) -> String {
        if let Some(id) = self.item_ids.get(provider) {
            return id.clone();
        }
        self.next_item += 1;
        let id = format!("{}:{}", self.turn_id, self.next_item);
        self.item_ids.insert(provider.to_owned(), id.clone());
        id
    }

    fn event(&self, body: Value, provider: Value, raw: &Value) -> NormalizedEvent {
        NormalizedEvent::new(body, provider, Some(raw.clone()))
    }

    pub fn map(&mut self, message: &Value) -> Vec<NormalizedEvent> {
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let params = message.get("params").unwrap_or(&Value::Null);
        let mut out = Vec::new();
        match method {
            "turn/started" => {
                let turn = &params["turn"];
                out.push(self.event(json!({"type":"turn_started","turn":{"id":turn.get("id").cloned().unwrap_or(json!(self.turn_id)),"ordinal":0,"status":{"status":"in_progress"},"started_at_ms":turn.get("startedAtMs").cloned().unwrap_or(json!(0)),"completed_at_ms":null,"usage":self.usage,"model":turn.get("model").cloned().unwrap_or(json!(self.model))}}), json!({"thread":params["threadId"],"turn":turn["id"]}), message));
            }
            "item/started" | "item/completed" => {
                let item = &params["item"];
                // The server records the user's message itself.
                if item["type"] == "userMessage" {
                    return out;
                }
                let provider = item.get("id").and_then(Value::as_str).unwrap_or("");
                let id = self.item_id(provider);
                let is_completed = method == "item/completed";
                let normalized = self.map_item(item, &id, is_completed);
                if is_completed {
                    self.started_items.remove(provider);
                } else {
                    self.started_items
                        .insert(provider.to_owned(), normalized.clone());
                }
                let body = if is_completed {
                    json!({"type":"item_completed","item":normalized})
                } else {
                    json!({"type":"item_started","item":normalized})
                };
                out.push(self.event(body, json!({"thread":params["threadId"],"turn":params["turnId"],"item":provider,"normalized_item":id}), message));
            }
            "item/agentMessage/delta"
            | "item/reasoning/summaryTextDelta"
            | "item/commandExecution/outputDelta" => {
                let provider = params["itemId"].as_str().unwrap_or("");
                let id = self.item_id(provider);
                let delta = params["delta"].as_str().unwrap_or("");
                let body = match method {
                    "item/agentMessage/delta" => {
                        json!({"type":"agent_message_delta","item_id":id,"delta":delta})
                    }
                    "item/reasoning/summaryTextDelta" => {
                        json!({"type":"reasoning_delta","item_id":id,"summary_index":params.get("summaryIndex").and_then(Value::as_u64).unwrap_or(0),"delta":delta})
                    }
                    _ => json!({"type":"command_output_delta","item_id":id,"delta":delta}),
                };
                out.push(self.event(
                    body,
                    json!({"thread":params["threadId"],"turn":params["turnId"],"item":provider}),
                    message,
                ));
            }
            "turn/diff/updated" => out.push(self.event(
                json!({"type":"turn_diff","diff":params["diff"],"exact":true}),
                json!({"thread":params["threadId"],"turn":params["turnId"]}),
                message,
            )),
            "turn/plan/updated" => {
                let id = self.item_id(params["turnId"].as_str().unwrap_or("plan"));
                out.push(self.event(json!({"type":"item_updated","item":{"type":"plan","id":id,"explanation":params["explanation"],"steps":plan_steps(&params["plan"])}}), json!({"thread":params["threadId"],"turn":params["turnId"]}), message));
            }
            "thread/tokenUsage/updated" => {
                let last = &params["tokenUsage"]["last"];
                self.usage = json!({"input":last["inputTokens"],"cached_input":last["cachedInputTokens"],"cache_write_input":0,"output":last["outputTokens"],"reasoning_output":0});
                out.push(self.event(json!({"type":"token_count","last":self.usage,"total":{"input":params["tokenUsage"]["total"]["inputTokens"],"cached_input":params["tokenUsage"]["total"]["cachedInputTokens"],"cache_write_input":0,"output":params["tokenUsage"]["total"]["outputTokens"],"reasoning_output":0}}), json!({"thread":params["threadId"],"turn":params["turnId"]}), message));
            }
            "turn/completed" => {
                self.completed = true;
                let turn = &params["turn"];
                let status = match turn["status"].as_str().unwrap_or("failed") {
                    "completed" => json!({"status":"completed"}),
                    "interrupted" => json!({"status":"interrupted"}),
                    _ => json!({"status":"failed","error":{"type":"runner_unavailable"}}),
                };
                out.push(self.event(json!({"type":"turn_completed","turn":{"id":turn.get("id").cloned().unwrap_or(json!(self.turn_id)),"ordinal":0,"status":status,"started_at_ms":0,"completed_at_ms":turn.get("completedAtMs").cloned(),"usage":self.usage,"model":turn.get("model").cloned().unwrap_or(json!(self.model))}}), json!({"thread":params["threadId"],"turn":turn["id"]}), message));
            }
            "error" | "warning" | "configWarning" => {
                let kind = if method == "error" {
                    "error"
                } else {
                    "warning"
                };
                out.push(self.event(json!({"type":kind,"message":params.get("message").and_then(Value::as_str).unwrap_or("Codex notification")}), json!({"thread":params["threadId"]}), message));
            }
            _ if !method.is_empty() => out.push(self.event(
                json!({"type":"unknown","method":method,"payload":params}),
                json!({}),
                message,
            )),
            _ => {}
        }
        out
    }

    fn map_item(&self, item: &Value, id: &str, completed: bool) -> Value {
        let kind = item["type"].as_str().unwrap_or_default();
        match kind {
            "agentMessage" => json!({"type":"agent_message","id":id,"text":item["text"]}),
            "reasoning" => {
                json!({"type":"reasoning","id":id,"summary":item["summary"],"content":item["content"]})
            }
            "commandExecution" => {
                json!({"type":"command_execution","id":id,"command":item["command"],"cwd":item["cwd"],"source":"agent","tty":false,"status":status(&item["status"]),"output":{"type":"inline","text":item.get("aggregatedOutput").and_then(Value::as_str).unwrap_or("")},"exit_code":item.get("exitCode"),"duration_ms":item.get("durationMs"),"sandbox":{"profile":"default","network":false}})
            }
            "fileChange" => {
                json!({"type":"file_change","id":id,"changes":file_changes(&item["changes"]),"status":status(&item["status"])})
            }
            "plan" => json!({"type":"plan","id":id,"explanation":item["text"],"steps":[]}),
            "mcpToolCall" => {
                json!({"type":"mcp_tool_call","id":id,"server":item["server"],"tool":item["tool"],"arguments":item["arguments"],"status":status(&item["status"]),"result":item.get("result"),"error":item["error"].get("message"),"duration_ms":item.get("durationMs")})
            }
            "dynamicToolCall" => {
                json!({"type":"tool_call","id":id,"tool":item["tool"],"namespace":item.get("namespace"),"arguments":item["arguments"],"status":status(&item["status"]),"duration_ms":item.get("durationMs")})
            }
            "webSearch" => {
                json!({"type":"web_search","id":id,"query":item["query"].as_str().unwrap_or(""),"results":[],"status":if completed { "completed" } else { "in_progress" }})
            }
            "contextCompaction" => {
                json!({"type":"context_compaction","id":id,"phase":if completed { "completed" } else { "started" },"tokens_before":0,"tokens_after":0})
            }
            "enteredReviewMode" | "exitedReviewMode" => {
                json!({"type":"review","id":id,"entered":kind == "enteredReviewMode"})
            }
            "imageView" => json!({"type":"image_view","id":id,"path":item["path"]}),
            "collabAgentToolCall" => {
                let tool = match item["tool"].as_str().unwrap_or_default() {
                    "spawnAgent" => "spawn_agent",
                    "resumeAgent" => "resume_agent",
                    "wait" => "wait",
                    "closeAgent" | "interruptAgent" => "close_agent",
                    "listAgents" => "list_agents",
                    _ => "send_input",
                };
                let states = item["agentsStates"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(path, state)| json!({"path":path,"status":snake_case(state["status"].as_str().unwrap_or_default())}))
                    .collect::<Vec<_>>();
                json!({"type":"subagent_call","id":id,"tool":tool,"target_paths":item["receiverThreadIds"].as_array().cloned().unwrap_or_default(),"prompt":item.get("prompt"),"states":states,"status":status(&item["status"])})
            }
            "subAgentActivity" => {
                let activity = item["kind"].as_str().unwrap_or_default();
                let tool = match activity {
                    "started" => "spawn_agent",
                    "interacted" => "send_input",
                    "interrupted" => "close_agent",
                    _ => "wait",
                };
                let path = item["agentPath"].as_str().unwrap_or_default();
                json!({"type":"subagent_call","id":id,"tool":tool,"target_paths":[path],"states":[{"path":path,"status":activity}],"status":"completed"})
            }
            _ => json!({"type":"unknown","id":id,"kind":kind,"payload":item}),
        }
    }

    /// Normalized changes of an in-progress `fileChange` item, which a patch
    /// approval refers to by the provider item id.
    pub fn pending_changes(&self, provider_item: &str) -> Value {
        self.started_items
            .get(provider_item)
            .and_then(|item| item.get("changes"))
            .cloned()
            .unwrap_or_else(|| json!([]))
    }

    pub fn finish_without_result(&mut self, exit_code: Option<i32>) -> Vec<NormalizedEvent> {
        if self.completed {
            return Vec::new();
        }
        self.completed = true;
        vec![NormalizedEvent::new(
            json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":{"status":"failed","error":{"type":"runner_unavailable"}},"started_at_ms":0,"completed_at_ms":null,"usage":self.usage,"model":self.model}}),
            json!({"exit_code":exit_code}),
            None,
        )]
    }
}

enum Control {
    Interrupt,
    Answer { request_id: String, answer: Value },
}

pub struct CodexProcess {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    events: mpsc::Receiver<NormalizedEvent>,
    control: mpsc::Sender<Control>,
}

impl CodexProcess {
    pub async fn spawn(program: &str, args: Vec<String>, turn: CodexTurn) -> io::Result<Self> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr_stream = child.stderr.take().expect("piped stderr");
        let (tx, rx) = mpsc::channel(128);
        let (control, control_rx) = mpsc::channel(8);
        let stderr = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(read_stderr(stderr_stream, stderr.clone()));
        tokio::spawn(run_protocol(stdin, stdout, tx, control_rx, turn));
        Ok(Self {
            child,
            stderr,
            events: rx,
            control,
        })
    }

    pub fn stderr_tail(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }
    pub async fn recv(&mut self) -> Option<NormalizedEvent> {
        self.events.recv().await
    }
    pub async fn wait(&mut self) -> io::Result<Option<i32>> {
        Ok(self.child.wait().await?.code())
    }
    /// Sends `turn/interrupt` for the running turn; the turn ends with
    /// `turn/completed` status `interrupted`.
    pub async fn interrupt(&self) -> io::Result<()> {
        self.control
            .send(Control::Interrupt)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Codex protocol ended"))
    }
    /// Replies to a pending `approval_requested` event. `answer` is
    /// `{"decision": "accept" | "acceptForSession" | "decline" | "cancel"}`.
    pub async fn answer(&self, request_id: String, answer: Value) -> io::Result<()> {
        self.control
            .send(Control::Answer { request_id, answer })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Codex protocol ended"))
    }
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

async fn write_message(stdin: &mut BufWriter<ChildStdin>, value: &Value) -> io::Result<()> {
    stdin
        .write_all(serde_json::to_string(value)?.as_bytes())
        .await?;
    stdin.write_all(b"\n").await?;
    stdin.flush().await
}

async fn run_protocol(
    stdin: ChildStdin,
    stdout: ChildStdout,
    tx: mpsc::Sender<NormalizedEvent>,
    mut control: mpsc::Receiver<Control>,
    turn: CodexTurn,
) {
    let mut input = BufWriter::new(stdin);
    let mut decoder = JsonlDecoder::new();
    let mut mapper = CodexMapper::new(
        turn.turn_id.clone(),
        turn.model.clone().unwrap_or_else(|| "unknown".into()),
    );
    if write_message(&mut input, &initialize_request())
        .await
        .is_err()
    {
        for event in mapper.finish_without_result(None) {
            let _ = tx.send(event).await;
        }
        return;
    }
    let mut chunk = [0u8; 8192];
    let mut initialized = false;
    let mut thread_id = String::new();
    let mut codex_turn_id = String::new();
    let mut next_request = 4u64;
    let mut awaiting: HashMap<String, (Value, String, Value)> = HashMap::new();
    let mut stdout = stdout;
    'read: loop {
        let n = tokio::select! {
            read = stdout.read(&mut chunk) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            },
            Some(command) = control.recv() => {
                match command {
                    Control::Interrupt => {
                        if !codex_turn_id.is_empty() {
                            let request = json!({"id":next_request,"method":"turn/interrupt","params":{"threadId":thread_id,"turnId":codex_turn_id}});
                            next_request += 1;
                            let _ = write_message(&mut input, &request).await;
                        }
                    }
                    Control::Answer { request_id, answer } => {
                        if let Some((id, method, requested)) = awaiting.remove(&request_id) {
                            let decision = answer.get("decision").and_then(Value::as_str).unwrap_or("decline");
                            let result = if method == "item/permissions/requestApproval" {
                                permissions_response(&requested, decision)
                            } else if method == "item/tool/requestUserInput" {
                                json!({"answers": answer.get("answers").cloned().unwrap_or_else(|| json!({}))})
                            } else if method == "mcpServer/elicitation/request" {
                                elicitation_response(&answer)
                            } else {
                                approval_response(&method, decision)
                            };
                            let reply = json!({"id":id,"result":result});
                            let _ = write_message(&mut input, &reply).await;
                        }
                    }
                }
                continue;
            }
        };
        for decoded in decoder.push(&chunk[..n]) {
            let value = match decoded {
                Ok(value) => value,
                Err(error) => {
                    let text = match error {
                        JsonlError::LineTooLong => {
                            "Codex emitted an overlong JSONL line".to_owned()
                        }
                        JsonlError::Malformed { sample } => {
                            format!("Malformed Codex JSONL: {sample}")
                        }
                    };
                    let _ = tx
                        .send(NormalizedEvent::new(
                            json!({"type":"warning","message":text}),
                            json!({}),
                            None,
                        ))
                        .await;
                    continue;
                }
            };
            if let (Some(1..=3), Some(error)) =
                (value.get("id").and_then(Value::as_u64), value.get("error"))
            {
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("Codex request failed");
                let _ = tx
                    .send(NormalizedEvent::new(
                        json!({"type":"error","message":message}),
                        json!({"request":value["id"]}),
                        Some(value.clone()),
                    ))
                    .await;
                break 'read;
            }
            if !initialized && value.get("id") == Some(&json!(1)) && value.get("result").is_some() {
                initialized = true;
                let _ = write_message(&mut input, &initialized_notification()).await;
                let request = if turn.thread_id.is_empty() {
                    thread_start_request(&turn)
                } else {
                    thread_resume_request(&turn)
                };
                let _ = write_message(&mut input, &request).await;
                continue;
            }
            if value.get("id") == Some(&json!(2)) && value.get("result").is_some() {
                thread_id = value
                    .pointer("/result/thread/id")
                    .and_then(Value::as_str)
                    .or_else(|| (!turn.thread_id.is_empty()).then_some(turn.thread_id.as_str()))
                    .unwrap_or("")
                    .to_owned();
                if !thread_id.is_empty() {
                    let _ = tx.send(NormalizedEvent::new(
                        json!({"type":"harness_session","session":thread_id}),
                        json!({"session":thread_id}),
                        Some(value.clone()),
                    )).await;
                    let _ = write_message(&mut input, &turn_start_request(&turn, &thread_id)).await;
                }
                continue;
            }
            if value.get("id") == Some(&json!(3)) && value.get("result").is_some() {
                if let Some(id) = value.pointer("/result/turn/id").and_then(Value::as_str) {
                    codex_turn_id = id.to_owned();
                }
                continue;
            }
            if value.get("method").and_then(Value::as_str) == Some("turn/started") {
                if let Some(id) = value.pointer("/params/turn/id").and_then(Value::as_str) {
                    codex_turn_id = id.to_owned();
                }
            }
            if value.get("method").and_then(Value::as_str).is_some() && value.get("id").is_some() {
                let id = value["id"].clone();
                let method = value["method"].as_str().unwrap_or_default();
                let kind = match method {
                    "item/commandExecution/requestApproval" => "exec",
                    "item/fileChange/requestApproval" => "patch",
                    "item/permissions/requestApproval" => "permissions",
                    "mcpServer/elicitation/request" => "mcp",
                    "item/tool/requestUserInput" => "user_input",
                    _ => "other",
                };
                let request_id = id
                    .as_str()
                    .map_or_else(|| id.to_string(), str::to_owned);
                let mut body = json!({"type":if matches!(kind, "user_input" | "mcp") {"user_input_requested"} else {"approval_requested"},"kind":kind,"request_id":request_id,"method":method,"params":value["params"]});
                if kind == "patch" {
                    body["changes"] = mapper
                        .pending_changes(value.pointer("/params/itemId").and_then(Value::as_str).unwrap_or(""));
                }
                let ev = NormalizedEvent::new(
                    body,
                    json!({"request":id}),
                    Some(value.clone()),
                );
                let _ = tx.send(ev).await;
                if matches!(kind, "exec" | "patch" | "permissions" | "user_input" | "mcp") {
                    let requested = value.pointer("/params/permissions").cloned().unwrap_or(Value::Null);
                    awaiting.insert(request_id, (id, method.to_owned(), requested));
                    continue;
                }
                let response = approval_response(method, "decline");
                let reply = match response.get("error") {
                    Some(error) => json!({"id":id,"error":error}),
                    None => json!({"id":id,"result":response}),
                };
                let _ = write_message(&mut input, &reply).await;
                continue;
            }
            for event in mapper.map(&value) {
                let _ = tx.send(event).await;
            }
        }
    }
    if let Some(Ok(value)) = decoder.finish() {
        for event in mapper.map(&value) {
            let _ = tx.send(event).await;
        }
    }
    for event in mapper.finish_without_result(None) {
        let _ = tx.send(event).await;
    }
}

async fn read_stderr(mut stderr: ChildStderr, ring: Arc<Mutex<Vec<u8>>>) {
    let mut chunk = [0u8; 8192];
    loop {
        match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let mut buf = ring.lock().unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > STDERR_LIMIT {
                    let excess = buf.len() - STDERR_LIMIT;
                    buf.drain(..excess);
                }
            }
        }
    }
}

/// Codex item statuses are camelCase (`inProgress`).
/// `pendingInit` → `pending_init`.
fn snake_case(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 4);
    for c in value.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn status(value: &Value) -> Value {
    match value.as_str() {
        Some("inProgress") => json!("in_progress"),
        _ => value.clone(),
    }
}

/// Codex `FileUpdateChange { path, kind, diff }` as a thread file change entry.
fn file_changes(changes: &Value) -> Value {
    changes
        .as_array()
        .map(|changes| {
            changes
                .iter()
                .map(|change| json!({"path":change["path"],"kind":change["kind"],"unified_diff":change["diff"]}))
                .collect::<Vec<_>>()
        })
        .map_or_else(|| json!([]), Value::from)
}

/// Codex `turn/plan/updated` steps with thread step statuses.
fn plan_steps(plan: &Value) -> Value {
    plan.as_array()
        .map(|steps| {
            steps
                .iter()
                .map(|step| json!({"step":step["step"],"status":status(&step["status"])}))
                .collect::<Vec<_>>()
        })
        .map_or_else(|| json!([]), Value::from)
}
