use std::collections::HashMap;
use std::io;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use tokio::sync::mpsc;

use super::jsonl::{JsonlDecoder, JsonlError};
pub use super::NormalizedEvent;

const STDERR_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct ClaudeTurn {
    pub turn_id: String,
    pub session_id: String,
    pub first_turn: bool,
    pub permission_mode: String,
    pub model: Option<String>,
    pub append_system_prompt: Option<String>,
    pub mcp_config: Option<String>,
    pub cwd: Option<String>,
    /// Image URLs (`data:` or remote) sent after the text.
    pub images: Vec<String>,
}

pub fn claude_args(req: &ClaudeTurn) -> Vec<String> {
    let mut args = vec!["-p".into()];
    if req.first_turn {
        args.extend(["--session-id".into(), req.session_id.clone()]);
    } else {
        args.extend(["--resume".into(), req.session_id.clone()]);
    }
    args.extend(["--permission-mode".into(), req.permission_mode.clone()]);
    if let Some(model) = &req.model {
        args.extend(["--model".into(), model.clone()]);
    }
    if let Some(prompt) = &req.append_system_prompt {
        args.extend(["--append-system-prompt".into(), prompt.clone()]);
    }
    if let Some(config) = &req.mcp_config {
        args.extend([
            "--mcp-config".into(),
            config.clone(),
            "--permission-prompt-tool".into(),
            "mcp__chatbot__approve".into(),
        ]);
    }
    args.extend([
        "--output-format".into(),
        "stream-json".into(),
        "--input-format".into(),
        "stream-json".into(),
        "--verbose".into(),
        "--include-partial-messages".into(),
    ]);
    args
}

pub fn user_message_line(text: &str, images: &[String]) -> String {
    let mut content = vec![json!({"type":"text", "text":text})];
    content.extend(images.iter().map(|url| image_block(url)));
    format!(
        "{}\n",
        json!({"type":"user", "message":{"role":"user", "content":content}})
    )
}

/// Anthropic image block: base64 for an `image/*` data URL, else a URL source.
fn image_block(url: &str) -> Value {
    let base64 = url.strip_prefix("data:").and_then(|data| {
        let (metadata, data) = data.split_once(',')?;
        let media_type = metadata.strip_suffix(";base64")?;
        media_type
            .starts_with("image/")
            .then(|| json!({"type":"base64", "media_type":media_type, "data":data}))
    });
    json!({"type":"image", "source":base64.unwrap_or_else(|| json!({"type":"url", "url":url}))})
}

pub struct ClaudeMapper {
    turn_id: String,
    model: String,
    next_item: u64,
    item_ids: HashMap<String, String>,
    tool_items: HashMap<String, Value>,
    token_total: Value,
    completed: bool,
}

impl ClaudeMapper {
    pub fn new(turn_id: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            turn_id: turn_id.into(),
            model: model.into(),
            next_item: 0,
            item_ids: HashMap::new(),
            tool_items: HashMap::new(),
            token_total: json!({"input":0,"cached_input":0,"cache_write_input":0,"output":0,"reasoning_output":0}),
            completed: false,
        }
    }

    fn id(&mut self) -> String {
        self.next_item += 1;
        format!("{}:{}", self.turn_id, self.next_item)
    }

    fn provider_id(&mut self, provider: &str) -> String {
        if let Some(id) = self.item_ids.get(provider) {
            return id.clone();
        }
        let id = self.id();
        self.item_ids.insert(provider.to_owned(), id.clone());
        id
    }

    fn event(&self, body: Value, provider_ids: Value, raw: &Value) -> NormalizedEvent {
        NormalizedEvent::new(body, provider_ids, Some(raw.clone()))
    }

    pub fn map(&mut self, line: &Value) -> Vec<NormalizedEvent> {
        let mut events = Vec::new();
        // A subagent's own messages are summarized by its `subagent_call` item.
        if line
            .get("parent_tool_use_id")
            .is_some_and(|parent| !parent.is_null())
        {
            return events;
        }
        match line.get("type").and_then(Value::as_str).unwrap_or_default() {
            "system" => {
                let subtype = line
                    .get("subtype")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let errors = line
                    .get("mcp_servers")
                    .and_then(Value::as_array)
                    .map(|servers| {
                        servers
                            .iter()
                            .filter(|s| s.get("status").and_then(Value::as_str) == Some("failed"))
                            .filter_map(|s| s.get("name").and_then(Value::as_str))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if !errors.is_empty() {
                    events.push(self.event(json!({"type":"warning","message":format!("MCP startup failed: {}", errors.join(", "))}), json!({}), line));
                } else if subtype == "init" {
                    if let Some(model) = line.get("model").and_then(Value::as_str) {
                        self.model = model.to_owned();
                    }
                    events.push(self.event(json!({"type":"thread_settings_changed","settings":{"model":self.model,"reasoning_effort":null,"collaboration_mode":null}}), json!({}), line));
                }
            }
            "stream_event" => {
                let event = &line["event"];
                let msg_id = event
                    .pointer("/message/id")
                    .or_else(|| line.get("message_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("message");
                let evt_type = event
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let delta_type = event
                    .pointer("/delta/type")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if evt_type == "content_block_delta" {
                    let delta = event
                        .pointer("/delta/text")
                        .or_else(|| event.pointer("/delta/thinking"))
                        .and_then(Value::as_str);
                    if let Some(delta) = delta {
                        let is_thinking = delta_type.contains("thinking")
                            || event.pointer("/delta/thinking").is_some();
                        let id = self.provider_id(msg_id);
                        let body = if is_thinking {
                            json!({"type":"reasoning_delta","item_id":id,"summary_index":0,"delta":delta})
                        } else {
                            json!({"type":"agent_message_delta","item_id":id,"delta":delta})
                        };
                        events.push(self.event(body, json!({"message":msg_id}), line));
                    }
                }
            }
            "assistant" => {
                let message_id = line
                    .pointer("/message/id")
                    .or_else(|| line.get("message_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("message");
                let content = line
                    .pointer("/message/content")
                    .or_else(|| line.get("content"))
                    .and_then(Value::as_array);
                if let Some(blocks) = content {
                    for block in blocks {
                        let kind = block
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        let text_key = if kind == "thinking" {
                            "thinking"
                        } else {
                            "text"
                        };
                        let Some(text) = block.get(text_key).and_then(Value::as_str) else {
                            continue;
                        };
                        let id = self.provider_id(message_id);
                        let item = if kind == "thinking" {
                            json!({"type":"reasoning","id":id,"summary":[text]})
                        } else {
                            json!({"type":"agent_message","id":id,"text":text})
                        };
                        events.push(self.event(
                            json!({"type":"item_completed","item":item}),
                            json!({"message":message_id}),
                            line,
                        ));
                    }
                    for block in blocks
                        .iter()
                        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
                    {
                        events.extend(self.tool_started(block, line));
                    }
                }
            }
            "user" => {
                if let Some(results) = line
                    .pointer("/message/content")
                    .or_else(|| line.get("content"))
                    .and_then(Value::as_array)
                {
                    for result in results
                        .iter()
                        .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
                    {
                        let tool_id = result
                            .get("tool_use_id")
                            .and_then(Value::as_str)
                            .unwrap_or_default();
                        if let Some(event) = self.complete_tool(tool_id, result, line) {
                            events.push(event);
                        }
                    }
                }
            }
            "result" => {
                self.completed = true;
                let usage = &line["usage"];
                let token_usage = json!({"input":usage.get("input_tokens").and_then(Value::as_u64).unwrap_or(0),"cached_input":usage.get("cache_read_input_tokens").and_then(Value::as_u64).unwrap_or(0),"cache_write_input":usage.get("cache_creation_input_tokens").and_then(Value::as_u64).unwrap_or(0),"output":usage.get("output_tokens").and_then(Value::as_u64).unwrap_or(0),"reasoning_output":0});
                self.token_total = token_usage.clone();
                events.push(self.event(
                    json!({"type":"token_count","last":token_usage,"total":self.token_total}),
                    json!({}),
                    line,
                ));
                let success = line.get("subtype").and_then(Value::as_str) == Some("success");
                let status = if success {
                    json!({"status":"completed"})
                } else {
                    json!({"status":"failed","error":{"type":"runner_unavailable"}})
                };
                events.push(self.event(json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":status,"started_at_ms":0,"completed_at_ms":null,"usage":self.token_total,"model":self.model}}), json!({}), line));
            }
            _ => {}
        }
        events
    }

    fn tool_started(&mut self, block: &Value, raw: &Value) -> Vec<NormalizedEvent> {
        let name = block
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let provider = block.get("id").and_then(Value::as_str).unwrap_or("");
        let id = self.provider_id(provider);
        let input = block.get("input").cloned().unwrap_or_else(|| json!({}));
        let item = if name == "Bash" {
            json!({"type":"command_execution","id":id,"command":input.get("command").and_then(Value::as_str).unwrap_or(""),"cwd":input.get("cwd").and_then(Value::as_str).unwrap_or(""),"source":"agent","tty":false,"status":"in_progress","output":{"type":"inline","text":""},"sandbox":{"profile":"default","network":false}})
        } else if ["Edit", "MultiEdit", "Write"].contains(&name) {
            json!({"type":"file_change","id":id,"changes":[],"status":"in_progress"})
        } else if name == "WebSearch" {
            json!({"type":"web_search","id":id,"query":input.get("query").and_then(Value::as_str).unwrap_or(""),"results":[],"status":"in_progress"})
        } else if name == "TodoWrite" {
            let steps = input.get("todos").and_then(Value::as_array).cloned().unwrap_or_default().iter().map(|step| json!({"step":step.get("content").and_then(Value::as_str).unwrap_or(""),"status":match step.get("status").and_then(Value::as_str){Some("completed")=>"completed",Some("in_progress")=>"in_progress",_=>"pending"}})).collect::<Vec<_>>();
            json!({"type":"plan","id":id,"steps":steps})
        } else if name == "Task" || name == "Agent" {
            let agent = input
                .get("subagent_type")
                .or_else(|| input.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("subagent");
            json!({"type":"subagent_call","id":id,"tool":"spawn_agent","target_paths":[agent],"prompt":input.get("prompt").cloned().unwrap_or(Value::Null),"states":[{"path":agent,"status":"running"}],"status":"in_progress"})
        } else if name.starts_with("mcp__") {
            let mut parts = name.splitn(3, "__");
            let _ = parts.next();
            let server = parts.next().unwrap_or("");
            let tool = parts.next().unwrap_or("");
            json!({"type":"mcp_tool_call","id":id,"server":server,"tool":tool,"arguments":input,"status":"in_progress"})
        } else {
            json!({"type":"tool_call","id":id,"tool":name,"arguments":input,"status":"in_progress"})
        };
        self.tool_items.insert(provider.to_owned(), item.clone());
        vec![self.event(
            json!({"type":"item_started","item":item}),
            json!({"item":provider}),
            raw,
        )]
    }

    fn complete_tool(
        &mut self,
        provider: &str,
        result: &Value,
        raw: &Value,
    ) -> Option<NormalizedEvent> {
        let mut item = self.tool_items.remove(provider)?;
        let text = result
            .get("content")
            .and_then(Value::as_str)
            .or_else(|| result.pointer("/content/0/text").and_then(Value::as_str))
            .unwrap_or("");
        let is_error = result
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        match item.get("type").and_then(Value::as_str) {
            Some("command_execution") => {
                item["status"] = json!(if is_error { "failed" } else { "completed" });
                item["output"] = json!({"type":"inline","text":text});
            }
            Some("file_change") => {
                item["status"] = json!(if is_error { "failed" } else { "completed" })
            }
            Some("mcp_tool_call" | "tool_call") => {
                item["status"] = json!(if is_error { "failed" } else { "completed" });
                item["output"] = json!({"type":"text","text":text});
            }
            Some("subagent_call") => {
                let status = if is_error { "failed" } else { "completed" };
                item["status"] = json!(status);
                if let Some(states) = item["states"].as_array_mut() {
                    for state in states {
                        state["status"] = json!(status);
                    }
                }
            }
            _ => {}
        }
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        Some(self.event(
            json!({"type":"item_completed","item":item}),
            json!({"item":provider,"normalized_item":id}),
            raw,
        ))
    }

    pub fn finish_without_result(&mut self, exit_code: Option<i32>) -> Vec<NormalizedEvent> {
        if self.completed {
            return Vec::new();
        }
        self.completed = true;
        vec![NormalizedEvent::new(
            json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":{"status":"failed","error":{"type":"runner_unavailable"}},"started_at_ms":0,"completed_at_ms":null,"usage":self.token_total,"model":self.model}}),
            json!({"exit_code":exit_code}),
            None,
        )]
    }
}

pub struct ClaudeProcess {
    child: Child,
    stderr: Arc<Mutex<Vec<u8>>>,
    events: mpsc::Receiver<NormalizedEvent>,
}

impl ClaudeProcess {
    pub async fn spawn(program: &str, turn: ClaudeTurn, text: &str) -> io::Result<Self> {
        Self::spawn_with_args(program, claude_args(&turn), turn, text).await
    }

    pub async fn spawn_with_args(
        program: &str,
        args: Vec<String>,
        turn: ClaudeTurn,
        text: &str,
    ) -> io::Result<Self> {
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command
            .current_dir(turn.cwd.as_deref().unwrap_or("."))
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            let line = user_message_line(text, &turn.images);
            let written = match stdin.write_all(line.as_bytes()).await {
                Ok(()) => stdin.shutdown().await,
                Err(error) => Err(error),
            };
            match written {
                Err(error) if error.kind() != io::ErrorKind::BrokenPipe => return Err(error),
                _ => {}
            }
        }
        let stdout = child.stdout.take().expect("piped stdout");
        let stderr_stream = child.stderr.take().expect("piped stderr");
        let (tx, rx) = mpsc::channel(128);
        let stderr = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn(read_stderr(stderr_stream, stderr.clone()));
        let model = turn.model.clone().unwrap_or_else(|| "unknown".to_owned());
        tokio::spawn(read_events(stdout, tx, turn.turn_id, model));
        Ok(Self {
            child,
            stderr,
            events: rx,
        })
    }

    pub fn stderr_tail(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().unwrap()).into_owned()
    }

    pub async fn recv(&mut self) -> Option<NormalizedEvent> {
        self.events.recv().await
    }

    pub async fn wait(&mut self) -> io::Result<Option<i32>> {
        let status = self.child.wait().await?;
        Ok(status.code())
    }

    pub async fn interrupt(&mut self) -> io::Result<()> {
        if let Some(pid) = self.child.id() {
            Command::new("kill")
                .args(["-INT", &pid.to_string()])
                .status()
                .await?;
        }
        Ok(())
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

async fn read_events(
    mut stdout: ChildStdout,
    tx: mpsc::Sender<NormalizedEvent>,
    turn_id: String,
    model: String,
) {
    let mut decoder = JsonlDecoder::new();
    let mut mapper = ClaudeMapper::new(turn_id, model);
    let mut chunk = [0u8; 8192];
    loop {
        match stdout.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                for decoded in decoder.push(&chunk[..n]) {
                    match decoded {
                        Ok(value) => {
                            for event in mapper.map(&value) {
                                if tx.send(event).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(error) => {
                            let message = match error {
                                JsonlError::LineTooLong => {
                                    "Claude emitted an overlong JSONL line".to_owned()
                                }
                                JsonlError::Malformed { sample } => {
                                    format!("Malformed Claude JSONL: {sample}")
                                }
                            };
                            let _ = tx
                                .send(NormalizedEvent::new(
                                    json!({"type":"warning","message":message}),
                                    json!({}),
                                    None,
                                ))
                                .await;
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    if let Some(decoded) = decoder.finish() {
        if let Ok(value) = decoded {
            for event in mapper.map(&value) {
                let _ = tx.send(event).await;
            }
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
