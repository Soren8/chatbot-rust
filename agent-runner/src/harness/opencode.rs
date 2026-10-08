use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::sync::mpsc;

pub use super::NormalizedEvent;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseError {
    Malformed(String),
}

pub struct SseDecoder {
    buffer: Vec<u8>,
    data: Vec<String>,
}

impl Default for SseDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDecoder {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            data: Vec::new(),
        }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<Result<Value, SseError>> {
        self.buffer.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(pos) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let mut line = self.buffer.drain(..=pos).collect::<Vec<_>>();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            self.consume_line(&line, &mut out);
        }
        out
    }

    fn consume_line(&mut self, bytes: &[u8], out: &mut Vec<Result<Value, SseError>>) {
        if bytes.is_empty() {
            if !self.data.is_empty() {
                let text = self.data.join("\n");
                self.data.clear();
                out.push(
                    serde_json::from_str(&text)
                        .map_err(|error| SseError::Malformed(error.to_string())),
                );
            }
            return;
        }
        if bytes[0] == b':' {
            return;
        }
        let line = String::from_utf8_lossy(bytes);
        if let Some(data) = line.strip_prefix("data:") {
            self.data
                .push(data.strip_prefix(' ').unwrap_or(data).to_owned());
        }
    }

    pub fn finish(&mut self) -> Vec<Result<Value, SseError>> {
        let mut out = Vec::new();
        if !self.buffer.is_empty() {
            let line = std::mem::take(&mut self.buffer);
            self.consume_line(&line, &mut out);
        }
        if !self.data.is_empty() {
            let text = self.data.join("\n");
            self.data.clear();
            out.push(
                serde_json::from_str(&text).map_err(|error| SseError::Malformed(error.to_string())),
            );
        }
        self.consume_line(&[], &mut out);
        out
    }
}

pub struct OpenCodeMapper {
    turn_id: String,
    session_id: String,
    item_ids: HashMap<String, String>,
    text_snapshots: HashMap<String, String>,
    started: HashMap<String, Value>,
    next_item: u64,
    completed: bool,
}

impl OpenCodeMapper {
    pub fn new(turn_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            turn_id: turn_id.into(),
            session_id: session_id.into(),
            item_ids: HashMap::new(),
            text_snapshots: HashMap::new(),
            started: HashMap::new(),
            next_item: 0,
            completed: false,
        }
    }

    fn provider(&self, event: &Value, message: &str, part: &str) -> Value {
        json!({"opencode_session":event.pointer("/properties/sessionID").cloned().unwrap_or(json!(self.session_id)),"opencode_message":message,"opencode_part":part})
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

    fn event(&self, body: Value, ids: Value, raw: &Value) -> NormalizedEvent {
        NormalizedEvent::new(body, ids, Some(raw.clone()))
    }

    pub fn map(&mut self, event: &Value) -> Vec<NormalizedEvent> {
        let kind = event["type"].as_str().unwrap_or_default();
        let props = &event["properties"];
        if let Some(session) = props["sessionID"].as_str() {
            if session != self.session_id {
                return Vec::new();
            }
        }
        let mut out = Vec::new();
        match kind {
            "message.part.updated" => {
                let part = &props["part"];
                let part_id = part["id"].as_str().unwrap_or_default();
                let message_id = part["messageID"]
                    .as_str()
                    .or_else(|| props["messageID"].as_str())
                    .unwrap_or_default();
                let key = if part_id.is_empty() {
                    message_id
                } else {
                    part_id
                };
                let type_name = part["type"].as_str().unwrap_or_default();
                let id = self.item_id(key);
                match type_name {
                    "text" => {
                        let text = part["text"].as_str().unwrap_or_default();
                        if !self.started.contains_key(key) {
                            let item = json!({"type":"agent_message","id":id,"text":""});
                            self.started.insert(key.to_owned(), item.clone());
                            out.push(self.event(
                                json!({"type":"item_started","item":item}),
                                self.provider(event, message_id, part_id),
                                event,
                            ));
                        }
                        let previous = self.text_snapshots.get(key).cloned().unwrap_or_default();
                        let delta = text.strip_prefix(&previous).unwrap_or(text);
                        self.text_snapshots.insert(key.to_owned(), text.to_owned());
                        if !delta.is_empty() {
                            out.push(self.event(
                                json!({"type":"agent_message_delta","item_id":id,"delta":delta}),
                                self.provider(event, message_id, part_id),
                                event,
                            ));
                        }
                    }
                    "reasoning" => {
                        if !self.started.contains_key(key) {
                            let item = json!({"type":"reasoning","id":id,"summary":part["text"],"content":part["text"]});
                            self.started.insert(key.to_owned(), item.clone());
                            out.push(self.event(
                                json!({"type":"item_started","item":item}),
                                self.provider(event, message_id, part_id),
                                event,
                            ));
                        }
                    }
                    "tool" => {
                        let tool = part["tool"].as_str().unwrap_or("tool");
                        let state = &part["state"];
                        let status = state["status"].as_str().unwrap_or("pending");
                        let item = match tool {
                            "bash" => {
                                json!({"type":"command_execution","id":id,"command":state["input"]["command"],"cwd":state["input"]["cwd"],"source":"agent","tty":false,"status":status,"output":{"type":"inline","text":state["output"].as_str().unwrap_or("")},"exit_code":state.get("exitCode"),"sandbox":{"profile":"default","network":false}})
                            }
                            "edit" | "write" | "patch" => {
                                json!({"type":"file_change","id":id,"changes":[{"path":state["input"]["filePath"],"kind":tool,"content":state["input"]["content"]}],"status":status})
                            }
                            _ => {
                                json!({"type":"mcp_tool_call","id":id,"server":"opencode","tool":tool,"arguments":state["input"],"status":status})
                            }
                        };
                        if !self.started.contains_key(key) {
                            self.started.insert(key.to_owned(), item.clone());
                            out.push(self.event(
                                json!({"type":"item_started","item":item}),
                                self.provider(event, message_id, part_id),
                                event,
                            ));
                        }
                        if status == "completed" || status == "error" {
                            let mut complete = item;
                            if complete["type"] == "command_execution" {
                                complete["status"] = json!(status);
                            }
                            self.started.remove(key);
                            out.push(self.event(
                                json!({"type":"item_completed","item":complete}),
                                self.provider(event, message_id, part_id),
                                event,
                            ));
                        }
                    }
                    _ => {}
                }
            }
            "todo.updated" => {
                let plan_id = self.item_id("plan");
                out.push(self.event(json!({"type":"item_updated","item":{"type":"plan","id":plan_id,"steps":props.get("todos").or_else(|| props.get("todo")).cloned().unwrap_or(Value::Null)}}), self.provider(event, "", ""), event));
            }
            "permission.updated" | "permission.asked" => {
                let permission_id = props
                    .get("id")
                    .or_else(|| props.pointer("/permission/id"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let mut body = json!({"type":"approval_requested","kind":"other","request_id":permission_id,"permission_id":permission_id,"params":props});
                let patterns = props["patterns"]
                    .as_array()
                    .map(|patterns| {
                        patterns
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                match props["permission"].as_str() {
                    Some("bash") => {
                        body["kind"] = json!("exec");
                        body["params"] = json!({"command":props["metadata"]["command"].as_str().unwrap_or(&patterns)});
                    }
                    Some("edit") => {
                        body["kind"] = json!("patch");
                        body["params"] = json!({});
                        body["changes"] = json!([{"path":props["metadata"]["filepath"].as_str().unwrap_or(&patterns),"kind":{"type":"update"},"unified_diff":props["metadata"]["diff"].as_str().unwrap_or("")}]);
                    }
                    _ => {}
                }
                out.push(self.event(body, self.provider(event, "", ""), event));
            }
            "session.idle" => {
                self.completed = true;
                out.push(self.event(json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":{"status":"completed"},"started_at_ms":0,"completed_at_ms":null,"usage":{"input":0,"cached_input":0,"cache_write_input":0,"output":0,"reasoning_output":0},"model":"unknown"}}), self.provider(event, "", ""), event));
            }
            "session.error" => {
                self.completed = true;
                let message = props
                    .pointer("/error/message")
                    .or_else(|| props.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("OpenCode session failed");
                out.push(self.event(json!({"type":"turn_completed","turn":{"id":self.turn_id,"ordinal":0,"status":{"status":"failed","error":{"type":"runner_unavailable","message":message}},"started_at_ms":0,"completed_at_ms":null,"usage":{"input":0,"cached_input":0,"cache_write_input":0,"output":0,"reasoning_output":0},"model":"unknown"}}), self.provider(event, "", ""), event));
            }
            "server.connected" | "message.updated" => {}
            _ => {}
        }
        out
    }
}

/// `prompt_async` body: the text, then each image as a `file` part.
pub fn prompt_body(text: &str, images: &[String], model: Option<Value>) -> Value {
    let mut parts = vec![json!({"type":"text","text":text})];
    parts.extend(
        images
            .iter()
            .map(|url| json!({"type":"file","mime":image_mime(url),"url":url})),
    );
    let mut body = json!({"parts":parts});
    if let Some(model) = model {
        body["model"] = model;
    }
    body
}

fn image_mime(url: &str) -> String {
    if let Some(mime) = url
        .strip_prefix("data:")
        .and_then(|data| data.split([';', ',']).next())
        .filter(|mime| mime.starts_with("image/"))
    {
        return mime.to_owned();
    }
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let extension = path.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase());
    match extension.as_deref() {
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        _ => "image/png",
    }
    .to_owned()
}

#[derive(Clone)]
pub struct OpenCodeClient {
    pub base: String,
    pub password: Option<String>,
    pub http: reqwest::Client,
}

impl OpenCodeClient {
    pub fn new(base: impl Into<String>, password: Option<String>) -> Self {
        Self {
            base: base.into().trim_end_matches('/').to_owned(),
            password,
            http: reqwest::Client::new(),
        }
    }
    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let request = self.http.request(method, format!("{}{}", self.base, path));
        if let Some(password) = &self.password {
            request.basic_auth("opencode", Some(password))
        } else {
            request
        }
    }
    pub async fn health(&self) -> Result<Value, reqwest::Error> {
        self.request(reqwest::Method::GET, "/global/health")
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
    }
    pub async fn create_session(&self, title: &str) -> Result<String, reqwest::Error> {
        Ok(self
            .request(reqwest::Method::POST, "/session")
            .json(&json!({"title":title}))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?["id"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }
    pub async fn prompt_async(
        &self,
        session: &str,
        text: &str,
        images: &[String],
        model: Option<Value>,
    ) -> Result<(), reqwest::Error> {
        let body = prompt_body(text, images, model);
        self.request(
            reqwest::Method::POST,
            &format!("/session/{session}/prompt_async"),
        )
        .json(&body)
        .send()
        .await?
        .error_for_status()?;
        Ok(())
    }
    pub async fn abort(&self, session: &str) -> Result<(), reqwest::Error> {
        self.request(reqwest::Method::POST, &format!("/session/{session}/abort"))
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
    pub async fn respond_permission(
        &self,
        session: &str,
        permission_id: &str,
        response: &str,
    ) -> Result<(), reqwest::Error> {
        self.request(
            reqwest::Method::POST,
            &format!("/session/{session}/permissions/{permission_id}"),
        )
        .json(&json!({"response":response}))
        .send()
        .await?
        .error_for_status()?;
        Ok(())
    }
    pub async fn events(
        &self,
    ) -> Result<impl Stream<Item = Result<Value, io::Error>>, reqwest::Error> {
        let response = self
            .request(reqwest::Method::GET, "/event")
            .send()
            .await?
            .error_for_status()?;
        let stream = response
            .bytes_stream()
            .map(|result| result.map_err(|error| io::Error::other(error.to_string())));
        Ok(SseStream {
            stream: Box::pin(stream),
            decoder: SseDecoder::new(),
            pending: VecDeque::new(),
        })
    }
}

struct SseStream<S> {
    stream: Pin<Box<S>>,
    decoder: SseDecoder,
    pending: VecDeque<Value>,
}
impl<S> Stream for SseStream<S>
where
    S: Stream<Item = Result<bytes::Bytes, io::Error>>,
{
    type Item = Result<Value, io::Error>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(value) = self.pending.pop_front() {
            return Poll::Ready(Some(Ok(value)));
        }
        loop {
            match self.stream.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(bytes))) => {
                    for result in self.decoder.push(&bytes) {
                        match result {
                            Ok(value) => self.pending.push_back(value),
                            Err(error) => {
                                return Poll::Ready(Some(Err(io::Error::other(format!(
                                    "{error:?}"
                                )))))
                            }
                        }
                    }
                    if let Some(value) = self.pending.pop_front() {
                        return Poll::Ready(Some(Ok(value)));
                    }
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(None) => {
                    for result in self.decoder.finish() {
                        if let Ok(value) = result {
                            self.pending.push_back(value);
                        }
                    }
                    return Poll::Ready(self.pending.pop_front().map(Ok));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

pub struct OpenCodeSession {
    events: mpsc::Receiver<NormalizedEvent>,
    client: OpenCodeClient,
    session_id: String,
}
impl OpenCodeSession {
    pub async fn start(
        client: OpenCodeClient,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        text: impl Into<String>,
        images: Vec<String>,
        model: Option<Value>,
    ) -> Result<Self, reqwest::Error> {
        let session_id = session_id.into();
        let (tx, events_rx) = mpsc::channel(128);
        let mut stream = client.events().await?;
        let client_task = client.clone();
        let session_task = session_id.clone();
        let turn_id = turn_id.into();
        let text = text.into();
        tokio::spawn(async move {
            let mut mapper = OpenCodeMapper::new(turn_id, session_task.clone());
            let mut connected = false;
            while let Some(Ok(event)) = stream.next().await {
                if !connected {
                    if event["type"] != "server.connected" {
                        continue;
                    }
                    connected = true;
                    if let Err(error) = client_task
                        .prompt_async(&session_task, &text, &images, model.clone())
                        .await
                    {
                        let failure = json!({"type":"session.error","properties":{"sessionID":session_task,"error":{"message":error.to_string()}}});
                        for normalized in mapper.map(&failure) {
                            let _ = tx.send(normalized).await;
                        }
                        return;
                    }
                }
                for mut normalized in mapper.map(&event) {
                    // Only exec and patch permissions reach the user; the rest
                    // are rejected here, as the Codex adapter declines them.
                    if normalized.body["type"] == "approval_requested"
                        && normalized.body["kind"] == "other"
                    {
                        let permission = normalized.body["request_id"]
                            .as_str()
                            .unwrap_or_default()
                            .to_owned();
                        let _ = client_task
                            .respond_permission(&session_task, &permission, "reject")
                            .await;
                        normalized.body = json!({"type":"warning","message":format!("Rejected OpenCode {} permission", normalized.body["params"]["permission"].as_str().unwrap_or("unknown"))});
                    }
                    let done = normalized.body["type"] == "turn_completed";
                    if tx.send(normalized).await.is_err() || done {
                        return;
                    }
                }
            }
        });
        Ok(Self {
            events: events_rx,
            client,
            session_id,
        })
    }
    pub async fn recv(&mut self) -> Option<NormalizedEvent> {
        self.events.recv().await
    }
    pub async fn interrupt(&self) -> Result<(), reqwest::Error> {
        self.client.abort(&self.session_id).await
    }
    /// Answers a permission with the decision vocabulary the control plane
    /// uses for Codex (`accept`, `acceptForSession`, `decline`, `cancel`).
    pub async fn answer(&self, permission_id: &str, answer: &Value) -> Result<(), reqwest::Error> {
        let response = match answer["decision"].as_str() {
            Some("accept") => "once",
            Some("acceptForSession") => "always",
            _ => "reject",
        };
        self.client
            .respond_permission(&self.session_id, permission_id, response)
            .await
    }
}
