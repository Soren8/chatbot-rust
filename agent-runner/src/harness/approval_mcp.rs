//! Claude permission bridge: a loopback MCP server (streamable HTTP, JSON
//! responses only) exposing the `approve` tool that Claude calls through
//! `--permission-prompt-tool mcp__chatbot__approve`. Each call is handed to
//! the session as a [`PermissionRequest`] and held open until it is answered.

use std::io;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const HEADER_LIMIT: usize = 64 * 1024;
const BODY_LIMIT: usize = 4 * 1024 * 1024;

pub struct PermissionRequest {
    pub tool_name: String,
    pub input: Value,
    /// Claude's permission result: `{"behavior":"allow","updatedInput":…}` or
    /// `{"behavior":"deny","message":…}`.
    pub reply: oneshot::Sender<Value>,
}

pub struct ApprovalServer {
    config: String,
    requests: mpsc::Receiver<PermissionRequest>,
    task: JoinHandle<()>,
}

impl ApprovalServer {
    pub async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let token = random_token()?;
        let config = json!({"mcpServers":{"chatbot":{
            "type":"http",
            "url":format!("http://127.0.0.1:{port}/mcp"),
            "headers":{"Authorization":format!("Bearer {token}")},
        }}})
        .to_string();
        let (tx, requests) = mpsc::channel(16);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(connection(stream, token.clone(), tx.clone()));
            }
        });
        Ok(Self {
            config,
            requests,
            task,
        })
    }

    /// Inline `--mcp-config` JSON naming this server.
    pub fn mcp_config(&self) -> &str {
        &self.config
    }

    pub async fn next(&mut self) -> Option<PermissionRequest> {
        self.requests.recv().await
    }
}

impl Drop for ApprovalServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn random_token() -> io::Result<String> {
    use std::io::Read;
    let mut random = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

async fn connection(
    mut stream: TcpStream,
    token: String,
    requests: mpsc::Sender<PermissionRequest>,
) {
    let Ok(Some((head, body))) = read_request(&mut stream).await else {
        return;
    };
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect::<Vec<_>>();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let (status, response) = if header("authorization") != Some(&format!("Bearer {token}")) {
        ("401 Unauthorized", None)
    } else if !request_line.starts_with("POST /mcp ") {
        ("405 Method Not Allowed", None)
    } else {
        match serde_json::from_slice::<Value>(&body) {
            Ok(message) => match handle(message, &requests).await {
                Some(reply) => ("200 OK", Some(reply)),
                None => ("202 Accepted", None),
            },
            Err(_) => (
                "400 Bad Request",
                Some(
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}),
                ),
            ),
        }
    };
    let body = response.map(|value| value.to_string()).unwrap_or_default();
    let reply = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn read_request(stream: &mut TcpStream) -> io::Result<Option<(String, Vec<u8>)>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let split = loop {
        if let Some(index) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break index;
        }
        if buffer.len() > HEADER_LIMIT {
            return Ok(None);
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..count]);
    };
    let head = String::from_utf8_lossy(&buffer[..split]).into_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if length > BODY_LIMIT {
        return Ok(None);
    }
    let mut body = buffer.split_off(split + 4);
    while body.len() < length {
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Ok(None);
        }
        body.extend_from_slice(&chunk[..count]);
    }
    body.truncate(length);
    Ok(Some((head, body)))
}

/// Answers one JSON-RPC message; notifications get no reply.
async fn handle(message: Value, requests: &mpsc::Sender<PermissionRequest>) -> Option<Value> {
    let id = message.get("id")?.clone();
    let params = &message["params"];
    let result = match message["method"].as_str().unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": params["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "chatbot", "version": env!("CARGO_PKG_VERSION")},
        }),
        "ping" => json!({}),
        "tools/list" => json!({"tools": [{
            "name": "approve",
            "description": "Asks the chatbot user to approve a tool call.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tool_name": {"type": "string"},
                    "input": {"type": "object"},
                    "tool_use_id": {"type": "string"},
                },
                "required": ["tool_name", "input"],
            },
        }]}),
        "tools/call" if params["name"] == "approve" => {
            let arguments = &params["arguments"];
            let (reply, decision) = oneshot::channel();
            let request = PermissionRequest {
                tool_name: arguments["tool_name"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                input: arguments.get("input").cloned().unwrap_or_else(|| json!({})),
                reply,
            };
            let decision = match requests.send(request).await {
                Ok(()) => decision.await.ok(),
                Err(_) => None,
            }
            .unwrap_or_else(|| json!({"behavior":"deny","message":"Approval is unavailable"}));
            json!({"content": [{"type": "text", "text": decision.to_string()}]})
        }
        _ => {
            return Some(
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}}),
            );
        }
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}
