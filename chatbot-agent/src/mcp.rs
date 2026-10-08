//! MCP Streamable HTTP client. Production construction validates endpoint egress policy.

use std::time::Duration;

use chatbot_core::{
    agent_egress::{authorize_pins, EgressError, Resolver},
    ExternalConnectionsConfig,
};

use futures_util::StreamExt;
use reqwest::{header, Client, Response, StatusCode};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Clone)]
pub struct McpHttpConfig {
    pub name: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub bearer_token: Option<String>,
    pub startup_timeout: Duration,
    pub tool_timeout: Duration,
    pub enabled_tools: Option<Vec<String>>,
    pub disabled_tools: Vec<String>,
    pub supports_parallel_tool_calls: bool,
}

impl McpHttpConfig {
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            headers: Vec::new(),
            bearer_token: None,
            startup_timeout: Duration::from_secs(10),
            tool_timeout: Duration::from_secs(60),
            enabled_tools: None,
            disabled_tools: Vec::new(),
            supports_parallel_tool_calls: false,
        }
    }
}

#[derive(Debug, Error)]
pub enum McpError {
    #[error("MCP session expired")]
    SessionExpired,
    #[error("MCP HTTP status {status}: {message}")]
    Http { status: StatusCode, message: String },
    #[error("MCP JSON-RPC error {code}: {message}")]
    JsonRpc { code: i64, message: String },
    #[error("MCP request timed out")]
    Timeout,
    #[error("MCP request cancelled")]
    Cancelled,
    #[error("MCP protocol error: {0}")]
    Protocol(String),
    #[error("MCP endpoint rejected by egress policy: {0}")]
    Egress(#[from] EgressError),
}

#[derive(Debug, Clone, PartialEq)]
pub struct McpTool {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub read_only_hint: Option<bool>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct McpCallResult {
    pub content: Vec<Value>,
    pub structured: Option<Value>,
    pub is_error: bool,
}

impl McpCallResult {
    pub fn format_output(&self, wall: Duration) -> String {
        let text = self
            .content
            .iter()
            .filter_map(|item| {
                (item.get("type").and_then(Value::as_str) == Some("text"))
                    .then(|| item.get("text").and_then(Value::as_str))
                    .flatten()
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "Wall time: {:.4} seconds\nOutput:\n{text}",
            wall.as_secs_f64()
        )
    }
}

pub struct McpHttpClient {
    cfg: McpHttpConfig,
    http: Client,
    session_id: Option<header::HeaderValue>,
    initialized: bool,
    next_id: u64,
}

impl McpHttpClient {
    pub async fn connect(
        cfg: McpHttpConfig,
        policy: &ExternalConnectionsConfig,
        user: &str,
        resolver: impl Resolver + Send + 'static,
    ) -> Result<Self, McpError> {
        let input_url = cfg.url.clone();
        let policy = policy.clone();
        let user = user.to_owned();
        let (base, pins) = tokio::task::spawn_blocking(move || {
            authorize_pins(&policy, &user, &input_url, &resolver)
        })
        .await
        .map_err(|_| McpError::Protocol("endpoint resolution task failed".into()))??;
        let host = base.host().to_owned();
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &pins)
            .connect_timeout(Duration::from_secs(3))
            .build()
            .map_err(|error| McpError::Protocol(error.to_string()))?;
        Self::connect_unchecked(cfg, http).await
    }

    /// Connect without endpoint validation; only for explicitly isolated mock tests.
    pub async fn connect_unchecked(cfg: McpHttpConfig, http: Client) -> Result<Self, McpError> {
        let mut client = Self {
            cfg,
            http,
            session_id: None,
            initialized: false,
            next_id: 1,
        };
        let initialize = json!({
            "jsonrpc": "2.0", "id": client.id(), "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "chatbot-rust", "version": env!("CARGO_PKG_VERSION")}
            }
        });
        let id = initialize["id"].clone();
        let reply = timeout(client.cfg.startup_timeout, client.post(initialize))
            .await
            .map_err(|_| McpError::Timeout)??;
        client.session_id = reply.headers().get("Mcp-Session-Id").cloned();
        let _ = decode_response(reply, &id).await?;
        client.initialized = true;
        client
            .notify("notifications/initialized", json!({}))
            .await?;
        Ok(client)
    }

    pub fn supports_parallel_tool_calls(&self) -> bool {
        self.cfg.supports_parallel_tool_calls
    }

    pub async fn list_tools(&mut self) -> Result<Vec<McpTool>, McpError> {
        let mut cursor: Option<String> = None;
        let mut tools = Vec::new();
        loop {
            let mut params = json!({});
            if let Some(value) = &cursor {
                params["cursor"] = json!(value);
            }
            let result = self
                .request("tools/list", params, self.cfg.startup_timeout)
                .await?;
            for tool in result
                .get("tools")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if self
                    .cfg
                    .enabled_tools
                    .as_ref()
                    .is_some_and(|names| !names.iter().any(|v| v == name))
                    || self.cfg.disabled_tools.iter().any(|v| v == name)
                {
                    continue;
                }
                let schema = tool
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({"type":"object"}));
                tools.push(McpTool {
                    name: name.to_owned(),
                    description: tool
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    input_schema: sanitize_schema(schema),
                    read_only_hint: tool
                        .get("annotations")
                        .and_then(|a| a.get("readOnlyHint"))
                        .and_then(Value::as_bool),
                });
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        Ok(tools)
    }

    pub async fn call_tool(
        &mut self,
        name: &str,
        args: Value,
        cancel: CancellationToken,
    ) -> Result<McpCallResult, McpError> {
        let id = self.id();
        let body = json!({"jsonrpc":"2.0", "id":id, "method":"tools/call", "params":{"name":name,"arguments":args}});
        let request = async {
            let response = self.post(body).await?;
            decode_response(response, &id).await
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = self.notify("notifications/cancelled", json!({"requestId":id,"reason":"cancelled"})).await;
                Err(McpError::Cancelled)
            }
            result = timeout(self.cfg.tool_timeout, request) => {
                let value = result.map_err(|_| McpError::Timeout)??;
                let content = value.get("content").and_then(Value::as_array).cloned().unwrap_or_default();
                Ok(McpCallResult { content, structured: value.get("structuredContent").cloned(), is_error: value.get("isError").and_then(Value::as_bool).unwrap_or(false) })
            }
        }
    }

    pub async fn list_resources(&mut self, cursor: Option<&str>) -> Result<Value, McpError> {
        self.paged("resources/list", cursor).await
    }

    pub async fn list_resource_templates(
        &mut self,
        cursor: Option<&str>,
    ) -> Result<Value, McpError> {
        self.paged("resources/templates/list", cursor).await
    }

    pub async fn read_resource(&mut self, uri: &str) -> Result<Value, McpError> {
        self.request("resources/read", json!({"uri":uri}), self.cfg.tool_timeout)
            .await
    }

    async fn paged(&mut self, method: &str, cursor: Option<&str>) -> Result<Value, McpError> {
        let mut params = json!({});
        if let Some(cursor) = cursor {
            params["cursor"] = json!(cursor);
        }
        self.request(method, params, self.cfg.tool_timeout).await
    }

    async fn request(
        &mut self,
        method: &str,
        params: Value,
        duration: Duration,
    ) -> Result<Value, McpError> {
        let id = self.id();
        let body = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let response = timeout(duration, self.post(body))
            .await
            .map_err(|_| McpError::Timeout)??;
        decode_response(response, &id).await
    }

    async fn notify(&self, method: &str, params: Value) -> Result<(), McpError> {
        let body = json!({"jsonrpc":"2.0","method":method,"params":params});
        let response = self.post(body).await?;
        if !response.status().is_success() {
            return Err(http_error(response).await);
        }
        Ok(())
    }

    fn id(&mut self) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        json!(id)
    }

    async fn post(&self, body: Value) -> Result<Response, McpError> {
        let mut request = self
            .http
            .post(&self.cfg.url)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .json(&body);
        for (key, value) in &self.cfg.headers {
            request = request.header(key, value);
        }
        if let Some(token) = &self.cfg.bearer_token {
            request = request.bearer_auth(token);
        }
        if self.initialized {
            if let Some(session) = &self.session_id {
                request = request.header("Mcp-Session-Id", session);
            }
            request = request.header("MCP-Protocol-Version", PROTOCOL_VERSION);
        }
        let response = request
            .send()
            .await
            .map_err(|error| McpError::Protocol(error.to_string()))?;
        if !response.status().is_success() {
            if response.status() == StatusCode::NOT_FOUND && self.session_id.is_some() {
                return Err(McpError::SessionExpired);
            }
            return Err(http_error(response).await);
        }
        Ok(response)
    }
}

async fn http_error(response: Response) -> McpError {
    let status = response.status();
    let message = response.text().await.unwrap_or_default();
    McpError::Http { status, message }
}

async fn decode_response(response: Response, expected_id: &Value) -> Result<Value, McpError> {
    let is_sse = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("text/event-stream"));
    if !is_sse {
        let value: Value = response
            .json()
            .await
            .map_err(|error| McpError::Protocol(error.to_string()))?;
        return decode_rpc(value, expected_id);
    }
    let mut stream = response.bytes_stream();
    let mut buffer = Vec::new();
    let mut data_lines = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| McpError::Protocol(error.to_string()))?;
        buffer.extend_from_slice(&chunk);
        while let Some((pos, separator_len)) = buffer
            .windows(2)
            .position(|window| window == b"\n\n")
            .map(|pos| (pos, 2))
            .or_else(|| {
                buffer
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|pos| (pos, 4))
            })
        {
            let event = String::from_utf8_lossy(&buffer[..pos]).into_owned();
            buffer.drain(..pos + separator_len);
            data_lines.clear();
            for line in event.lines() {
                if let Some(data) = line.strip_prefix("data:") {
                    data_lines.push(data.strip_prefix(' ').unwrap_or(data).to_owned());
                }
            }
            if data_lines.is_empty() {
                continue;
            }
            let event_data = data_lines.join("\n");
            if let Ok(value) = serde_json::from_str::<Value>(&event_data) {
                if value.get("id") == Some(expected_id) {
                    return decode_rpc(value, expected_id);
                }
            }
        }
    }
    Err(McpError::Protocol(
        "SSE response did not contain matching JSON-RPC id".into(),
    ))
}

fn decode_rpc(value: Value, expected_id: &Value) -> Result<Value, McpError> {
    if value.get("id") != Some(expected_id) {
        return Err(McpError::Protocol(
            "JSON-RPC response id did not match request".into(),
        ));
    }
    if let Some(error) = value.get("error") {
        return Err(McpError::JsonRpc {
            code: error.get("code").and_then(Value::as_i64).unwrap_or(0),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_owned(),
        });
    }
    value
        .get("result")
        .cloned()
        .ok_or_else(|| McpError::Protocol("JSON-RPC response missing result".into()))
}

fn sanitize_schema(mut schema: Value) -> Value {
    if serde_json::to_vec(&schema).map_or(true, |bytes| bytes.len() > 64 * 1024) {
        return json!({"type":"object"});
    }
    fn strip(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.remove("$schema");
                map.remove("$id");
                for value in map.values_mut() {
                    strip(value);
                }
            }
            Value::Array(values) => {
                for value in values {
                    strip(value);
                }
            }
            _ => {}
        }
    }
    strip(&mut schema);
    schema
}
