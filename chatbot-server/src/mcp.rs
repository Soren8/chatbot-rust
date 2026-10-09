use std::sync::Arc;
use axum::{
    body::{self, Body},
    http::{header, Request, Response, StatusCode},
};
use chatbot_agent::{
    exec_policy::{exec_approval, AskForApproval, EffectivePolicy, ExecApproval},
    model::{CallId as AgentCallId, ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    sink::{EventSink, SinkFuture},
    tools::{ToolInvocation, ToolPayload},
};
use chatbot_core::agent_log::{ThreadId, TurnId};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::{
    http_error::{api_error, map_response_build_err, map_serialization_err, HttpError},
    request_context::{extract_cookie, DataRequestContext},
    services::AppServices,
    threads::{grants::ExecGrants, runner_tools::{self, PermissionProfile, RunnerWorkspace}},
    workspaces,
};

const TOOLS: [&str; 4] = ["read_file", "list_dir", "grep_files", "exec_command"];
const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct NullSink;

impl EventSink for NullSink {
    fn emit<'a>(&'a self, _: TurnId, _: Vec<chatbot_core::agent_thread::EventBody>) -> SinkFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn record<'a>(&'a self, _: TurnId, _: Vec<chatbot_agent::history::HistoryEntry>, _: Vec<chatbot_core::agent_thread::EventBody>) -> SinkFuture<'a> {
        Box::pin(async { Ok(()) })
    }
    fn replace<'a>(&'a self, _: TurnId, _: Vec<chatbot_agent::history::HistoryEntry>, _: Vec<chatbot_core::agent_thread::EventBody>) -> SinkFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

struct McpExec {
    direct: Arc<dyn ToolHandler>,
    policy: EffectivePolicy,
    cwd: std::path::PathBuf,
}

impl ToolHandler for McpExec {
    fn spec(&self) -> ToolSpec { self.direct.spec() }
    fn parallel_safe(&self) -> bool { false }
    fn handle(&self, call: ToolInvocation, sink: Arc<dyn EventSink>, cancel: CancellationToken) -> chatbot_agent::tools::ToolFuture {
        let argv = vec!["bash".into(), "-lc".into(), call_arguments(&call).get("cmd").and_then(Value::as_str).unwrap_or_default().to_owned()];
        let evaluation = self.policy.evaluate(&argv, &self.cwd, &self.cwd);
        match exec_approval(&evaluation, &AskForApproval::UnlessTrusted, false) {
            ExecApproval::RunSandboxed => self.direct.handle(call, sink, cancel),
            ExecApproval::Ask => Box::pin(async { chatbot_agent::tools::ToolResult { output: ToolOutputPayload::Text("command requires approval; MCP requests cannot be approved".into()), success: false } }),
            ExecApproval::Deny { reason } => Box::pin(async move { chatbot_agent::tools::ToolResult { output: ToolOutputPayload::Text(format!("exec denied: {reason}")), success: false } }),
        }
    }
}

fn call_arguments(call: &ToolInvocation) -> Value {
    match &call.payload {
        ToolPayload::Function { arguments } => serde_json::from_str(arguments).unwrap_or(Value::Null),
        ToolPayload::Custom { .. } => Value::Null,
    }
}

pub async fn handle(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = DataRequestContext::resolve(services.identity(), request.headers(), cookie.as_deref(), "workspace_mcp::session")?;
    let (verified, store) = workspaces::authorized(&services, &data)?;
    let id = request.uri().path().strip_prefix("/workspaces/").and_then(|path| path.strip_suffix("/mcp")).and_then(|value| Uuid::parse_str(value).ok()).ok_or_else(|| api_error(StatusCode::NOT_FOUND, "workspace_not_found"))?;
    store.get(verified.username(), verified.key(), id).map_err(workspaces::map_workspace)?;
    let body = body::to_bytes(request.into_body(), MAX_BODY_BYTES).await.map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "invalid_mcp_request"))?;
    let message: Value = serde_json::from_slice(&body).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_mcp_request"))?;
    let response = match message.get("method").and_then(Value::as_str).unwrap_or_default() {
        "notifications/initialized" => return Response::builder().status(StatusCode::ACCEPTED).header(header::CACHE_CONTROL, "no-store").body(Body::empty()).map_err(|err| map_response_build_err(err, "workspace_mcp::response")),
        "initialize" => json!({"jsonrpc":"2.0","id":message.get("id"),"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"workspace-mcp","version":"1.0.0"}}}),
        "ping" => json!({"jsonrpc":"2.0","id":message.get("id"),"result":{}}),
        "tools/list" => json!({"jsonrpc":"2.0","id":message.get("id"),"result":{"tools":tool_specs()}}),
        "tools/call" => call_tool(&services, verified.username(), id, &message).await,
        _ => json!({"jsonrpc":"2.0","id":message.get("id"),"error":{"code":-32601,"message":"Method not found"}}),
    };
    let bytes = serde_json::to_vec(&response).map_err(|err| map_serialization_err(err, "workspace_mcp::serialize"))?;
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/json").header(header::CACHE_CONTROL, "no-store").body(Body::from(bytes)).map_err(|err| map_response_build_err(err, "workspace_mcp::response"))
}

fn tool_specs() -> Vec<Value> {
    let mut specs = Vec::new();
    for name in TOOLS {
        let spec = if name == "exec_command" {
            json!({"type":"object","required":["cmd"],"properties":{"cmd":{"type":"string"},"workdir":{"type":"string"},"tty":{"type":"boolean"},"yield_time_ms":{"type":"integer"},"max_output_tokens":{"type":"integer"},"login":{"type":"boolean"}},"additionalProperties":false})
        } else if name == "read_file" {
            json!({"type":"object","required":["path"],"properties":{"path":{"type":"string"},"offset":{"type":"integer"},"limit":{"type":"integer"}},"additionalProperties":false})
        } else if name == "list_dir" {
            json!({"type":"object","properties":{"path":{"type":"string"},"depth":{"type":"integer"},"limit":{"type":"integer"},"include_ignored":{"type":"boolean"}},"additionalProperties":false})
        } else {
            json!({"type":"object","required":["pattern"],"properties":{"pattern":{"type":"string"},"path":{"type":"string"},"glob":{"type":"string"},"limit":{"type":"integer"}},"additionalProperties":false})
        };
        let description = match name { "read_file" => "Read a file in the workspace", "list_dir" => "List files in the workspace", "grep_files" => "Search files in the workspace", _ => "Run a shell command in the workspace" };
        specs.push(json!({"name":name,"description":description,"inputSchema":spec}));
    }
    specs
}

async fn call_tool(services: &AppServices, user: &str, id: Uuid, message: &Value) -> Value {
    let params = &message["params"];
    let name = params["name"].as_str().unwrap_or_default();
    let Some(arguments) = params.get("arguments").filter(|value| value.is_object()) else {
        return tool_result(message.get("id"), "tool arguments must be an object", true);
    };
    if !TOOLS.contains(&name) { return tool_result(message.get("id"), &format!("unknown tool: {name}"), true); }
    let Some(registry) = services.runner_registry() else { return tool_result(message.get("id"), "runner unavailable", true); };
    if !registry.allows(user) { return tool_result(message.get("id"), "runner unavailable", true); }
    let client = match registry.client().await { Ok(client) => client, Err(error) => return tool_result(message.get("id"), &format!("runner unavailable: {error}"), true) };
    let cwd = registry.workspace_dir(user, id).join("scratch");
    let thread_id = ThreadId::new();
    let workspace = RunnerWorkspace { client, cwd: cwd.clone(), thread_id, profile: PermissionProfile::ReadOnly, trusted: false, disabled_tools: Vec::new(), policy: runner_tools::effective_policy_with_user(&[], false, ""), hooks: Vec::new(), grants: Arc::new(ExecGrants::default()), git: None };
    let sink: Arc<dyn EventSink> = Arc::new(NullSink);
    let mut handler: Option<Arc<dyn ToolHandler>> = None;
    for candidate in TOOLS {
        let direct = runner_tools::direct_tool(workspace.clone(), candidate);
        let tool: Arc<dyn ToolHandler> = if candidate == "exec_command" { Arc::new(McpExec { direct: direct.clone(), policy: workspace.policy.clone(), cwd: cwd.clone() }) } else { direct };
        if candidate == name { handler = Some(tool); break; }
    }
    let Some(handler) = handler else { return tool_result(message.get("id"), "tool unavailable", true); };
    let call_id = AgentCallId(Uuid::now_v7().to_string());
    let invocation = ToolInvocation { turn_id: TurnId::new(), call_id, name: name.to_owned(), payload: ToolPayload::Function { arguments: arguments.to_string() } };
    let result = handler.handle(invocation, sink, CancellationToken::new()).await;
    let text = match result.output { ToolOutputPayload::Text(text) => text, ToolOutputPayload::Items(items) => format!("{items:?}") };
    tool_result(message.get("id"), &text, !result.success)
}

fn tool_result(id: Option<&Value>, text: &str, is_error: bool) -> Value {
    let mut result = json!({"jsonrpc":"2.0","result":{"content":[{"type":"text","text":text}]}});
    if let Some(id) = id { result["id"] = id.clone(); }
    if is_error { result["result"]["isError"] = json!(true); }
    result
}
