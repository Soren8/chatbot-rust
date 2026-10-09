use chatbot_core::{agent_log::{RequestId, ThreadId}, agent_thread::EventBody};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{future::Future, pin::Pin, sync::Arc};

use axum::{body::{self, Body}, http::{header, Request, Response, StatusCode}};

use crate::{
    agent_connections::authorize_agent,
    http_error::{api_error, api_error_json, map_response_build_err, map_serialization_err, HttpError},
    request_context::{extract_cookie, extract_csrf, DataRequestContext},
    services::AppServices,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PushPayload {
    pub kind: &'static str,
    pub thread_id: ThreadId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<RequestId>,
}

pub trait PushSender: Send + Sync {
    fn send<'a>(&'a self, token: &'a str, payload: PushPayload) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

pub struct NoopPushSender;

impl PushSender for NoopPushSender {
    fn send<'a>(&'a self, _token: &'a str, _payload: PushPayload) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceInput {
    platform: String,
    token: String,
}

fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value).map_err(|err| map_serialization_err(err, "agent_push::serialize"))?;
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store").body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "agent_push::response"))
}

pub async fn register(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_push::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_push::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_push")?;
    let store = services.agent_push().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_push_unavailable"))?;
    let bytes = body::to_bytes(body, 8192).await.map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_push_body_too_large"))?;
    let input: DeviceInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_push_input"))?;
    store.register(verified.username(), verified.key(), &input.platform, &input.token).map_err(map_push)?;
    json_response(StatusCode::OK, json!({"registered":true}))
}

pub async fn remove(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_push::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_push::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_push")?;
    let store = services.agent_push().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_push_unavailable"))?;
    let bytes = body::to_bytes(body, 8192).await.map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_push_body_too_large"))?;
    let input: DeviceInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_push_input"))?;
    store.remove(verified.username(), verified.key(), &input.token).map_err(map_push)?;
    json_response(StatusCode::OK, json!({"removed":true}))
}

fn map_push(error: chatbot_core::agent_push::AgentPushError) -> HttpError {
    use chatbot_core::agent_push::AgentPushError;
    match error {
        AgentPushError::InvalidKey => api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key."),
        AgentPushError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "invalid_agent_push_input"),
        AgentPushError::Corrupt | AgentPushError::UnsupportedSchema | AgentPushError::Storage => api_error_json(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"agent_push_storage_unavailable"})),
    }
}

pub(crate) fn notify_event(
    tokens: Arc<[String]>,
    sender: Arc<dyn PushSender>,
    event: &EventBody,
    thread_id: ThreadId,
) {
    let (kind, request_id) = match event {
        EventBody::ApprovalRequested { request } => ("approval", Some(request.id)),
        EventBody::UserInputRequested { request_id, .. } => ("question", Some(*request_id)),
        EventBody::TurnCompleted { turn } => match &turn.status {
            chatbot_core::agent_thread::TurnStatus::Failed(_) => ("failed", None),
            chatbot_core::agent_thread::TurnStatus::Completed => ("done", None),
            _ => return,
        },
        _ => return,
    };
    let payload = PushPayload { kind, thread_id, request_id };
    tokio::spawn(async move {
        for token in tokens.iter() {
            sender.send(token, payload.clone()).await;
        }
    });
}
