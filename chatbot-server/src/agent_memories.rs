use axum::{body::{self, Body}, http::{header, Request, Response, StatusCode}};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{agent_connections::authorize_agent, http_error::{api_error, api_error_json, map_response_build_err, map_serialization_err, HttpError}, request_context::{extract_cookie, extract_csrf, DataRequestContext}, services::AppServices};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemoriesInput { text: String }

fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value).map_err(|err| map_serialization_err(err, "agent_memories::serialize"))?;
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store").body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "agent_memories::response"))
}

pub async fn get(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = DataRequestContext::resolve(services.identity(), request.headers(), cookie.as_deref(), "agent_memories::session")?;
    let verified = authorize_agent(&services, &data, "agent_memories")?;
    let store = services.agent_memories().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_memories_unavailable"))?;
    let text = store.get(verified.username(), verified.key()).map_err(map_memories)?;
    json_response(StatusCode::OK, json!({"text":text}))
}

pub async fn put(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_memories::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_memories::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_memories")?;
    let store = services.agent_memories().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_memories_unavailable"))?;
    let bytes = body::to_bytes(body, chatbot_core::agent_memories::MAX_MEMORY_BYTES + 4096).await
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_memories_body_too_large"))?;
    let input: MemoriesInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_memories_input"))?;
    if input.text.len() > chatbot_core::agent_memories::MAX_MEMORY_BYTES {
        return Err(api_error(StatusCode::BAD_REQUEST, "agent_memories_too_large"));
    }
    store.put(verified.username(), verified.key(), &input.text).map_err(map_memories)?;
    json_response(StatusCode::OK, json!({"text":input.text}))
}

fn map_memories(error: chatbot_core::agent_memories::AgentMemoriesError) -> HttpError {
    use chatbot_core::agent_memories::AgentMemoriesError;
    match error {
        AgentMemoriesError::InvalidKey => api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key."),
        AgentMemoriesError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "agent_memories_too_large"),
        AgentMemoriesError::Corrupt | AgentMemoriesError::UnsupportedSchema | AgentMemoriesError::Storage => api_error_json(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"agent_memories_storage_unavailable"})),
    }
}
