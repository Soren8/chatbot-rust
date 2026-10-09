use axum::{body::{self, Body}, http::{header, Request, Response, StatusCode}};
use chatbot_agent::exec_policy::Policy;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{agent_connections::authorize_agent, http_error::{api_error, api_error_json, map_response_build_err, map_serialization_err, HttpError}, request_context::{extract_cookie, extract_csrf, DataRequestContext}, services::AppServices};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesInput { text: String }

fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value).map_err(|err| map_serialization_err(err, "agent_rules::serialize"))?;
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store").body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "agent_rules::response"))
}

pub async fn get(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = DataRequestContext::resolve(services.identity(), request.headers(), cookie.as_deref(), "agent_rules::session")?;
    let verified = authorize_agent(&services, &data, "agent_rules")?;
    let rules = services.agent_rules().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_rules_unavailable"))?;
    let text = rules.get(verified.username(), verified.key()).map_err(map_rules)?;
    json_response(StatusCode::OK, json!({"text":text}))
}

pub async fn put(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_rules::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_rules::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_rules")?;
    let rules = services.agent_rules().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_rules_unavailable"))?;
    let bytes = body::to_bytes(body, chatbot_core::agent_rules::MAX_RULE_BYTES + 4096).await
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_rules_body_too_large"))?;
    let input: RulesInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_rules_input"))?;
    if input.text.len() > chatbot_core::agent_rules::MAX_RULE_BYTES {
        return Err(api_error(StatusCode::PAYLOAD_TOO_LARGE, "agent_rules_body_too_large"));
    }
    if let Err(error) = Policy::parse(&input.text) {
        return json_response(StatusCode::BAD_REQUEST, json!({"error":"invalid_agent_rules","line":error.line,"message":error.to_string()}));
    }
    rules.put(verified.username(), verified.key(), &input.text).map_err(map_rules)?;
    json_response(StatusCode::OK, json!({"text":input.text}))
}

fn map_rules(error: chatbot_core::agent_rules::AgentRulesError) -> HttpError {
    use chatbot_core::agent_rules::AgentRulesError;
    match error {
        AgentRulesError::InvalidKey => api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key."),
        AgentRulesError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "invalid_agent_rules"),
        AgentRulesError::Corrupt | AgentRulesError::UnsupportedSchema | AgentRulesError::Storage => api_error_json(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"agent_rules_storage_unavailable"})),
    }
}
