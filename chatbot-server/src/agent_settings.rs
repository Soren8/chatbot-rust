use axum::{body::{self, Body}, http::{header, Request, Response, StatusCode}};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{agent_connections::authorize_agent, http_error::{api_error, api_error_json, map_response_build_err, map_serialization_err, HttpError}, request_context::{extract_cookie, extract_csrf, DataRequestContext}, services::AppServices};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsInput {
    #[serde(flatten)]
    settings: chatbot_core::agent_settings::UserAgentSettings,
}

fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value).map_err(|err| map_serialization_err(err, "agent_settings::serialize"))?;
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store").body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "agent_settings::response"))
}

pub async fn get(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = DataRequestContext::resolve(services.identity(), request.headers(), cookie.as_deref(), "agent_settings::session")?;
    let verified = authorize_agent(&services, &data, "agent_settings")?;
    let settings = services.agent_settings().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_settings_unavailable"))?;
    let settings = settings.get(verified.username(), verified.key()).map_err(map_settings)?;
    json_response(StatusCode::OK, serde_json::to_value(settings).map_err(|err| map_serialization_err(err, "agent_settings::serialize"))?)
}

pub async fn put(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let cookie = extract_cookie(&parts.headers);
    let data = DataRequestContext::resolve(services.identity(), &parts.headers, cookie.as_deref(), "agent_settings::session")?;
    if !services.identity().validate_csrf_token(cookie.as_deref(), extract_csrf(&parts.headers))
        .map_err(|err| crate::http_error::map_session_err(err, "agent_settings::csrf"))? {
        return Err(api_error(StatusCode::UNAUTHORIZED, "Invalid or missing CSRF token"));
    }
    let verified = authorize_agent(&services, &data, "agent_settings")?;
    let settings = services.agent_settings().ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_settings_unavailable"))?;
    let bytes = body::to_bytes(body, chatbot_core::agent_settings::MAX_SETTINGS_BYTES + 4096).await
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "agent_settings_too_large"))?;
    let input: SettingsInput = serde_json::from_slice(&bytes).map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_agent_settings_input"))?;
    if bytes.len() > chatbot_core::agent_settings::MAX_SETTINGS_BYTES {
        return Err(api_error(StatusCode::BAD_REQUEST, "agent_settings_too_large"));
    }
    settings.put(verified.username(), verified.key(), &input.settings).map_err(map_settings)?;
    json_response(StatusCode::OK, serde_json::to_value(input.settings).map_err(|err| map_serialization_err(err, "agent_settings::serialize"))?)
}

fn map_settings(error: chatbot_core::agent_settings::AgentSettingsError) -> HttpError {
    use chatbot_core::agent_settings::AgentSettingsError;
    match error {
        AgentSettingsError::InvalidKey => api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key."),
        AgentSettingsError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "agent_settings_too_large"),
        AgentSettingsError::InvalidProfile => api_error(StatusCode::BAD_REQUEST, "invalid_agent_settings_profile"),
        AgentSettingsError::Corrupt | AgentSettingsError::UnsupportedSchema | AgentSettingsError::Storage => api_error_json(StatusCode::INTERNAL_SERVER_ERROR, json!({"error":"agent_settings_storage_unavailable"})),
    }
}
