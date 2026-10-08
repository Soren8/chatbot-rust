use crate::{
    http_error::{
        api_error, api_error_json, map_response_build_err, map_serialization_err, map_session_err,
        map_user_store_err, HttpError,
    },
    request_context::{extract_cookie, extract_csrf, DataRequestContext, VerifiedDataContext},
    services::AppServices,
};
use axum::{
    body::{self, Body},
    http::{header, Request, Response, StatusCode},
};
use chatbot_core::{
    agent_connections::MAX_BODY_BYTES,
    config::PrivacyLevel,
    workspaces::{WorkspaceError, WorkspaceRecord, WorkspaceService},
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    name: String,
    privacy: PrivacyLevel,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteInput {
    expected_revision: u64,
    confirm_name: String,
}
pub(crate) fn authorized<'a>(
    services: &AppServices,
    data: &'a DataRequestContext,
) -> Result<(VerifiedDataContext<'a>, WorkspaceService), HttpError> {
    let verified = data.require_authenticated(services.chat())?;
    let policy = chatbot_core::config::app_config()
        .external_connections
        .clone();
    if !policy.enabled
        || !policy
            .allowed_users
            .iter()
            .any(|user| user == verified.username())
    {
        return Err(api_error(StatusCode::FORBIDDEN, "workspaces_forbidden"));
    }
    let users = services
        .accounts()
        .users()
        .map_err(|err| map_user_store_err(err, "workspaces::users", "Unable to check account"))?;
    if !users
        .has_key_verifier(verified.username())
        .map_err(|err| map_user_store_err(err, "workspaces::account", "Unable to check account"))?
    {
        return Err(api_error(StatusCode::FORBIDDEN, "workspaces_forbidden"));
    }
    let workspaces = services
        .workspaces()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "workspaces_unavailable"))?;
    Ok((verified, workspaces))
}
fn csrf(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    if !services
        .identity()
        .validate_csrf_token(cookie, extract_csrf(headers))
        .map_err(|err| map_session_err(err, "workspaces::csrf"))?
    {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Invalid or missing CSRF token",
        ));
    }
    Ok(())
}
fn context(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
    cookie: Option<&str>,
) -> Result<DataRequestContext, HttpError> {
    DataRequestContext::resolve(services.identity(), headers, cookie, "workspaces::session")
}
fn mutation_context(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
) -> Result<DataRequestContext, HttpError> {
    let cookie = extract_cookie(headers);
    csrf(services, headers, cookie.as_deref())?;
    context(services, headers, cookie.as_deref())
}
pub(crate) fn map_workspace(err: WorkspaceError) -> HttpError {
    match err {
        WorkspaceError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "invalid_workspace"),
        WorkspaceError::InvalidKey => {
            api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key.")
        }
        WorkspaceError::NotFound => api_error(StatusCode::NOT_FOUND, "workspace_not_found"),
        WorkspaceError::Conflict { current_revision } => api_error_json(
            StatusCode::CONFLICT,
            json!({"error":"revision_conflict","current_revision":current_revision}),
        ),
        WorkspaceError::LimitReached => api_error(StatusCode::CONFLICT, "workspace_limit"),
        WorkspaceError::Corrupt | WorkspaceError::UnsupportedSchema | WorkspaceError::Storage => {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "workspace_storage_unavailable",
            )
        }
    }
}
async fn parse<T: for<'de> Deserialize<'de>>(body: Body) -> Result<T, HttpError> {
    let bytes = body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "workspace_body_too_large"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_workspace"))
}
fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value)
        .map_err(|err| map_serialization_err(err, "workspaces::serialize"))?;
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "workspaces::response"))
}
fn projection(record: WorkspaceRecord) -> Value {
    json!({"id":record.id,"revision":record.revision,"name":record.name,"privacy":record.privacy,"created_at_ms":record.created_at_ms})
}
pub async fn list(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let (verified, store) = authorized(&services, &data)?;
    let records = store
        .list(verified.username(), verified.key())
        .map_err(map_workspace)?;
    json_response(
        StatusCode::OK,
        json!({"workspaces":records.into_iter().map(projection).collect::<Vec<_>>()}),
    )
}
pub async fn create(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let data = mutation_context(&services, &parts.headers)?;
    let (verified, store) = authorized(&services, &data)?;
    let input: CreateInput = parse(body).await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "workspace_storage_unavailable",
            )
        })?
        .as_millis() as u64;
    let record = store
        .create(
            verified.username(),
            verified.key(),
            input.name,
            input.privacy,
            now,
        )
        .map_err(map_workspace)?;
    json_response(StatusCode::CREATED, json!({"workspace":projection(record)}))
}
pub async fn get(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let (verified, store) = authorized(&services, &data)?;
    let id = parse_id(&request.uri())?;
    let record = store
        .get(verified.username(), verified.key(), id)
        .map_err(map_workspace)?;
    json_response(StatusCode::OK, json!({"workspace":projection(record)}))
}
pub async fn delete(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let data = mutation_context(&services, &parts.headers)?;
    let (verified, store) = authorized(&services, &data)?;
    let id = parse_id(&parts.uri)?;
    let input: DeleteInput = parse(body).await?;
    let record = store
        .get(verified.username(), verified.key(), id)
        .map_err(map_workspace)?;
    if input.confirm_name != record.name {
        return Err(api_error(StatusCode::BAD_REQUEST, "confirmation_mismatch"));
    }
    if let Some(hub) = services.thread_hub() {
        if hub
            .workspace_busy(verified.username(), id)
            .await
            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_storage_unavailable"))?
        {
            return Err(api_error(StatusCode::CONFLICT, "thread_running"));
        }
    }
    store
        .delete(
            verified.username(),
            verified.key(),
            id,
            input.expected_revision,
        )
        .map_err(map_workspace)?;
    if let Some(registry) = services.runner_registry() {
        match std::fs::remove_dir_all(registry.workspace_dir(verified.username(), id)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "workspace_storage_unavailable",
                ))
            }
        }
    }
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .map_err(|err| map_response_build_err(err, "workspaces::delete"))
}
fn parse_id(uri: &axum::http::Uri) -> Result<Uuid, HttpError> {
    uri.path()
        .strip_prefix("/workspaces/")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "workspace_not_found"))
}
