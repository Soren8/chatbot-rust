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
use chatbot_core::agent_connections::MAX_BODY_BYTES;
use chatbot_core::github_connections::{
    GithubConnectionError, GithubConnectionInput, GithubConnectionKind, GithubConnectionPatch,
    GithubConnectionRecord, GithubConnectionService, GithubCredential,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    name: String,
    kind: String,
    account_login: String,
    token: Option<String>,
    installation_id: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchInput {
    expected_revision: u64,
    name: Option<String>,
    account_login: Option<String>,
    token: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevisionInput {
    expected_revision: u64,
}

pub(crate) fn authorized<'a>(
    services: &AppServices,
    data: &'a DataRequestContext,
) -> Result<(VerifiedDataContext<'a>, GithubConnectionService), HttpError> {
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
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "github_connections_forbidden",
        ));
    }
    let users = services.accounts().users().map_err(|err| {
        map_user_store_err(err, "github_connections::users", "Unable to check account")
    })?;
    if !users.has_key_verifier(verified.username()).map_err(|err| {
        map_user_store_err(
            err,
            "github_connections::account",
            "Unable to check account",
        )
    })? {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "github_connections_forbidden",
        ));
    }
    let connections = services
        .github_connections()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "github_connections_forbidden"))?;
    Ok((verified, connections))
}
fn csrf(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    if !services
        .identity()
        .validate_csrf_token(cookie, extract_csrf(headers))
        .map_err(|err| map_session_err(err, "github_connections::csrf"))?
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
    DataRequestContext::resolve(
        services.identity(),
        headers,
        cookie,
        "github_connections::session",
    )
}
fn mutation_context(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
) -> Result<DataRequestContext, HttpError> {
    let cookie = extract_cookie(headers);
    csrf(services, headers, cookie.as_deref())?;
    context(services, headers, cookie.as_deref())
}
pub(crate) fn map_connection(err: GithubConnectionError) -> HttpError {
    match err {
        GithubConnectionError::InvalidInput => {
            api_error(StatusCode::BAD_REQUEST, "invalid_connection_input")
        }
        GithubConnectionError::InvalidKey => {
            api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key.")
        }
        GithubConnectionError::NotFound => api_error(StatusCode::NOT_FOUND, "connection_not_found"),
        GithubConnectionError::Conflict { current_revision } => api_error_json(
            StatusCode::CONFLICT,
            json!({"error":"connection_version_conflict","current_revision":current_revision}),
        ),
        GithubConnectionError::LimitReached => {
            api_error(StatusCode::BAD_REQUEST, "connection_limit_reached")
        }
        GithubConnectionError::Corrupt
        | GithubConnectionError::UnsupportedSchema
        | GithubConnectionError::Storage => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "connection_storage_unavailable",
        ),
    }
}
async fn parse<T: for<'de> Deserialize<'de>>(body: Body) -> Result<T, HttpError> {
    let bytes = body::to_bytes(body, MAX_BODY_BYTES)
        .await
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "connection_body_too_large"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_connection_input"))
}
fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value)
        .map_err(|err| map_serialization_err(err, "github_connections::serialize"))?;
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .map_err(|err| map_response_build_err(err, "github_connections::response"))
}
fn projection(record: GithubConnectionRecord) -> Value {
    json!({"id":record.id,"revision":record.revision,"name":record.name,"kind":record.kind,"account_login":record.account_login,"installation_id":record.installation_id,"has_token":record.has_token,"last_check":Value::Null})
}
fn checked_projection(
    record: GithubConnectionRecord,
    connections: &GithubConnectionService,
    user: &str,
    key: &chatbot_core::enc_key::EncryptionKey,
) -> Result<Value, HttpError> {
    let mut value = projection(record.clone());
    value["last_check"] = connections.last_check(user, key, record.id).map_err(map_connection)?.map(|check| json!({"status":check.status,"login":check.login,"checked_at":check.checked_at})).unwrap_or(Value::Null);
    Ok(value)
}
pub async fn list(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let (verified, connections) = authorized(&services, &data)?;
    let records = connections
        .list(verified.username(), verified.key())
        .map_err(map_connection)?;
    let values = records
        .into_iter()
        .map(|record| checked_projection(record, &connections, verified.username(), verified.key()))
        .collect::<Result<Vec<_>, _>>()?;
    json_response(StatusCode::OK, json!(values))
}
pub async fn create(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let data = mutation_context(&services, &parts.headers)?;
    let (verified, connections) = authorized(&services, &data)?;
    let input: CreateInput = parse(body).await?;
    let (kind, token) = match input.kind.as_str() {
        "token" if input.installation_id.is_none() => {
            (GithubConnectionKind::Token, input.token.unwrap_or_default())
        }
        "app" if input.token.is_none() => (
            GithubConnectionKind::App {
                installation_id: input.installation_id.unwrap_or_default(),
            },
            String::new(),
        ),
        _ => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "invalid_connection_input",
            ))
        }
    };
    let record = connections
        .create(
            verified.username(),
            verified.key(),
            GithubConnectionInput {
                name: input.name,
                account_login: input.account_login,
                kind,
                token,
            },
        )
        .map_err(map_connection)?;
    json_response(StatusCode::CREATED, projection(record))
}
pub async fn update(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let data = mutation_context(&services, &parts.headers)?;
    let (verified, connections) = authorized(&services, &data)?;
    let id = parse_id(&parts.uri)?;
    let input: PatchInput = parse(body).await?;
    connections
        .credential(verified.username(), verified.key(), id)
        .map_err(map_connection)?;
    let record = connections
        .update(
            verified.username(),
            verified.key(),
            id,
            input.expected_revision,
            GithubConnectionPatch {
                name: input.name,
                account_login: input.account_login,
                token: input.token,
            },
        )
        .map_err(map_connection)?;
    checked_projection(record, &connections, verified.username(), verified.key())
        .and_then(|value| json_response(StatusCode::OK, value))
}
pub async fn delete(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let data = mutation_context(&services, &parts.headers)?;
    let (verified, connections) = authorized(&services, &data)?;
    let id = parse_id(&parts.uri)?;
    let input: RevisionInput = parse(body).await?;
    connections
        .delete(
            verified.username(),
            verified.key(),
            id,
            input.expected_revision,
        )
        .map_err(map_connection)?;
    Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .map_err(|err| map_response_build_err(err, "github_connections::delete"))
}
pub async fn check(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let data = mutation_context(&services, &parts.headers)?;
    let (verified, connections) = authorized(&services, &data)?;
    let id = parts
        .uri
        .path()
        .strip_prefix("/github_connections/")
        .and_then(|rest| rest.strip_suffix("/check"))
        .and_then(|id| id.parse().ok())
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "connection_not_found"))?;
    let input: RevisionInput = parse(body).await?;
    let user = verified.username().to_owned();
    let key = verified.key().clone();
    let (record, credential) = connections
        .credential(&user, &key, id)
        .map_err(map_connection)?;
    if record.revision != input.expected_revision {
        return Err(map_connection(GithubConnectionError::Conflict {
            current_revision: record.revision,
        }));
    }
    let login = match credential {
        GithubCredential::Installation(_) => {
            return Err(api_error(StatusCode::CONFLICT, "github_app_not_configured"))
        }
        GithubCredential::Token(token) => {
            let http = services.github_http();
            let api_base = services.github_api_base().to_owned();
            tokio::task::spawn_blocking(move || {
                chatbot_core::github::check_user_token(http.as_ref(), &api_base, &token)
            })
            .await
            .map_err(|_| api_error(StatusCode::BAD_GATEWAY, "github_check_failed"))?
        }
    };
    match login {
        Ok(login) => {
            let observation = connections
                .record_check(
                    &user,
                    &key,
                    id,
                    record.revision,
                    "ok".into(),
                    Some(login.clone()),
                )
                .map_err(map_connection)?;
            json_response(
                StatusCode::OK,
                json!({"status":"ok","login":login,"checked_at":observation.checked_at}),
            )
        }
        Err(_) => {
            let observation = connections
                .record_check(&user, &key, id, record.revision, "failed".into(), None)
                .map_err(map_connection)?;
            json_response(
                StatusCode::BAD_GATEWAY,
                json!({"error":"github_check_failed","status":"failed","checked_at":observation.checked_at}),
            )
        }
    }
}
fn parse_id<T: std::str::FromStr>(uri: &axum::http::Uri) -> Result<T, HttpError> {
    uri.path()
        .strip_prefix("/github_connections/")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "connection_not_found"))
}
