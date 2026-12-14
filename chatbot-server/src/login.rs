use std::{collections::HashMap, sync::OnceLock};

use axum::{
    body::{self, Body},
    extract::{Extension, Path},
    http::{header, HeaderValue, Request, Response, StatusCode},
    Json,
};
use chatbot_core::{
    account_service::AccountService, config_source::ConfigSource, remember_store,
    user_store::{normalise_username, UserStoreError},
};
use minijinja::{context, AutoEscape, Environment};
use serde_json::json;
use serde_urlencoded::from_bytes;
use tracing::warn;
use zeroize::Zeroizing;

use crate::home::page_response_builder;
use crate::http_error::{
    api_error, log_and_api_error, map_body_read_err, map_form_parse_err, map_response_build_err,
    map_session_err, map_user_store_err, HttpError,
};
use crate::services::AppServices;

const INVALID_CREDENTIALS: &str = "Invalid credentials";

pub async fn handle_get_salt(
    Path(username): Path<String>,
    Extension(services): Extension<AppServices>,
) -> Result<Json<serde_json::Value>, HttpError> {
    if normalise_username(&username).is_err() {
        return Err(api_error(StatusCode::BAD_REQUEST, "Invalid username"));
    }
    let store = services.accounts().users().map_err(|err| {
        map_user_store_err(err, "login::get_salt", "Unable to log in")
    })?;
    let salt = store
        .get_client_salt(&username)
        .map_err(|err| map_user_store_err(err, "login::get_salt", "Unable to log in"))?;
    Ok(Json(json!({ "salt": salt })))
}

pub async fn handle_login_get(
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let identity = AppServices::from_extensions(request.extensions())
        .identity()
        .clone();
    let cookie_header = crate::request_context::extract_cookie(request.headers());

    let bootstrap = identity
        .prepare_home_context(cookie_header.as_deref())
        .map_err(|err| map_session_err(err, "login::get"))?;

    let html = render_login_template(&bootstrap.csrf_token).map_err(|err| {
        log_and_api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "template error",
            "login::get::render",
            err,
        )
    })?;

    build_login_response(html, bootstrap.set_cookie)
}

pub async fn handle_login_post(
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let accounts = services.accounts().clone();
    let headers = parts.headers;

    let cookie_header = crate::request_context::extract_cookie(&headers);

    let body_bytes = body::to_bytes(body, 64 * 1024)
        .await
        .map_err(|err| map_body_read_err(err, "login::post"))?;

    let mut form: HashMap<String, String> =
        from_bytes(&body_bytes).map_err(|err| map_form_parse_err(err, "login::post"))?;

    let storage_key = form.remove("storage_key").map(Zeroizing::new);
    let username_raw = form.get("username").map(|s| s.trim()).unwrap_or("");
    let password = form.get("password").map(|s| s.as_str()).unwrap_or("");
    let csrf_token = form.get("csrf_token").map(|s| s.as_str());
    let remember_me = matches!(
        form.get("remember_me").map(|s| s.as_str()),
        Some("on") | Some("true") | Some("1")
    );

    if username_raw.is_empty() || password.is_empty() {
        return invalid_credentials();
    }

    let csrf_valid = identity
        .validate_csrf_token(cookie_header.as_deref(), csrf_token)
        .map_err(|err| map_session_err(err, "login::post::csrf"))?;

    if !csrf_valid {
        return Ok(Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, "/login")
            .body(Body::empty())
            .unwrap());
    }

    let username = match normalise_username(username_raw) {
        Ok(value) => value,
        Err(_) => return invalid_credentials(),
    };

    let store = accounts.users().map_err(|err| {
        map_user_store_err(err, "login::post", "Unable to log in")
    })?;

    // bcrypt verify and PBKDF2 derivation take ~100-300 ms of CPU; keep them
    // off the async worker so streams sharing it keep flowing.
    let blocking_username = username.clone();
    let blocking_password = password.to_owned();
    let supplied_key = storage_key.map(|key| Zeroizing::new(key.trim().as_bytes().to_vec()));
    let verified = tokio::task::spawn_blocking(
        move || -> Result<Option<Zeroizing<Vec<u8>>>, UserStoreError> {
            let username = blocking_username;
            let password = blocking_password.as_str();
            if !store.validate_user(&username, password)? {
                return Ok(None);
            }

            // An absent or empty storage key means the same thing: derive it from
            // the password. Only a non-empty supplied key is used as-is.
            let encryption_key = match supplied_key {
                Some(key) if !key.is_empty() => key,
                _ => Zeroizing::new(store.derive_encryption_key(&username, password)?),
            };

            match store.ensure_key_verifier(&username, encryption_key.as_slice()) {
                Ok(()) => Ok(Some(encryption_key)),
                Err(UserStoreError::Crypto(msg)) if msg == "Encryption key mismatch" => Ok(None),
                Err(err) => Err(err),
            }
        },
    )
    .await
    .map_err(|err| {
        log_and_api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to log in",
            "login::post::verify",
            err,
        )
    })?
    .map_err(|err| map_user_store_err(err, "login::post", "Unable to log in"))?;

    let Some(encryption_key) = verified else {
        let ip = crate::request_context::get_ip(&headers, &parts.extensions);
        tracing::info!(username = %username, ip = %ip, "Login failed");
        return invalid_credentials();
    };

    let finalize = identity
        .finalize_login(cookie_header.as_deref(), &username)
        .map_err(|err| map_session_err(err, "login::post::finalize"))?;

    let ip = crate::request_context::get_ip(&headers, &parts.extensions);
    tracing::info!(username = %username, ip = %ip, "Login successful");

    let mut response = Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, HeaderValue::from_static("/"));

    match HeaderValue::from_str(&finalize.set_cookie) {
        Ok(value) => {
            response = response.header(header::SET_COOKIE, value);
        }
        Err(err) => {
            return Err(log_and_api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "session error",
                "login::post::set_cookie",
                err,
            ));
        }
    }

    if remember_me {
        let account_tok = remember_store::extract_account_token(cookie_header.as_deref(), &username);
        let presented = account_tok.or_else(|| {
            let last = remember_store::extract_token(cookie_header.as_deref())?;
            let store = accounts.remember().ok()?;
            if store.peek_username(Some(&last)).as_deref() == Some(username.as_str()) {
                Some(last)
            } else {
                None
            }
        });
        match issue_remember_cookies(
            &accounts,
            &username,
            presented.as_deref(),
            &services.config_source(),
        ) {
            Ok(set_cookies) => {
                for set_cookie in set_cookies {
                    if let Ok(value) = HeaderValue::from_str(&set_cookie) {
                        response = response.header(header::SET_COOKIE, value);
                    }
                }
            }
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "failed to persist remember token; continuing login without it"
                );
            }
        }
    } else {
        // Unchecked "remember this computer": revoke this account's family only.
        let last = remember_store::extract_token(cookie_header.as_deref());
        let account = remember_store::extract_account_token(cookie_header.as_deref(), &username);
        let last_belongs = match accounts.remember() {
            Ok(store) => store.peek_username(last.as_deref()).as_deref() == Some(username.as_str()),
            Err(_) => false,
        } || (account.is_some() && account == last);
        if let Ok(store) = accounts.remember() {
            store.revoke(account.as_deref());
            if last_belongs {
                store.revoke(last.as_deref());
            }
        }
        // Each emitted clear cookie resolves CSRF at its own site, like the
        // original per-build reads.
        let request_config = services.config_source();
        if last_belongs {
            if let Ok(value) = HeaderValue::from_str(
                &remember_store::build_clear_cookie_with_csrf(request_config.csrf()),
            ) {
                response = response.header(header::SET_COOKIE, value);
            }
        }
        if let Ok(value) = HeaderValue::from_str(
            &remember_store::build_account_clear_cookie_with_csrf(
                &username,
                request_config.csrf(),
            ),
        ) {
            response = response.header(header::SET_COOKIE, value);
        }
    }

    if let Ok(key_str) = std::str::from_utf8(encryption_key.as_slice()) {
        let max_age = if remember_me {
            remember_store::REMEMBER_MAX_AGE_SECS
        } else {
            services.config_source().session_timeout().max(60)
        };
        response = attach_enc_key_cookies(
            response,
            &username,
            key_str,
            max_age,
            remember_me,
            &services.config_source(),
        );
    }

    response
        .body(Body::empty())
        .map_err(|err| map_response_build_err(err, "login::post::redirect"))
}

/// Attach enc-key cookies, resolving CSRF separately at each emit site like
/// the original per-build reads (two reads when both cookies emit).
fn attach_enc_key_cookies(
    mut builder: axum::http::response::Builder,
    username: &str,
    key_str: &str,
    max_age: u64,
    persist_account: bool,
    config: &ConfigSource,
) -> axum::http::response::Builder {
    for cookie in enc_key_set_cookies(username, key_str, max_age, persist_account, config) {
        if let Ok(value) = HeaderValue::from_str(&cookie) {
            builder = builder.header(header::SET_COOKIE, value);
        }
    }
    builder
}

fn enc_key_set_cookies(
    username: &str,
    key_str: &str,
    max_age: u64,
    persist_account: bool,
    config: &ConfigSource,
) -> Vec<String> {
    let last = crate::chat_utils::build_enc_key_set_cookie_with_csrf(
        key_str,
        max_age,
        config.csrf(),
    );
    let account = if persist_account {
        crate::chat_utils::build_enc_key_account_set_cookie_with_csrf(
            username,
            key_str,
            max_age,
            config.csrf(),
        )
    } else {
        crate::chat_utils::build_enc_key_account_clear_cookie_with_csrf(username, config.csrf())
    };
    vec![last, account]
}

/// Enc-key cookies for a remember-token restore: the presented key (test
/// `X-Enc-Key`, `enc_key-{username}`, then `enc_key`) is re-emitted with the
/// remember lifetime only when it verifies against the user's verifier.
pub(crate) fn remembered_enc_key_set_cookies(
    headers: &axum::http::HeaderMap,
    username: &str,
    cookie_header: Option<&str>,
    accounts: &AccountService,
    config: &ConfigSource,
) -> Vec<String> {
    let Some(enc_key) = presented_enc_key_string(headers, username, cookie_header) else {
        return Vec::new();
    };
    let verified = accounts
        .users()
        .ok()
        .and_then(|store| store.verify_encryption_key(username, enc_key.as_bytes()).ok())
        .unwrap_or(false);
    if !verified {
        return Vec::new();
    }
    enc_key_set_cookies(
        username,
        &enc_key,
        remember_store::REMEMBER_MAX_AGE_SECS,
        true,
        config,
    )
}

fn presented_enc_key_string(
    headers: &axum::http::HeaderMap,
    username: &str,
    cookie_header: Option<&str>,
) -> Option<String> {
    if let Some(enc_key) = headers
        .get("x-enc-key")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
    {
        return Some(enc_key.to_string());
    }
    let key = crate::chat_utils::extract_account_enc_key_cookie(cookie_header, username)
        .or_else(|| crate::chat_utils::extract_enc_key_cookie(cookie_header))?;
    crate::chat_utils::enc_key_cookie_value(&key).map(str::to_string)
}

/// Issue remember cookies, resolving CSRF separately at each emit site like
/// the original per-build reads.
fn issue_remember_cookies(
    accounts: &AccountService,
    username: &str,
    presented: Option<&str>,
    config: &ConfigSource,
) -> Result<Vec<String>, remember_store::RememberError> {
    let store = accounts.remember()?;
    let token = store.issue_or_refresh(username, presented)?;
    Ok(vec![
        remember_store::build_set_cookie_with_csrf(&token, config.csrf()),
        remember_store::build_account_set_cookie_with_csrf(
            username,
            &token,
            config.csrf(),
        ),
    ])
}

/// `POST /login/remember` — restore a session from the durable remember-token
/// cookie (last-used `remember` or per-account `remember-{username}`). Restores
/// the session only; the Fernet key cannot mint a session. A matching
/// `enc_key-{username}` cookie (or test `X-Enc-Key`) sets the last-used
/// HttpOnly `enc_key` cookie.
pub async fn handle_login_remember_post(
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let accounts = services.accounts().clone();
    let headers = parts.headers;
    let cookie_header = crate::request_context::extract_cookie(&headers);

    let body_bytes = body::to_bytes(body, 16 * 1024)
        .await
        .map_err(|err| map_body_read_err(err, "login::remember"))?;
    let form: HashMap<String, String> =
        from_bytes(&body_bytes).map_err(|err| map_form_parse_err(err, "login::remember"))?;
    let csrf_token = form.get("csrf_token").map(|s| s.as_str());

    let csrf_valid = identity
        .validate_csrf_token(cookie_header.as_deref(), csrf_token)
        .map_err(|err| map_session_err(err, "login::remember::csrf"))?;
    if !csrf_valid {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Session expired. Sign in again.",
        ));
    }

    let requested_username = match form
        .get("username")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        Some(requested) => match normalise_username(requested) {
            Ok(value) => Some(value),
            Err(_) => {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "Remembered session expired. Sign in again.",
                ));
            }
        },
        None => None,
    };
    let store = accounts.remember().map_err(|err| {
        log_and_api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "remember store error",
            "login::remember::open",
            err,
        )
    })?;
    let presented = match requested_username.as_deref() {
        Some(username) => {
            let account_tok =
                remember_store::extract_account_token(cookie_header.as_deref(), username);
            account_tok.or_else(|| {
                let last = remember_store::extract_token(cookie_header.as_deref())?;
                if store.peek_username(Some(&last)).as_deref() == Some(username) {
                    Some(last)
                } else {
                    None
                }
            })
        }
        None => remember_store::extract_token(cookie_header.as_deref()),
    };
    if let Some(requested) = requested_username.as_deref() {
        match store.peek_username(presented.as_deref()) {
            Some(bound) if bound == requested => {}
            _ => {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "Remembered session expired. Sign in again.",
                ));
            }
        }
    }

    match store.resume(presented.as_deref()) {
        Ok(remember_store::ResumeOutcome::Authenticated {
            username,
            replacement_token,
        }) => {
            let finalize = identity
                .finalize_login(cookie_header.as_deref(), &username)
                .map_err(|err| map_session_err(err, "login::remember::finalize"))?;

            let ip = crate::request_context::get_ip(&headers, &parts.extensions);
            tracing::info!(username = %username, ip = %ip, "Session restored via remember token");

            let payload = serde_json::to_vec(&json!({
                "ok": true,
                "username": username,
                // Live-session CSRF token so the client can keep using the
                // page after a silent session restore.
                "csrf_token": finalize.csrf_token,
            }))
            .map_err(|err| {
                log_and_api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "serialisation error",
                    "login::remember::body",
                    err,
                )
            })?;

            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );

            for set_cookie in [
                finalize.set_cookie,
                remember_store::build_set_cookie_with_csrf(
                    &replacement_token,
                    services.config_source().csrf(),
                ),
                remember_store::build_account_set_cookie_with_csrf(
                    &username,
                    &replacement_token,
                    services.config_source().csrf(),
                ),
            ] {
                match HeaderValue::from_str(&set_cookie) {
                    Ok(value) => {
                        builder = builder.header(header::SET_COOKIE, value);
                    }
                    Err(err) => {
                        warn!(
                            ?err,
                            "discarding invalid Set-Cookie header from remember login"
                        );
                    }
                }
            }

            for cookie in remembered_enc_key_set_cookies(
                &headers,
                &username,
                cookie_header.as_deref(),
                &accounts,
                &services.config_source(),
            ) {
                if let Ok(value) = HeaderValue::from_str(&cookie) {
                    builder = builder.header(header::SET_COOKIE, value);
                }
            }

            builder
                .body(Body::from(payload))
                .map_err(|err| map_response_build_err(err, "login::remember::response"))
        }
        Ok(remember_store::ResumeOutcome::Invalid) => Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Remembered session expired. Sign in again.",
        )),
        Err(err) => Err(log_and_api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "remember store error",
            "login::remember::resume",
            err,
        )),
    }
}

/// `POST /login/forget` — drop this device's remember family only if it
/// belongs to `username`. Other cached accounts on the same browser keep
/// their token. CSRF-protected; does not destroy the guest session.
pub async fn handle_login_forget_post(
    request: Request<Body>,
) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let identity = services.identity().clone();
    let accounts = services.accounts().clone();
    let headers = parts.headers;
    let cookie_header = crate::request_context::extract_cookie(&headers);

    let body_bytes = body::to_bytes(body, 16 * 1024)
        .await
        .map_err(|err| map_body_read_err(err, "login::forget"))?;
    let form: HashMap<String, String> =
        from_bytes(&body_bytes).map_err(|err| map_form_parse_err(err, "login::forget"))?;
    let csrf_token = form.get("csrf_token").map(|s| s.as_str());

    let csrf_valid = identity
        .validate_csrf_token(cookie_header.as_deref(), csrf_token)
        .map_err(|err| map_session_err(err, "login::forget::csrf"))?;
    if !csrf_valid {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Session expired. Sign in again.",
        ));
    }

    let Some(username_raw) = form.get("username").map(|s| s.trim().to_owned()) else {
        return Err(api_error(StatusCode::BAD_REQUEST, "username is required"));
    };
    let username = match normalise_username(&username_raw) {
        Ok(value) => value,
        Err(_) => {
            return Err(api_error(StatusCode::BAD_REQUEST, "username is required"));
        }
    };

    let last = remember_store::extract_token(cookie_header.as_deref());
    let account = remember_store::extract_account_token(cookie_header.as_deref(), &username);
    let store = match accounts.remember() {
        Ok(store) => store,
        Err(err) => {
            return Err(log_and_api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "remember store error",
                "login::forget::open",
                err,
            ));
        }
    };
    let last_belongs = store.peek_username_for_forget(last.as_deref()).as_deref() == Some(username.as_str())
        || (account.is_some() && account == last);
    let presented = account.or_else(|| if last_belongs { last.clone() } else { None });
    let revoked = store.revoke_if_username(presented.as_deref(), &username);

    let payload = serde_json::to_vec(&json!({
        "ok": true,
        "revoked": revoked,
    }))
    .map_err(|err| {
        log_and_api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "serialisation error",
            "login::forget::body",
            err,
        )
    })?;

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )
        // Decrypted history images are cached `immutable`; drop them.
        .header("Clear-Site-Data", HeaderValue::from_static("\"cache\""));
    // Each emitted clear cookie resolves CSRF at its own site.
    let request_config = services.config_source();
    if let Ok(value) = HeaderValue::from_str(
        &remember_store::build_account_clear_cookie_with_csrf(
            &username,
            request_config.csrf(),
        ),
    ) {
        builder = builder.header(header::SET_COOKIE, value);
    }
    if let Ok(value) = HeaderValue::from_str(
        &crate::chat_utils::build_enc_key_account_clear_cookie_with_csrf(
            &username,
            request_config.csrf(),
        ),
    ) {
        builder = builder.header(header::SET_COOKIE, value);
    }
    if last_belongs {
        if let Ok(value) = HeaderValue::from_str(
            &remember_store::build_clear_cookie_with_csrf(request_config.csrf()),
        ) {
            builder = builder.header(header::SET_COOKIE, value);
        }
        if let Ok(value) = HeaderValue::from_str(
            &crate::chat_utils::build_enc_key_clear_cookie_with_csrf(request_config.csrf()),
        ) {
            builder = builder.header(header::SET_COOKIE, value);
        }
    }

    builder
        .body(Body::from(payload))
        .map_err(|err| map_response_build_err(err, "login::forget::response"))
}

fn invalid_credentials() -> Result<Response<Body>, HttpError> {
    Err(api_error(StatusCode::UNAUTHORIZED, INVALID_CREDENTIALS))
}

fn render_login_template(csrf_token: &str) -> Result<String, minijinja::Error> {
    let env = template_env();
    let template = env.get_template("login.html")?;
    template.render(context! {
        csrf_token => csrf_token,
    })
}

fn build_login_response(
    body: String,
    set_cookie: String,
) -> Result<Response<Body>, HttpError> {
    // The form embeds a per-session CSRF token; a cached page would fail
    // every submission after the session rotated.
    let builder = page_response_builder(&set_cookie, &[], |err| {
        warn!(?err, "discarding invalid Set-Cookie header from session manager");
    });

    builder
        .body(Body::from(body))
        .map_err(|err| map_response_build_err(err, "login::get::response"))
}

fn template_env() -> &'static Environment<'static> {
    static ENV: OnceLock<Environment<'static>> = OnceLock::new();
    ENV.get_or_init(|| {
        let mut env = Environment::new();
        env.set_auto_escape_callback(|name| {
            if name.ends_with(".html") {
                AutoEscape::Html
            } else {
                AutoEscape::None
            }
        });
        env.add_template(
            "login.html",
            include_str!("../../static/templates/login.html"),
        )
        .expect("login.html template");
        env
    })
}
