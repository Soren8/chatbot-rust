use axum::{
    body::Body,
    extract::DefaultBodyLimit,
    http::{header, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Router,
};
use chatbot_core::{logging, session_identity::HttpSessionStore};
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::net::TcpListener;
use tower_http::services::ServeDir;
use tracing::{error, info};

mod agent_connections;
mod agent_memories;
mod agent_rules;
pub mod opencode_remote;
pub mod agent_push;
mod agent_settings;
pub mod agent_search;
mod background;
mod github_connections;
mod workspaces;
pub mod threads;
pub use background::{
    spawn_session_purge_task_with_identity, spawn_session_purge_task_with_services,
};
mod brave;
mod chat;
pub mod chat_utils;
pub mod client_logs;
pub mod enc_key_cookies;
pub mod generation_deps;
pub mod generations;
mod health;
mod home;
pub mod http_error;
pub mod idempotency;
pub mod identity;
mod login;
mod logout;
mod memory;
mod mcp;
pub mod policy;
mod preferences;
mod providers;
mod rate_limit_middleware;
pub mod runners;
mod regenerate;
pub mod request_context;
mod reset_chat;
mod search;
pub mod services;
pub mod set_privacy_coordinator;
mod sets;
mod signup;
pub mod stt;
pub mod test_instrumentation;
mod tools;
mod tts;
mod tts_opus;

pub async fn run() -> anyhow::Result<()> {
    logging::init_logging();

    let static_root = resolve_static_root();
    info!("serving static assets from {}", static_root.display());

    // One owned application services context for the process. The router and
    // the background purge share this instance; tests use the same composition
    // with their own captured workspace config.
    let services = compose_services(&chatbot_core::config::app_config())?;
    if let Some(hub) = services.thread_hub() {
        hub.startup_scan(&services).await?;
    }
    background::spawn_session_purge_task_with_services(services.clone());

    let app = build_router_with_services(static_root, services);

    let bind_addr = env::var("CHATBOT_BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:80".into());
    let listener = TcpListener::bind(&bind_addr).await?;
    let addr = listener.local_addr()?;
    info!("listening on http://{addr}");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Compose the production-owned services from one captured configuration.
/// Root-, timeout-, prompt-, and secret-dependent services retain these values
/// even if process-global configuration changes later.
pub fn compose_services(
    app_config: &chatbot_core::config::AppConfig,
) -> anyhow::Result<services::AppServices> {
    let identity = identity::RequestIdentity::with_store(Arc::new(HttpSessionStore::new(
        app_config.session_timeout,
    )));
    let chat_sessions = Arc::new(chatbot_core::session::ChatSessionStore::new(
        app_config.session_timeout,
        app_config.default_system_prompt.clone(),
    ));
    let accounts = chatbot_core::account_service::AccountService::with_root_and_secret(
        app_config.host_data_dir.clone(),
        app_config.secret_key.clone(),
    );
    let chat = chatbot_core::session::ChatService::with_storage_and_accounts(
        chat_sessions,
        app_config.host_data_dir.clone(),
        accounts.clone(),
    );
    let mut services = services::AppServices::with_owned_stores(identity)
        .with_chat_service(chat)
        .with_account_service(accounts.clone())
        .with_connection_service(
            chatbot_core::agent_connections::ConnectionService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open connection storage: {err}"))?,
        )
        .with_agent_rules_service(
            chatbot_core::agent_rules::AgentRulesService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open agent rule storage: {err}"))?,
        )
        .with_agent_memories_service(
            chatbot_core::agent_memories::AgentMemoriesService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open agent memories storage: {err}"))?,
        )
        .with_agent_push_service(
            chatbot_core::agent_push::AgentPushService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open agent push storage: {err}"))?,
        )
        .with_agent_settings_service(
            chatbot_core::agent_settings::AgentSettingsService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open agent settings storage: {err}"))?,
        )
        .with_github_connection_service(
            chatbot_core::github_connections::GithubConnectionService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open GitHub connection storage: {err}"))?,
        )
        .with_workspace_service(
            chatbot_core::workspaces::WorkspaceService::open(
                &app_config.host_data_dir,
                accounts.clone(),
            )
            .map_err(|err| anyhow::anyhow!("Unable to open workspace storage: {err}"))?,
        )
        .with_thread_hub(Arc::new(threads::hub::ThreadHub::with_server_master_key(
            Arc::new(
                chatbot_core::agent_log::AgentLog::open(&app_config.host_data_dir)
                    .map_err(|err| anyhow::anyhow!("Unable to open agent thread storage: {err}"))?,
            ),
            app_config.agent_thread_master_key.clone(),
        )));
    if let (Some(app_id), Some(key_env)) = (
        app_config.github_app.app_id.clone(),
        app_config.github_app.private_key_env.as_deref(),
    ) {
        services = services.with_github_app(env::var(key_env).ok().map(|private_key_pem| {
            chatbot_core::github::GithubAppConfig {
                app_id,
                private_key_pem,
            }
        }));
    }
    if app_config.agent_runner.enabled {
        let runner = &app_config.agent_runner;
        let credential = runner.credential_env.as_deref().and_then(|name| env::var(name).ok());
        if let Some(credential) = credential {
            services = services.with_runner_registry(Arc::new(runners::RunnerRegistry::new(
                Arc::new(runners::UnixConnector {
                    path: runner.socket_path.clone().expect("validated runner socket path"),
                    credential,
                }),
                runner.workspace_root.clone().expect("validated workspace root"),
                runner.allowed_users.clone(),
            )));
        } else {
            tracing::warn!("agent runner enabled but credential environment variable is missing");
        }
    }
    if let (Some(service_account_path), Some(project_id)) = (
        app_config.fcm.service_account_path.clone(),
        app_config.fcm.project_id.clone(),
    ) {
        let sender = agent_push::FcmSender::new(agent_push::FcmConfig {
            service_account_path,
            project_id,
            token_url: app_config.fcm.token_url.clone(),
            fcm_base_url: app_config.fcm.fcm_base_url.clone().unwrap_or_else(|| "https://fcm.googleapis.com".into()),
        })?;
        services = services.with_push_sender(Arc::new(sender));
    }
    Ok(services)
}

async fn set_cross_origin_isolation_headers(
    request: axum::extract::Request<Body>,
    next: Next,
) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response.headers_mut().insert(
        HeaderName::from_static("cross-origin-embedder-policy"),
        HeaderValue::from_static("require-corp"),
    );
    response
}

/// Guarantee: every 5xx response that reaches a client is logged at ERROR
/// level with request context. Handler-level helpers (`log_and_api_error`,
/// `map_*_err`, `api_error`) log the underlying cause; this catches any 5xx
/// built without such a log (direct Response builders, future handlers).
/// Mounted as the outermost layer so it observes the final status of every
/// route, including nested services.
async fn log_server_error_responses(request: axum::extract::Request<Body>, next: Next) -> Response {
    let method = request.method().clone();
    let path = sanitize_log_path(request.uri().path());
    let response = next.run(request).await;
    if response.status().is_server_error() {
        error!(
            status = response.status().as_u16(),
            method = %method,
            path = %path,
            "5xx response returned to client"
        );
    }
    response
}

/// Only `/tts_stream/{token}` carries a bearer credential in its path.
/// Preserve other route paths (including unrelated opaque identifiers).
fn sanitize_log_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/tts_stream/") {
        if !rest.is_empty() {
            let suffix = rest.find('/').map(|index| &rest[index..]).unwrap_or("");
            return format!("/tts_stream/[REDACTED]{suffix}");
        }
    }
    path.to_owned()
}

#[cfg(test)]
mod log_path_tests {
    use super::sanitize_log_path;

    #[test]
    fn ordinary_paths_remain_unchanged() {
        assert_eq!(sanitize_log_path("/health"), "/health");
        assert_eq!(
            sanitize_log_path("/history_image/abc/1/2/3"),
            "/history_image/abc/1/2/3"
        );
        assert_eq!(
            sanitize_log_path("/tts_streaming/visible"),
            "/tts_streaming/visible"
        );
    }

    #[test]
    fn tts_bearer_token_is_redacted() {
        assert_eq!(
            sanitize_log_path("/tts_stream/SECRET_TOKEN_4729"),
            "/tts_stream/[REDACTED]"
        );
        assert_eq!(
            sanitize_log_path("/tts_stream/SECRET_TOKEN_4729/extra"),
            "/tts_stream/[REDACTED]/extra"
        );
    }
}

/// Enforce HTTP cache revalidation on static assets (`/static/*`).
///
/// Android WebView runs with `WebSettings.LOAD_DEFAULT` to support long-term
/// caching of history images (`/history_image/...` carrying `max-age=31536000, immutable`).
/// Without an explicit `Cache-Control` header on `/static/*`, Chromium applies
/// heuristic freshness calculation, caching JS/CSS for days without revalidation
/// and forcing users to clear app storage (wiping login credentials and image caches).
/// Marking static assets `no-cache, must-revalidate` ensures the WebView always validates
/// ETag / 304 with the server on page load and reload, pulling fresh code immediately
/// upon server updates while keeping cached credentials and images intact.
async fn set_static_cache_control_headers(
    request: axum::extract::Request<Body>,
    next: Next,
) -> Response {
    let is_static = request.uri().path().starts_with("/static");
    let mut response = next.run(request).await;
    if is_static
        && (response.status().is_success() || response.status() == StatusCode::NOT_MODIFIED)
    {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, must-revalidate"),
        );
    }
    response
}

/// Strip the `Secure` flag from a `Set-Cookie` header value.
///
/// In RFC 6265bis §5.4, clients (such as Android WebView / Chromium) strictly drop
/// any cookie with the `Secure` flag if received over plain HTTP (non-localhost).
/// When running over plain HTTP without HTTPS termination, stripping `Secure`
/// allows mobile WebViews and non-TLS clients to accept and store cookies.
pub fn strip_secure_cookie_flag(cookie: &str) -> String {
    cookie
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.eq_ignore_ascii_case("secure"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Detects whether an incoming request is over plain HTTP (no TLS / reverse-proxy HTTPS).
///
/// When requests run in mock/unit tests using `tower::ServiceExt::oneshot` without a `Host`
/// header or proxy headers, this returns `false` to preserve the configured `Secure` flag
/// expectations in tests.
fn is_plain_http_request(request: &axum::extract::Request<Body>) -> bool {
    if request
        .uri()
        .scheme_str()
        .map(|s| s.eq_ignore_ascii_case("https"))
        .unwrap_or(false)
    {
        return false;
    }

    let headers = request.headers();

    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        if proto
            .split(',')
            .next()
            .map(|s| s.trim().eq_ignore_ascii_case("https"))
            .unwrap_or(false)
        {
            return false;
        }
    }
    if let Some(ssl) = headers.get("x-forwarded-ssl").and_then(|v| v.to_str().ok()) {
        if ssl.trim().eq_ignore_ascii_case("on") {
            return false;
        }
    }
    if let Some(front_end) = headers.get("front-end-https").and_then(|v| v.to_str().ok()) {
        if front_end.trim().eq_ignore_ascii_case("on") {
            return false;
        }
    }
    if let Some(forwarded) = headers.get("forwarded").and_then(|v| v.to_str().ok()) {
        if forwarded.to_ascii_lowercase().contains("proto=https") {
            return false;
        }
    }

    headers.contains_key(axum::http::header::HOST)
        || request.uri().authority().is_some()
        || headers.contains_key("x-forwarded-proto")
}

async fn sanitize_cookies_middleware(
    request: axum::extract::Request<Body>,
    next: Next,
) -> Response {
    let plain_http = is_plain_http_request(&request);
    let mut response = next.run(request).await;

    if plain_http {
        let headers = response.headers_mut();
        if headers.contains_key(axum::http::header::SET_COOKIE) {
            let cookies: Vec<_> = headers
                .get_all(axum::http::header::SET_COOKIE)
                .iter()
                .cloned()
                .collect();
            headers.remove(axum::http::header::SET_COOKIE);
            for cookie in cookies {
                if let Ok(cookie_str) = cookie.to_str() {
                    let sanitized = strip_secure_cookie_flag(cookie_str);
                    if let Ok(new_val) = HeaderValue::from_str(&sanitized) {
                        headers.append(axum::http::header::SET_COOKIE, new_val);
                    } else {
                        headers.append(axum::http::header::SET_COOKIE, cookie);
                    }
                } else {
                    headers.append(axum::http::header::SET_COOKIE, cookie);
                }
            }
        }
    }

    response
}

/// Compatibility router: identity, TTS tokens, rate-limit counters, and chat
/// all resolve to the existing process-global stores, matching fixtures that
/// bootstrap via the global `chatbot_core::session` and `rate_limit` APIs.
/// Installing the (lazy) global services touches neither config nor the
/// stores, preserving first-use initialization timing.
pub fn build_router(static_root: PathBuf) -> Router {
    build_router_with_services(static_root, services::AppServices::global())
}

/// Router with an explicit request identity. Compatibility semantics: the
/// identity is owned, while TTS pending tokens, rate-limit counters, and chat
/// stay process-global. Pass the same identity to its background purge via
/// [`spawn_session_purge_task_with_identity`]. Routers built with different
/// owned stores share no cookies, CSRF tokens, or login bindings. For fully
/// independent tokens, counters, and chat, use
/// [`build_router_with_services`] with
/// [`services::AppServices::with_chat_service`]. Durable history mirrors the
/// chat dimension; user/remember stores and live config (providers, CSRF,
/// TTS, rate limits) stay global either way.
pub fn build_router_with_identity(
    static_root: PathBuf,
    identity: identity::RequestIdentity,
) -> Router {
    build_router_with_services(static_root, services::AppServices::with_identity(identity))
}

/// Router with fully owned services: the given identity plus its TTS pending
/// tokens plus its rate-limit counters plus its chat service (when configured
/// via [`services::AppServices::with_chat_service`]) plus its account service
/// (when configured via [`services::AppServices::with_account_service`]).
/// Two routers built with independent [`services::AppServices`] share no
/// cookies, CSRF tokens, login bindings, TTS tokens, rate-limit counters,
/// session mirrors, durable history, account-key/tier gates, or user/remember
/// records once both carry explicit chat and account services. The services'
/// identity is also installed as the legacy `RequestIdentity` extension (same
/// value), so existing handlers keep resolving through one source: the
/// `AppServices` extension. Without an explicit chat service the chat/history
/// dimension stays process-global for compatibility; without an explicit
/// account service the user/remember dimension stays process-global. Live
/// config (providers, CSRF, TTS, rate limits, cookie secure/max-age) stays
/// global.
pub fn build_router_with_services(static_root: PathBuf, services: services::AppServices) -> Router {
    let rate_limited = Router::new()
        .route(
            "/signup",
            get(signup::handle_signup_get).post(signup::handle_signup_post),
        )
        .route(
            "/login",
            get(login::handle_login_get).post(login::handle_login_post),
        )
        .route("/login/remember", post(login::handle_login_remember_post))
        .route("/login/forget", post(login::handle_login_forget_post))
        .route("/chat", post(chat::handle_chat))
        .route("/tts", post(tts::handle_tts))
        .route(
            "/tts_stream/{token}",
            get(tts::handle_tts_stream).delete(tts::handle_tts_cancel),
        )
        .route(
            "/stt",
            post(stt::handle_stt).layer(DefaultBodyLimit::max(
                stt::MAX_AUDIO_BYTES + 2 * 1024 * 1024,
            )),
        )
        .route("/client_logs", post(client_logs::handle_client_logs))
        .route("/regenerate", post(regenerate::handle_regenerate))
        .layer(middleware::from_fn(rate_limit_middleware::middleware));

    Router::new()
        .layer(middleware::from_fn(set_cross_origin_isolation_headers))
        .nest_service("/static", ServeDir::new(static_root))
        .route("/favicon.ico", get(favicon))
        .route("/health", get(health::handle_health))
        .route("/generations/{id}", get(generations::status))
        .route("/generations/{id}/events", get(generations::events))
        .route("/generations/{id}/stop", post(generations::stop))
        .route("/activity", get(generations::activity))
        .route("/", get(home::handle_home))
        .route("/auth/salt/{username}", get(login::handle_get_salt))
        .route("/logout", get(logout::handle_logout))
        .route("/reset_chat", post(reset_chat::handle_reset_chat))
        .route("/get_sets", get(sets::handle_get_sets))
        .route(
            "/agent/rules",
            get(agent_rules::get).put(agent_rules::put),
        )
        .route("/devices", post(agent_push::register))
        .route("/devices", axum::routing::delete(agent_push::remove))
        .route(
            "/agent/memories",
            get(agent_memories::get).put(agent_memories::put),
        )
        .route(
            "/agent/settings",
            get(agent_settings::get).put(agent_settings::put),
        )
        .route(
            "/agent_connections",
            get(agent_connections::list).post(agent_connections::create),
        )
        .route(
            "/agent_connections/{id}",
            axum::routing::patch(agent_connections::update).delete(agent_connections::delete),
        )
        .route(
            "/agent_connections/{id}/check",
            post(agent_connections::check),
        )
        .route(
            "/github_connections",
            get(github_connections::list).post(github_connections::create),
        )
        .route(
            "/github_connections/{id}",
            axum::routing::patch(github_connections::update).delete(github_connections::delete),
        )
        .route(
            "/github_connections/{id}/check",
            post(github_connections::check),
        )
        .route("/workspaces", get(workspaces::list).post(workspaces::create))
        .route(
            "/workspaces/{id}",
            get(workspaces::get).delete(workspaces::delete),
        )
        .route("/workspaces/{id}/mcp", post(mcp::handle))
        .route(
            "/threads",
            get(threads::list)
                .post(threads::create)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route("/requests", get(threads::pending_requests))
        .route(
            "/threads/{id}",
            get(threads::get)
                .patch(threads::patch)
                .delete(threads::delete),
        )
        .route("/threads/{id}/events", get(threads::events))
        .route(
            "/threads/{id}/terminals",
            post(threads::terminals::create)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route("/threads/{id}/terminals/{tid}/kill", post(threads::terminals::kill))
        .route("/threads/{id}/terminals/{tid}", get(threads::terminals::websocket))
        .route(
            "/threads/{id}/approvals/{request_id}",
            post(threads::decide_approval)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/user_input/{request_id}",
            post(threads::answer_user_input)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/turns",
            post(threads::start_turn)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/turns/{turn_id}/steer",
            post(threads::steer_turn)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/turns/{turn_id}/interrupt",
            post(threads::interrupt_turn),
        )
        .route(
            "/threads/{id}/turns/{turn_id}/undo",
            post(threads::undo_turn)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/review",
            post(threads::review).layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/fork",
            post(threads::fork).layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/compact",
            post(threads::compact_thread)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/repository",
            post(threads::repositories::attach)
                .get(threads::repositories::status)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/repository/trust",
            post(threads::repositories::trust)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/push",
            post(threads::repositories::push)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route(
            "/threads/{id}/pull_request",
            post(threads::repositories::pull_request)
                .layer(middleware::from_fn(threads::idempotency::receipts)),
        )
        .route("/create_set", post(sets::handle_create_set))
        .route("/fork_set", post(sets::handle_fork_set))
        .route("/set_privacy", post(sets::handle_set_privacy))
        .route("/delete_set", post(sets::handle_delete_set))
        .route("/rename_set", post(sets::handle_rename_set))
        .route("/load_set", post(sets::handle_load_set))
        .route("/history_pair", post(sets::handle_history_pair))
        .route(
            "/history_image/{set_id}/{version}/{pair_index}/{image_index}",
            get(sets::handle_history_image),
        )
        .route("/update_memory", post(memory::handle_update_memory))
        .route(
            "/update_system_prompt",
            post(memory::handle_update_system_prompt),
        )
        .route("/delete_message", post(memory::handle_delete_message))
        .route(
            "/update_preferences",
            post(preferences::handle_update_preferences),
        )
        .merge(rate_limited)
        .layer(axum::Extension(services.clone()))
        .layer(axum::Extension(services.identity().clone()))
        .layer(middleware::from_fn(sanitize_cookies_middleware))
        .layer(middleware::from_fn(set_static_cache_control_headers))
        .layer(middleware::from_fn(log_server_error_responses))
}

pub fn resolve_static_root() -> PathBuf {
    if let Ok(path) = env::var("CHATBOT_STATIC_ROOT") {
        return PathBuf::from(path);
    }

    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("static")
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}
