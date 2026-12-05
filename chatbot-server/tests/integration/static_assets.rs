use std::{collections::HashMap, path::Path, process::Command, sync::Arc};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService, config::TtsAccess, config_source::ConfigSource,
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services,
    generation_deps::GenerationDeps,
    identity::RequestIdentity,
    policy::{RatePolicy, TtsPolicy, TtsSynthesis},
    resolve_static_root,
    services::AppServices,
};
use tower::ServiceExt;

use crate::common;

#[tokio::test]
async fn serves_static_files_from_configured_root() {
    let temp_dir = tempfile::tempdir().unwrap();
    let css_path = temp_dir.path().join("style.css");
    std::fs::write(&css_path, "body { color: red; }").unwrap();

    let router = common::owned_router(temp_dir.path().to_path_buf());
    let app = router.app.clone();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/static/style.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("static file request");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-cache, must-revalidate")
    );
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read body");
    assert!(body.starts_with(b"body"));
}

#[tokio::test]
async fn serves_placeholder_favicon() {
    let temp_dir = tempfile::tempdir().unwrap();
    let router = common::owned_router(temp_dir.path().to_path_buf());
    let app = router.app.clone();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/favicon.ico")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("favicon request");

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn rejects_dotfiles_and_sensitive_paths() {
    let temp_dir = tempfile::tempdir().unwrap();
    let router = common::owned_router(temp_dir.path().to_path_buf());
    let app = router.app.clone();

    for path in ["/.env", "/.config.yml"] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .expect("dotfile request");

        assert!(
            matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
            ),
            "{path} should not be served (status was {})",
            response.status()
        );
    }
}

#[tokio::test]
async fn blocks_static_directory_traversal() {
    let temp_dir = tempfile::tempdir().unwrap();
    let router = common::owned_router(temp_dir.path().to_path_buf());
    let app = router.app.clone();

    for path in [
        "/static/../.env",
        "/static/../.config.yml",
        "/static/%2e%2e/.env",
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .expect("traversal request");

        assert!(
            matches!(
                response.status(),
                StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
            ),
            "Traversal path {path} should be blocked (status was {})",
            response.status()
        );
    }
}

/// Guest pages from a router whose services are all owned, so rendering
/// reads no process-global config.
struct PageServer {
    _accounts_root: tempfile::TempDir,
    app: Router,
}

fn page_server() -> PageServer {
    let accounts_root = tempfile::tempdir().unwrap();
    let config = ConfigSource::new(
        true,
        3600,
        "system".into(),
        "http://127.0.0.1:1".into(),
    );
    let identity = RequestIdentity::with_store_and_config(
        Arc::new(HttpSessionStore::new(3600)),
        config.clone(),
    );
    let services = AppServices::with_owned_stores(identity)
        .with_account_service(AccountService::with_root_and_secret(
            accounts_root.path().to_owned(),
            "page_secret",
        ))
        .with_config_source(config)
        .with_rate_policy(RatePolicy::new(0, 0))
        .with_generation_deps(GenerationDeps::new(
            HashMap::new(),
            String::new(),
            false,
            false,
            None,
        ))
        .with_tts_policy(TtsPolicy::new(
            TtsAccess::Anyone,
            "opus".into(),
            TtsSynthesis {
                base_url: "http://127.0.0.1:9".into(),
                api_key: None,
                model: "kokoro".into(),
                voice: None,
                sample_rate: 24_000,
                allowed_providers: Vec::new(),
            },
        ));
    PageServer {
        _accounts_root: accounts_root,
        app: build_router_with_services(resolve_static_root(), services),
    }
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Option<String>, String) {
    let response = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .expect("page request");
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .expect("read body");
    (status, content_type, String::from_utf8_lossy(&body).into_owned())
}

async fn page(app: &Router, uri: &str) -> String {
    let (status, _, body) = get(app, uri).await;
    assert_eq!(status, StatusCode::OK, "GET {uri}: {body}");
    body
}

fn attribute(tag: &str, name: &str) -> Option<String> {
    let needle = format!(" {name}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')?;
    Some(tag[start..start + end].to_owned())
}

/// Opening tags named `tag`, in document order.
fn start_tags<'a>(html: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let mut tags = Vec::new();
    let mut rest = html;
    while let Some(at) = rest.find(&open) {
        let after = &rest[at..];
        let end = after.find('>').expect("unterminated tag");
        let candidate = &after[..=end];
        if candidate[open.len()..].starts_with([' ', '>']) {
            tags.push(candidate);
        }
        rest = &after[end..];
    }
    tags
}

fn script_srcs(html: &str) -> Vec<String> {
    start_tags(html, "script")
        .into_iter()
        .filter_map(|tag| attribute(tag, "src"))
        .collect()
}

fn element_with_id<'a>(html: &'a str, id: &str) -> Option<&'a str> {
    let needle = format!(" id=\"{id}\"");
    let at = html.find(&needle)?;
    let start = html[..at].rfind('<')?;
    let end = html[at..].find('>')?;
    Some(&html[start..=at + end])
}

fn is_hidden(tag: &str) -> bool {
    attribute(tag, "style").is_some_and(|style| {
        style
            .split(';')
            .any(|rule| rule.replace(' ', "") == "display:none")
    })
}

fn position(srcs: &[String], src: &str) -> usize {
    srcs.iter()
        .position(|s| s == src)
        .unwrap_or_else(|| panic!("page must load {src}; loads {srcs:?}"))
}

/// chat.js reads the shared unit globals while it evaluates, and
/// agent-connections.js reads the `window.activitySync` chat.js publishes.
#[tokio::test]
async fn chat_page_loads_shared_units_before_the_chat_script() {
    let server = page_server();
    let srcs = script_srcs(&page(&server.app, "/").await);
    let chat = position(&srcs, "/static/chat.js");
    for unit in [
        "/static/tt.js",
        "/static/native-bridge.js",
        "/static/credential-metadata.js",
        "/static/credential-crypto.js",
        "/static/enc-key.js",
        "/static/voice-text.js",
        "/static/stream-decoder.js",
        "/static/conversation-state.js",
        "/static/session-client.js",
        "/static/activity-sync.js",
        "/static/chat-renderer.js",
        "/static/history-images.js",
        "/static/clipboard.js",
        "/static/enc-key-gate.js",
        "/static/playback-source.js",
        "/static/tts-playback.js",
        "/static/voice-mode.js",
        "/static/chat-scroll.js",
        "/static/chat-privacy.js",
        "/static/conversation-mutations.js",
        "/static/history-view.js",
        "/static/chat-generation.js",
    ] {
        assert!(
            position(&srcs, unit) < chat,
            "{unit} must load before chat.js; order: {srcs:?}"
        );
    }
    assert!(
        position(&srcs, "/static/credential-metadata.js") < position(&srcs, "/static/enc-key.js")
            && position(&srcs, "/static/credential-crypto.js")
                < position(&srcs, "/static/enc-key.js"),
        "enc-key.js needs both credential units at load; order: {srcs:?}"
    );
    assert!(
        position(&srcs, "/static/agent-connections.js") > chat,
        "agent-connections.js uses the activity sync chat.js publishes; order: {srcs:?}"
    );
}

#[tokio::test]
async fn login_page_loads_credential_units_before_the_login_script() {
    let server = page_server();
    let srcs = script_srcs(&page(&server.app, "/login").await);
    let enc_key = position(&srcs, "/static/enc-key.js");
    let login = position(&srcs, "/static/login.js");
    assert!(position(&srcs, "/static/native-bridge.js") < login, "{srcs:?}");
    assert!(position(&srcs, "/static/credential-metadata.js") < enc_key, "{srcs:?}");
    assert!(position(&srcs, "/static/credential-crypto.js") < enc_key, "{srcs:?}");
    assert!(enc_key < login, "{srcs:?}");
}

#[tokio::test]
async fn pages_reference_only_scripts_the_server_serves() {
    let server = page_server();
    for uri in ["/", "/login"] {
        let srcs = script_srcs(&page(&server.app, uri).await);
        assert!(!srcs.is_empty(), "{uri} loads scripts");
        for src in srcs {
            let (status, content_type, _) = get(&server.app, &src).await;
            assert_eq!(status, StatusCode::OK, "{uri} references {src}");
            assert!(
                content_type
                    .as_deref()
                    .is_some_and(|t| t.contains("javascript")),
                "{src} served as {content_type:?}"
            );
        }
    }
}

/// Capacitor's WebView has no browser reload chrome, so the page carries its
/// own reload control.
#[tokio::test]
async fn chat_page_offers_a_reload_control() {
    let server = page_server();
    let html = page(&server.app, "/").await;
    let reload = element_with_id(&html, "reload-ui").expect("reload control");
    assert!(reload.starts_with("<button"), "reload control is a button: {reload}");
    assert!(!is_hidden(reload), "reload control is visible: {reload}");
}

/// The native Server entry ships hidden; native-bridge.js reveals it only in
/// the Android app (`server_settings_entry`).
#[tokio::test]
async fn native_server_entries_ship_hidden_in_served_pages() {
    let server = page_server();
    let chat = page(&server.app, "/").await;
    let card = element_with_id(&chat, "native-server-card").expect("chat Server card");
    assert!(is_hidden(card), "chat Server card ships hidden: {card}");
    assert!(
        element_with_id(&chat, "native-server-settings").is_some_and(|b| b.starts_with("<button")),
        "chat Server card carries its button"
    );
    let login = page(&server.app, "/login").await;
    let wrap = element_with_id(&login, "native-server-settings-wrap").expect("login Server wrap");
    assert!(is_hidden(wrap), "login Server wrap ships hidden: {wrap}");
    assert!(
        element_with_id(&login, "native-server-settings").is_some_and(|b| b.starts_with("<button")),
        "login Server wrap carries its button"
    );
}

fn run_fixture(fixture: &str, modules: &[&str]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut command = Command::new("node");
    command.arg(root.join("chatbot-server/tests/fixtures").join(fixture));
    for module in modules {
        command.arg(root.join("static").join(module));
    }
    let run = command.output().expect("test image must provide Node");
    assert!(
        run.status.success(),
        "{fixture} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn connections_client_stays_inert_until_enabled() {
    run_fixture("page_agent_connections_test.js", &["agent-connections.js"]);
}

#[test]
fn code_block_copy_works_in_insecure_contexts() {
    run_fixture("page_clipboard_test.js", &["clipboard.js"]);
}

#[test]
fn chat_images_render_only_object_urls_from_sanitized_sources() {
    run_fixture(
        "page_history_images_test.js",
        &["history-images.js", "activity-sync.js", "chat-renderer.js"],
    );
}
