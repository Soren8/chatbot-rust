//! MOD006 preprepare error ownership: saved error turns must not steal locks.
//!
//! Given a session locked by another generation, when a preprepare failure
//! (unknown model) arrives with a nonempty message, then the handler must
//! still return the 200 error turn but must neither persist it nor unlock the
//! other generation. Persisting without holding the lock races, and unlocking
//! another entry breaks mutual exclusion.

use crate::common;

use std::{env, fs};

use axum::{
    body::Body,
    http::{header, Method, Request, Response, StatusCode},
    Router,
};
use chatbot_server::resolve_static_root;
use serde_json::{json, Value};
use tower::ServiceExt;

fn clear_generation_env() {
    env::remove_var("BRAVE_API_KEY");
    env::remove_var("XAI_API_KEY");
}

struct AuthCtx {
    cookie: String,
    csrf: String,
    enc_key: String,
}

fn seed_user(workspace_path: &std::path::Path, username: &str, password: &str) {
    let hashed = bcrypt::hash(password, bcrypt::DEFAULT_COST).expect("hash");
    fs::write(
        workspace_path.join("users.json"),
        serde_json::to_string_pretty(&json!({
            username: { "password": hashed, "tier": "free" }
        }))
        .unwrap(),
    )
    .unwrap();
}

async fn login_user(app: &Router, username: &str, password: &str) -> AuthCtx {
    let login_page = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /login");
    let mut cookie = login_page
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(common::extract_cookie)
        .expect("cookie");
    let body = axum::body::to_bytes(login_page.into_body(), 128 * 1024)
        .await
        .unwrap();
    let csrf_login =
        common::extract_csrf_token(std::str::from_utf8(&body).unwrap()).expect("csrf");

    let form = format!(
        "username={}&password={}&csrf_token={}",
        urlencoding::encode(username),
        urlencoding::encode(password),
        urlencoding::encode(&csrf_login),
    );
    let login_post = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .expect("POST /login");
    if let Some(v) = login_post
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        cookie = common::extract_cookie(v);
    }
    let _ = axum::body::to_bytes(login_post.into_body(), 32 * 1024)
        .await
        .unwrap();

    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /");
    if let Some(v) = home
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        cookie = common::extract_cookie(v);
    }
    let home_body = axum::body::to_bytes(home.into_body(), 512 * 1024)
        .await
        .unwrap();
    let csrf = common::extract_csrf_token(std::str::from_utf8(&home_body).unwrap())
        .or_else(|| chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&home_body).unwrap()))
        .expect("csrf meta");
    let enc_key = common::derive_encryption_key_header(username, password);
    AuthCtx {
        cookie,
        csrf,
        enc_key,
    }
}

fn chat_request(cookie: &str, csrf: &str, enc_key: &str, payload: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/chat")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .header("X-CSRF-Token", csrf)
        .header("X-Enc-Key", enc_key)
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

fn regenerate_request(cookie: &str, csrf: &str, enc_key: &str, payload: Value) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri("/regenerate")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, cookie)
        .header("X-CSRF-Token", csrf)
        .header("X-Enc-Key", enc_key)
        .body(Body::from(serde_json::to_vec(&payload).unwrap()))
        .unwrap()
}

async fn read_body(response: Response<Body>) -> (StatusCode, String) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 512 * 1024)
        .await
        .expect("response body");
    (
        status,
        std::str::from_utf8(&bytes).unwrap().to_owned(),
    )
}

async fn load_history(app: &Router, auth: &AuthCtx) -> Vec<Value> {
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/load_set")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &auth.cookie)
                .header("X-CSRF-Token", &auth.csrf)
                .header("X-Enc-Key", &auth.enc_key)
                .body(Body::from(
                    serde_json::to_vec(&json!({"set_name": "default"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 512 * 1024)
        .await
        .unwrap();
    let loaded: Value = serde_json::from_slice(&body).unwrap();
    loaded["history"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn chat_preprepare_error_skips_save_and_keeps_lock_when_busy() {
    common::init_tracing();
    let _guard = common::test_lock();

    env::set_var("SECRET_KEY", "generation_lease_secret");
    let mock = common::MockUpstream::start();
    let workspace = mock.workspace();
    clear_generation_env();
    seed_user(workspace.path(), "lease_busy_chat", "LeaseBusyChat1!");

    let (app, services) = common::workspace_router(resolve_static_root());
    let auth = login_user(&app, "lease_busy_chat", "LeaseBusyChat1!").await;

    mock.set_chunks(&["first answer"]);
    let (first_status, _) = read_body(
        app.clone()
            .oneshot(chat_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({"message": "first", "set_name": "default"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(first_status, StatusCode::OK);
    clear_generation_env();

    assert!(
        services
            .chat()
            .try_acquire_generation("lease_busy_chat"),
        "test must hold the generation lock"
    );

    let (status, body) = read_body(
        app.clone()
            .oneshot(chat_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({
                    "message": "second attempt",
                    "set_name": "default",
                    "model_name": "no-such-model",
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    clear_generation_env();

    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("requested model not found"),
        "preprepare error must still return its turn, got: {body}"
    );

    let history = load_history(&app, &auth).await;
    assert_eq!(
        history.len(),
        1,
        "busy preprepare error must not persist another turn"
    );

    assert!(
        !services
            .chat()
            .try_acquire_generation("lease_busy_chat"),
        "busy preprepare error must never unlock the other generation"
    );

    services.chat().release_session_lock("lease_busy_chat");
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0
    );
}

#[tokio::test]
async fn regenerate_preprepare_error_skips_save_and_keeps_lock_when_busy() {
    common::init_tracing();
    let _guard = common::test_lock();

    env::set_var("SECRET_KEY", "generation_lease_secret");
    let mock = common::MockUpstream::start();
    let workspace = mock.workspace();
    clear_generation_env();
    seed_user(workspace.path(), "lease_busy_regen", "LeaseBusyRegen1!");

    let (app, services) = common::workspace_router(resolve_static_root());
    let auth = login_user(&app, "lease_busy_regen", "LeaseBusyRegen1!").await;

    mock.set_chunks(&["v1 answer"]);
    let (chat_status, _) = read_body(
        app.clone()
            .oneshot(chat_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({"message": "original", "set_name": "default"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(chat_status, StatusCode::OK);
    clear_generation_env();

    assert!(
        services
            .chat()
            .try_acquire_generation("lease_busy_regen"),
        "test must hold the generation lock"
    );

    let (status, body) = read_body(
        app.clone()
            .oneshot(regenerate_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({
                    "message": "original",
                    "set_name": "default",
                    "pair_index": 0,
                    "model_name": "no-such-model",
                }),
            ))
            .await
            .unwrap(),
    )
    .await;
    clear_generation_env();

    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("requested model not found"),
        "preprepare error must still return its turn, got: {body}"
    );

    let history = load_history(&app, &auth).await;
    assert_eq!(
        history.len(),
        1,
        "busy regenerate preprepare error must not persist another turn"
    );

    assert!(
        !services
            .chat()
            .try_acquire_generation("lease_busy_regen"),
        "busy regenerate preprepare error must never unlock the other generation"
    );

    services.chat().release_session_lock("lease_busy_regen");
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0
    );
}

#[tokio::test]
async fn chat_upstream_500_renders_error_without_persisting_and_releases_lease() {
    common::init_tracing();
    let _guard = common::test_lock();

    // Actual provider error after a successful prepare: the mock fails the
    // first upstream call with HTTP 500, then answers.
    let mock = common::MockUpstream::start();
    mock.push_reply(common::Reply::Raw(
        StatusCode::INTERNAL_SERVER_ERROR,
        r#"{"error":{"message":"mock upstream failure"}}"#.to_owned(),
    ));
    mock.set_chunks(&["recovered answer"]);

    clear_generation_env();
    env::set_var("SECRET_KEY", "generation_lease_secret");
    let workspace = mock.workspace();
    seed_user(workspace.path(), "lease_setup_chat", "LeaseSetupChat1!");

    let (app, _services) = common::workspace_router(resolve_static_root());
    let auth = login_user(&app, "lease_setup_chat", "LeaseSetupChat1!").await;

    let (status, body) = read_body(
        app.clone()
            .oneshot(chat_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({"message": "trigger upstream failure", "set_name": "default"}),
            ))
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("[Error]") && body.contains("backend LLM provider"),
        "upstream failure must render its error turn, got: {body}"
    );

    let history = load_history(&app, &auth).await;
    assert_eq!(
        history.len(),
        0,
        "upstream stream failure must persist nothing, not even partial text"
    );

    let (follow_status, follow_body) = read_body(
        app.clone()
            .oneshot(chat_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({"message": "after error", "set_name": "default"}),
            ))
            .await
            .unwrap(),
    )
    .await;

    clear_generation_env();

    assert_eq!(
        follow_status,
        StatusCode::OK,
        "lease must be released exactly once after upstream failure: {follow_body}"
    );
    assert!(
        follow_body.contains("recovered answer"),
        "follow-up must stream after upstream failure, got: {follow_body}"
    );
    assert_eq!(mock.request_count(), 2);
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0
    );
}

#[tokio::test]
async fn regenerate_upstream_500_preserves_pair_and_releases_lease() {
    common::init_tracing();
    let _guard = common::test_lock();

    // Hit 0 streams the seed pair, hit 1 fails the regenerate upstream call
    // with HTTP 500, later hits answer replacements.
    let mock = common::MockUpstream::start();
    mock.push_reply(common::Reply::Chunks(vec!["v1 answer".to_owned()]));
    mock.push_reply(common::Reply::Raw(
        StatusCode::INTERNAL_SERVER_ERROR,
        r#"{"error":{"message":"mock upstream failure"}}"#.to_owned(),
    ));
    mock.set_chunks(&["v2 answer"]);

    clear_generation_env();
    env::set_var("SECRET_KEY", "generation_lease_secret");
    let workspace = mock.workspace();
    seed_user(workspace.path(), "lease_setup_regen", "LeaseSetupRegen1!");

    let (app, _services) = common::workspace_router(resolve_static_root());
    let auth = login_user(&app, "lease_setup_regen", "LeaseSetupRegen1!").await;

    let (chat_status, _) = read_body(
        app.clone()
            .oneshot(chat_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({"message": "original", "set_name": "default"}),
            ))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(chat_status, StatusCode::OK);

    let (status, body) = read_body(
        app.clone()
            .oneshot(regenerate_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({
                    "message": "original",
                    "set_name": "default",
                    "pair_index": 0,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("[Error]") && body.contains("backend LLM provider"),
        "regenerate upstream failure must render its error turn, got: {body}"
    );

    let history = load_history(&app, &auth).await;
    assert_eq!(
        history.len(),
        1,
        "failed regenerate must keep one pair"
    );
    assert_eq!(history[0][0], "original");
    assert_eq!(
        history[0][1], "v1 answer",
        "upstream stream failure must preserve the original pair, got: {}",
        history[0][1]
    );

    let (follow_status, follow_body) = read_body(
        app.clone()
            .oneshot(regenerate_request(
                &auth.cookie,
                &auth.csrf,
                &auth.enc_key,
                json!({
                    "message": "original",
                    "set_name": "default",
                    "pair_index": 0,
                }),
            ))
            .await
            .unwrap(),
    )
    .await;

    clear_generation_env();

    assert_eq!(
        follow_status,
        StatusCode::OK,
        "lease must be released exactly once after regenerate failure: {follow_body}"
    );
    assert!(
        follow_body.contains("v2 answer"),
        "follow-up regenerate must stream after failure, got: {follow_body}"
    );
    assert_eq!(mock.request_count(), 3);
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0
    );
}
