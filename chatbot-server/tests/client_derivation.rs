
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use chatbot_core::{
    session,
    user_store::UserStore,
};
use chatbot_server::{build_router, resolve_static_root};
use tower::ServiceExt;

mod common;

fn build_app() -> axum::Router {
    let static_root = resolve_static_root();
    build_router(static_root)
}

#[tokio::test]
async fn get_salt_returns_salt_for_user() {
    common::init_tracing();
    let _guard = chatbot_test_support::test_lock();
    let _workspace = common::setup_workspace();
    let username = "saltuser";
    common::seed_user(username, "password123");

    let app = build_app();

    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/auth/salt/{}", username))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /auth/salt/username");

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
    assert!(json.get("salt").is_some(), "salt field should be present");
    assert!(!json["salt"].as_str().unwrap().is_empty(), "salt should not be empty");
}

#[tokio::test]
async fn get_salt_returns_fake_salt_for_non_existent_user() {
    common::init_tracing();
    let _guard = chatbot_test_support::test_lock();
    let _workspace = common::setup_workspace();
    let username = "nonexistent";

    let app = build_app();

    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/auth/salt/{}", username))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /auth/salt/nonexistent");

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("read body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("valid json");
    assert!(json.get("salt").is_some());
    assert!(!json["salt"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn login_with_storage_key_uses_provided_key() {
    common::init_tracing();
    let _guard = chatbot_test_support::test_lock();
    let _workspace = common::setup_workspace();
    let username = "keyuser";
    let password = "password123";
    let fake_storage_key = "fake_derived_key_base64_string";
    common::seed_user(username, password);

    let app = build_app();

    // 1. Get login page for CSRF
    let get_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /login");
    let set_cookie = get_response.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().to_owned();
    let body = to_bytes(get_response.into_body(), 64 * 1024).await.unwrap();
    let csrf = common::extract_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();

    // 2. Login with storage_key
    let payload = format!(
        "username={}&password={}&csrf_token={}&storage_key={}",
        urlencoding::encode(username),
        urlencoding::encode(password),
        urlencoding::encode(&csrf),
        urlencoding::encode(fake_storage_key)
    );

    let post_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, common::extract_cookie(&set_cookie))
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .expect("POST /login");

    assert_eq!(post_response.status(), StatusCode::FOUND);
    let login_cookie = post_response.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap().to_owned();
    let cookie_header = common::extract_cookie(&login_cookie);

    let store = UserStore::new().expect("user store");
    assert!(
        store
            .verify_encryption_key(username, fake_storage_key.as_bytes())
            .expect("verify key"),
        "login should register provided storage key verifier"
    );

    let session = session::session_context(Some(&cookie_header)).expect("session context");
    assert_eq!(session.username.as_deref(), Some(username));
}
