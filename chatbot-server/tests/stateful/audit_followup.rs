use std::{env, fs, time::Duration};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::{config, rate_limit};
use chatbot_server::{build_router, resolve_static_root};
use serde_json::{json, Value};
use tower::ServiceExt;
use urlencoding::encode;

use crate::common;

async fn signup_form_session(app: &Router) -> (String, String) {
    let response = app
        .clone()
        .oneshot(Request::builder().uri("/signup").body(Body::empty()).unwrap())
        .await
        .expect("GET /signup");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(common::extract_cookie)
        .expect("session cookie");
    let body = to_bytes(response.into_body(), 64 * 1024).await.expect("signup body");
    let csrf = common::extract_csrf_token(std::str::from_utf8(&body).expect("utf8"))
        .expect("signup csrf");
    (cookie, csrf)
}

async fn post_signup(app: &Router, cookie: &str, csrf: &str, username: &str, password: &str) -> (StatusCode, Vec<u8>) {
    let payload = format!(
        "username={}&password={}&csrf_token={}",
        encode(username),
        encode(password),
        encode(csrf)
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/signup")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, cookie)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .expect("POST /signup");
    let status = response.status();
    let body = to_bytes(response.into_body(), 64 * 1024).await.expect("signup body");
    (status, body.to_vec())
}

#[tokio::test]
async fn audit_followup_signup_existing_username_keeps_duplicate_response() {
    let _guard = common::test_lock();
    let workspace = common::setup_workspace();
    let app = build_router(resolve_static_root());
    let (cookie, csrf) = signup_form_session(&app).await;

    let (status, _) = post_signup(&app, &cookie, &csrf, "dupuser", "Password123").await;
    assert_eq!(status, StatusCode::FOUND);
    let users_file = workspace.path().join("users.json");
    let users_before = fs::read(&users_file).expect("users.json after signup");

    let (status, body) = post_signup(&app, &cookie, &csrf, " dupuser ", "OtherPassword456").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let payload: Value = serde_json::from_slice(&body).expect("json error body");
    assert_eq!(payload, json!({ "error": "User already exists." }));
    assert_eq!(fs::read(&users_file).expect("users.json"), users_before);
}

async fn login(app: &Router, username: &str, password: &str) -> (String, String) {
    let login_page = app
        .clone()
        .oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap())
        .await
        .expect("GET /login");
    let mut cookie = login_page
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .map(common::extract_cookie)
        .expect("login cookie");
    let body = to_bytes(login_page.into_body(), 128 * 1024).await.expect("login body");
    let csrf = common::extract_csrf_token(std::str::from_utf8(&body).expect("utf8"))
        .expect("login csrf");
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(format!(
                    "username={}&password={}&csrf_token={}",
                    encode(username),
                    encode(password),
                    encode(&csrf)
                )))
                .unwrap(),
        )
        .await
        .expect("POST /login");
    assert_eq!(response.status(), StatusCode::FOUND);
    if let Some(value) = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
    {
        cookie = common::extract_cookie(value);
    }
    let home = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /");
    assert_eq!(home.status(), StatusCode::OK);
    if let Some(value) = home
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
    {
        cookie = common::extract_cookie(value);
    }
    let body = to_bytes(home.into_body(), 512 * 1024).await.expect("home body");
    let csrf = common::csrf_from_home(std::str::from_utf8(&body).expect("utf8"));
    (cookie, csrf)
}

fn authed(method: Method, uri: &str, cookie: &str, csrf: &str, enc_key: &str, body: Option<Value>) -> Request<Body> {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("X-CSRF-Token", csrf)
        .header("X-Enc-Key", enc_key);
    match body {
        Some(body) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

async fn set_times(app: &Router, cookie: &str, csrf: &str, enc_key: &str, name: &str) -> (f64, f64) {
    let response = app
        .clone()
        .oneshot(authed(Method::GET, "/get_sets", cookie, csrf, enc_key, None))
        .await
        .expect("GET /get_sets");
    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 128 * 1024).await.expect("sets body");
    let sets: Value = serde_json::from_slice(&body).expect("sets json");
    let set = sets
        .as_array()
        .expect("sets array")
        .iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("set {name} missing: {sets}"))
        .clone();
    (
        set["created"].as_f64().expect("created"),
        set["modified"].as_f64().expect("modified"),
    )
}

#[tokio::test]
async fn audit_followup_get_sets_created_survives_modification() {
    let _guard = common::test_lock();
    let _workspace = common::setup_workspace();
    let (username, password) = ("followupuser", "Sup3rS3cret!");
    common::seed_user(username, password);
    let (app, _services) = common::workspace_router(resolve_static_root());
    let (cookie, csrf) = login(&app, username, password).await;
    let enc_key = common::derive_encryption_key_header(username, password);

    let created = app
        .clone()
        .oneshot(authed(
            Method::POST,
            "/create_set",
            &cookie,
            &csrf,
            &enc_key,
            Some(json!({ "set_name": "study" })),
        ))
        .await
        .expect("POST /create_set");
    assert_eq!(created.status(), StatusCode::OK);

    let (created_before, modified_before) = set_times(&app, &cookie, &csrf, &enc_key, "study").await;
    assert!(created_before <= modified_before);

    tokio::time::sleep(Duration::from_millis(5)).await;
    let memory = app
        .clone()
        .oneshot(authed(
            Method::POST,
            "/update_memory",
            &cookie,
            &csrf,
            &enc_key,
            Some(json!({ "set_name": "study", "memory": "later edit", "logged_in": true })),
        ))
        .await
        .expect("POST /update_memory");
    assert_eq!(memory.status(), StatusCode::OK);

    let (created_after, modified_after) = set_times(&app, &cookie, &csrf, &enc_key, "study").await;
    assert!(modified_after > modified_before, "modified must advance: {modified_before} -> {modified_after}");
    assert_eq!(created_after, created_before, "created must not follow modifications");
    assert!(created_after < modified_after);
}

struct DisabledLimitsOnDrop;

impl Drop for DisabledLimitsOnDrop {
    fn drop(&mut self) {
        env::set_var("RATE_LIMIT_PER_USER_PER_MINUTE", "0");
        env::set_var("RATE_LIMIT_GLOBAL_PER_MINUTE", "0");
        config::reset();
        rate_limit::reset();
    }
}

#[tokio::test]
async fn audit_followup_auth_salt_is_rate_limited_per_user() {
    let _guard = common::test_lock();
    env::set_var("SECRET_KEY", "integration_test_secret");
    env::set_var("RATE_LIMIT_PER_USER_PER_MINUTE", "1");
    env::set_var("RATE_LIMIT_GLOBAL_PER_MINUTE", "0");
    config::reset();
    rate_limit::reset();
    let _restore = DisabledLimitsOnDrop;
    let _workspace = common::TestWorkspace::with_openai_provider();
    let app = build_router(resolve_static_root());
    let (cookie, _csrf) = common::guest_session(&app).await;

    let salt_request = || {
        Request::builder()
            .method(Method::GET)
            .uri("/auth/salt/someuser")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let first = app.clone().oneshot(salt_request()).await.unwrap();
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS, "first salt request already limited");
    let second = app.clone().oneshot(salt_request()).await.unwrap();
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
}
