//! Malformed encryption keys on keyed history endpoints.
//!
//! Given an account whose enrolled storage key is not Fernet-format, when the
//! session-mirroring history endpoints run with that key, then each answers
//! 401 like a wrong key instead of a 500, while a valid key still succeeds.

use crate::common;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use bcrypt::{hash, DEFAULT_COST};
use chatbot_server::{build_router, resolve_static_root};
use serde_json::{json, Value};
use std::fs;
use tower::ServiceExt;

const PASSWORD: &str = "Sup3rS3cret!";
const MALFORMED_USER: &str = "auditr3malformedkey";
const VALID_USER: &str = "auditr3validkey";
const MALFORMED_KEY: &str = "audit-r3-not-a-fernet-key";
const WRONG_WELL_FORMED_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

async fn login(app: &axum::Router, username: &str, storage_key: Option<&str>) -> (String, String) {
    let login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut cookie = common::extract_cookie(
        login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap(),
    );
    let body = to_bytes(login.into_body(), 128 * 1024).await.unwrap();
    let csrf = common::extract_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();
    let mut payload = format!(
        "username={}&password={}&csrf_token={}",
        urlencoding::encode(username),
        urlencoding::encode(PASSWORD),
        urlencoding::encode(&csrf)
    );
    if let Some(key) = storage_key {
        payload.push_str(&format!("&storage_key={}", urlencoding::encode(key)));
    }
    let logged = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::COOKIE, &cookie)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logged.status(), StatusCode::FOUND, "login for {username}");
    if let Some(value) = logged
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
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
        .unwrap();
    if let Some(value) = home
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
    {
        cookie = common::extract_cookie(value);
    }
    let body = to_bytes(home.into_body(), 512 * 1024).await.unwrap();
    let csrf =
        chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&body).unwrap()).unwrap();
    (cookie, csrf)
}

async fn post(
    app: &axum::Router,
    path: &str,
    cookie: &str,
    csrf: &str,
    key: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .header("X-CSRF-Token", csrf)
                .header("X-Enc-Key", key)
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn keyed_requests() -> Vec<(&'static str, Value)> {
    vec![
        ("/load_set", json!({"set_name": "default"})),
        (
            "/update_memory",
            json!({"set_name": "default", "memory": "audit r3 memory"}),
        ),
        (
            "/update_system_prompt",
            json!({"set_name": "default", "system_prompt": "audit r3 prompt"}),
        ),
        ("/reset_chat", json!({"set_name": "default"})),
    ]
}

#[tokio::test]
async fn malformed_enrolled_key_is_answered_like_a_wrong_key_not_a_500() {
    let _guard = common::test_lock();
    std::env::set_var("SECRET_KEY", "audit_r3_enc_key_secret");
    let workspace = common::TestWorkspace::with_openai_provider();
    let hashed = hash(PASSWORD, DEFAULT_COST).unwrap();
    fs::write(
        workspace.path().join("users.json"),
        serde_json::to_string(&json!({
            MALFORMED_USER: {"password": hashed, "tier": "free"},
            VALID_USER: {"password": hashed, "tier": "free"},
        }))
        .unwrap(),
    )
    .unwrap();
    let app = build_router(resolve_static_root());

    let (valid_cookie, valid_csrf) = login(&app, VALID_USER, None).await;
    let valid_key = common::derive_encryption_key_header(VALID_USER, PASSWORD);
    let (wrong_status, wrong_body) = post(
        &app,
        "/load_set",
        &valid_cookie,
        &valid_csrf,
        WRONG_WELL_FORMED_KEY,
        json!({"set_name": "default"}),
    )
    .await;
    assert_eq!(wrong_status, StatusCode::UNAUTHORIZED, "wrong key: {wrong_body}");

    let (bad_cookie, bad_csrf) = login(&app, MALFORMED_USER, Some(MALFORMED_KEY)).await;
    for (path, payload) in keyed_requests() {
        let (status, body) =
            post(&app, path, &bad_cookie, &bad_csrf, MALFORMED_KEY, payload).await;
        assert_eq!(
            (status, &body),
            (wrong_status, &wrong_body),
            "{path} with a malformed key must answer like a wrong key"
        );
    }

    for (path, payload) in keyed_requests() {
        let (status, body) =
            post(&app, path, &valid_cookie, &valid_csrf, &valid_key, payload).await;
        assert_eq!(status, StatusCode::OK, "{path} with the valid key: {body}");
    }
}
