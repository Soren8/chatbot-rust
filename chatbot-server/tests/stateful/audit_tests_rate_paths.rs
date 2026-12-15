//! Every limited route answers 429 once its caller's per-user budget is spent,
//! and unlimited routes stay available to that same caller. Requests carry no
//! CSRF token, so each first request is rejected by its handler before any
//! upstream is needed; only the middleware can produce the 429.

use std::env;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::{config, rate_limit};
use chatbot_server::{build_router, resolve_static_root};
use serde_json::Value;
use tower::ServiceExt;

use crate::common;

const STT_BOUNDARY: &str = "rate-paths-boundary";

fn enable_single_request_per_user_limit() {
    env::set_var("SECRET_KEY", "integration_test_secret");
    env::set_var("RATE_LIMIT_PER_USER_PER_MINUTE", "1");
    env::set_var("RATE_LIMIT_GLOBAL_PER_MINUTE", "0");
    config::reset();
    rate_limit::reset();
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

async fn fresh_cookie(app: &Router) -> String {
    let (cookie, _csrf) = common::guest_session(app).await;
    cookie
}

fn limited_request(method: Method, path: &str, cookie: &str) -> Request<Body> {
    let builder = Request::builder().method(method).uri(path).header(header::COOKIE, cookie);
    let (content_type, body) = match path {
        "/login" | "/signup" => ("application/x-www-form-urlencoded", "username=ratepaths&password=ratepaths-password".to_owned()),
        "/login/remember" | "/login/forget" => ("application/x-www-form-urlencoded", "username=ratepaths".to_owned()),
        "/stt" => (
            "multipart/form-data; boundary=rate-paths-boundary",
            format!(
                "--{STT_BOUNDARY}\r\nContent-Disposition: form-data; name=\"audio\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\nRIFFfakeaudio\r\n--{STT_BOUNDARY}--\r\n"
            ),
        ),
        "/client_logs" => ("application/json", r#"{"source":"test","lines":["rate paths"]}"#.to_owned()),
        "/tts" => ("application/json", r#"{"text":"hello there"}"#.to_owned()),
        "/regenerate" => ("application/json", r#"{"message":"hello","pair_index":0}"#.to_owned()),
        _ => ("application/json", r#"{"message":"hello"}"#.to_owned()),
    };
    builder.header(header::CONTENT_TYPE, content_type).body(Body::from(body)).unwrap()
}

#[tokio::test]
async fn every_limited_post_route_returns_429_after_the_per_user_budget() {
    let _guard = common::test_lock();
    enable_single_request_per_user_limit();
    let _restore = DisabledLimitsOnDrop;
    let _workspace = common::TestWorkspace::with_openai_provider();
    let app = build_router(resolve_static_root());

    let mut failures = Vec::new();
    for path in [
        "/login",
        "/login/remember",
        "/login/forget",
        "/signup",
        "/client_logs",
        "/tts",
        "/chat",
        "/regenerate",
        "/stt",
    ] {
        let cookie = fresh_cookie(&app).await;
        let first = app.clone().oneshot(limited_request(Method::POST, path, &cookie)).await.unwrap();
        if first.status() == StatusCode::TOO_MANY_REQUESTS {
            failures.push(format!("{path}: first request already limited"));
            continue;
        }
        let second = app.clone().oneshot(limited_request(Method::POST, path, &cookie)).await.unwrap();
        let status = second.status();
        let retry_after = second
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let body = to_bytes(second.into_body(), 16 * 1024).await.unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if status != StatusCode::TOO_MANY_REQUESTS
            || !retry_after.is_some_and(|secs| secs >= 1)
            || payload["error"] != "Rate limit exceeded for this user. Please try again later."
        {
            failures.push(format!("{path}: second request {status} retry_after={retry_after:?} {payload}"));
        }
    }
    assert!(failures.is_empty(), "limited routes:\n{}", failures.join("\n"));
}

#[tokio::test]
async fn health_and_static_stay_available_after_the_budget_is_spent() {
    let _guard = common::test_lock();
    enable_single_request_per_user_limit();
    let _restore = DisabledLimitsOnDrop;
    let _workspace = common::TestWorkspace::with_openai_provider();
    let app = build_router(resolve_static_root());

    let cookie = fresh_cookie(&app).await;
    for _ in 0..2 {
        app.clone().oneshot(limited_request(Method::POST, "/chat", &cookie)).await.unwrap();
    }
    let spent = app.clone().oneshot(limited_request(Method::POST, "/chat", &cookie)).await.unwrap();
    assert_eq!(spent.status(), StatusCode::TOO_MANY_REQUESTS, "budget must be spent first");

    for path in ["/health", "/static/chat.js"] {
        for attempt in 0..3 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path} attempt {attempt}");
        }
    }
}
