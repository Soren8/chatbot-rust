//! Second-pass server audit regressions.
//!
//! A guest page never loads a saved set, so its chat-session entry exists
//! only after the first chat turn. Memory and system-prompt saves made
//! before that turn must still reach the model.

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_server::resolve_static_root;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::common;

async fn post_json(app: &Router, uri: &str, cookie: &str, csrf: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .header("X-CSRF-Token", csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap_or_else(|err| panic!("POST {uri}: {err}"));
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 512 * 1024)
        .await
        .expect("response body");
    (status, bytes.to_vec())
}

/// Saves `field` through `route` on a fresh guest session, then chats once
/// and returns the upstream request body as text.
async fn first_chat_after_guest_save(route: &str, field: &str, marker: &str) -> String {
    let mock = common::MockUpstream::start();
    let _workspace = common::setup_mock_workspace(&mock);
    mock.set_chunks(&["ok"]);
    let (app, _services) = common::workspace_router(resolve_static_root());
    let (cookie, csrf) = common::guest_session(&app).await;

    let (status, body) = post_json(&app, route, &cookie, &csrf, json!({ field: marker })).await;
    assert_eq!(status, StatusCode::OK, "{route}: {}", String::from_utf8_lossy(&body));
    let saved: Value = serde_json::from_slice(&body).expect("save json");
    assert_eq!(saved["storage"], "session");

    let (status, body) = post_json(
        &app,
        "/chat",
        &cookie,
        &csrf,
        json!({"message": "hello", "model_name": "default"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "chat: {}", String::from_utf8_lossy(&body));

    let requests = mock.requests();
    assert_eq!(requests.len(), 1, "one upstream chat request");
    requests[0].to_string()
}

#[tokio::test]
async fn audit_r2_guest_memory_saved_before_first_chat_reaches_model() {
    let _guard = common::test_lock();
    let marker = "AUDIT_R2_GUEST_MEMORY_MARKER";
    let upstream = first_chat_after_guest_save("/update_memory", "memory", marker).await;
    assert!(
        upstream.contains(marker),
        "guest memory saved before the first chat was dropped: {upstream}"
    );
}

#[tokio::test]
async fn audit_r2_guest_system_prompt_saved_before_first_chat_reaches_model() {
    let _guard = common::test_lock();
    let marker = "AUDIT_R2_GUEST_PROMPT_MARKER";
    let upstream =
        first_chat_after_guest_save("/update_system_prompt", "system_prompt", marker).await;
    assert!(
        upstream.contains(marker),
        "guest system prompt saved before the first chat was dropped: {upstream}"
    );
}
