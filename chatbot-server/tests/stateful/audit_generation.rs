//! Generation audit regressions: Brave tool-call fan-out is capped per round,
//! and provider transport errors never show the upstream URL to clients.
use crate::common;

use std::env;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use chatbot_server::resolve_static_root;

async fn post_chat(app: &Router, cookie: &str, csrf: &str, payload: Value) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRF-Token", csrf)
                .header(header::COOKIE, cookie)
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .expect("POST /chat");
    let status = response.status();
    let body = to_bytes(response.into_body(), 512 * 1024).await.expect("chat body");
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn tool_calls_sse(queries: &[&str]) -> String {
    let calls: Vec<Value> = queries
        .iter()
        .enumerate()
        .map(|(index, query)| {
            json!({
                "index": index,
                "function": {"name": "brave_web_search", "arguments": json!({"query": query}).to_string()},
            })
        })
        .collect();
    let event = json!({"choices": [{"delta": {"tool_calls": calls}}]});
    format!("data: {event}\n\ndata: [DONE]\n\n")
}

#[tokio::test]
async fn brave_tool_calls_beyond_the_per_round_cap_are_ignored() {
    let _lock = common::test_lock();
    let mock = common::MockUpstream::start();
    let _workspace = common::setup_mock_workspace(&mock);
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    mock.push_reply(common::Reply::Raw(
        StatusCode::OK,
        tool_calls_sse(&["q1", "q2", "q3", "q4", "q5"]),
    ));
    mock.set_brave_results(Some("result"));
    mock.set_chunks(&["Final answer."]);

    let (app, _services) = common::workspace_router(resolve_static_root());
    let (cookie, csrf) = common::guest_session(&app).await;
    let (status, body) = post_chat(
        &app,
        &cookie,
        &csrf,
        json!({"message": "search a lot", "set_name": "default", "model_name": "default", "web_search": true}),
    )
    .await;
    env::remove_var("BRAVE_API_KEY");

    assert_eq!(status, StatusCode::OK);
    let queries: Vec<String> = mock.brave_requests().into_iter().map(|r| r.query).collect();
    assert_eq!(queries, ["q1", "q2", "q3"], "only the first 3 calls of a round run");
    assert_eq!(body.matches("Searching for:").count(), 3, "body: {body}");
    assert!(body.contains("Final answer."), "body: {body}");
}

#[tokio::test]
async fn transport_error_detail_omits_the_upstream_url() {
    let _lock = common::test_lock();
    env::set_var("SECRET_KEY", "integration_test_secret");
    let _workspace = common::TestWorkspace::with_config(
        r#"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "http://127.0.0.1:1/private-upstream-path/v1"
    api_key: "${OPENAI_API_KEY}"
    context_size: 4096
    rate_limit_retries: 0
    privacy_level: private
"#,
    );
    let (app, _services) = common::workspace_router(resolve_static_root());
    let (cookie, csrf) = common::guest_session(&app).await;
    let (status, body) = post_chat(
        &app,
        &cookie,
        &csrf,
        json!({"message": "hello", "set_name": "default", "model_name": "default"}),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("[ConsoleError]"), "the console detail is still sent: {body}");
    for leak in ["127.0.0.1", "private-upstream-path", "http://"] {
        assert!(!body.contains(leak), "client-visible error leaks {leak:?}: {body}");
    }
}
