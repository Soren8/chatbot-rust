use std::env;

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use chatbot_server::{build_router, resolve_static_root};
use serde_json::json;
use tower::ServiceExt;

use crate::common;

/// Scripts the mock upstream, makes a POST /chat request with web_search
/// enabled, and returns the response body text.
async fn chat_with_search(
    brave_api_key: Option<&str>,
    tool_call_query: Option<&str>,
    brave_results: Option<&str>,
    final_chunks: &[&str],
) -> String {
    env::set_var("SECRET_KEY", "search_test_secret");
    let mock = common::MockUpstream::start();
    let _workspace = mock.workspace();

    if let Some(key) = brave_api_key {
        env::set_var("BRAVE_API_KEY", key);
    } else {
        env::remove_var("BRAVE_API_KEY");
    }
    mock.set_tool_query(tool_call_query);
    mock.set_brave_results(brave_results);
    mock.set_chunks(final_chunks);

    let static_root = resolve_static_root();
    let app = build_router(static_root);

    let home_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("GET /");

    let set_cookie = home_response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let home_bytes = to_bytes(home_response.into_body(), 256 * 1024)
        .await
        .unwrap();
    let home_text = std::str::from_utf8(&home_bytes).unwrap();
    let csrf_token = chatbot_test_support::extract_meta_csrf_token(home_text)
        .expect("csrf token");

    let payload = json!({
        "message": "What is the weather today?",
        "set_name": "default",
        "model_name": "default",
        "web_search": true,
    });

    let chat_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRF-Token", &csrf_token)
                .header(header::COOKIE, common::extract_cookie(&set_cookie))
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .expect("POST /chat");

    assert_eq!(chat_response.status(), StatusCode::OK);

    let body_bytes = to_bytes(chat_response.into_body(), 512 * 1024)
        .await
        .unwrap();
    let body = std::str::from_utf8(&body_bytes).unwrap().to_owned();

    env::remove_var("BRAVE_API_KEY");

    body
}

#[tokio::test]
async fn search_emits_think_tags_and_final_answer() {
    common::init_tracing();
    let _guard = common::test_lock();

    let body = chat_with_search(
        Some("test-brave-key"),
        Some("weather today"),
        Some("Atlanta: 72°F, sunny"),
        &["The weather is nice today."],
    )
    .await;

    assert!(
        body.contains("<think>Searching for: weather today...</think>"),
        "expected search think tag, got: {body}"
    );
    assert!(
        body.contains("<think>Search complete.</think>"),
        "expected search complete tag, got: {body}"
    );
    assert!(
        body.contains("The weather is nice today."),
        "expected final answer chunk, got: {body}"
    );
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0,
        "no 5xx errors expected"
    );
}

#[tokio::test]
async fn search_streams_direct_answer_without_tool_call() {
    common::init_tracing();
    let _guard = common::test_lock();

    let body = chat_with_search(
        Some("test-brave-key"),
        None,
        None,
        &["Direct answer while search is enabled."],
    )
    .await;

    assert!(
        !body.contains("<think>Searching"),
        "direct answer should not emit search status, got: {body}"
    );
    assert!(
        body.contains("Direct answer while search is enabled."),
        "expected direct stream content, got: {body}"
    );
}

#[tokio::test]
async fn search_falls_back_to_streaming_when_brave_not_configured() {
    common::init_tracing();
    let _guard = common::test_lock();

    // No BRAVE_API_KEY → brave_client() returns None → falls back to stream_chat
    let body = chat_with_search(
        None,
        None,
        None,
        &["Regular answer without search."],
    )
    .await;

    assert!(
        !body.contains("<think>Searching"),
        "no search tags expected when Brave not configured, got: {body}"
    );
    assert!(
        body.contains("Regular answer without search."),
        "expected fallback stream chunk, got: {body}"
    );
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0,
        "no 5xx errors expected"
    );
}

#[tokio::test]
async fn search_skipped_when_web_search_false() {
    common::init_tracing();
    let _guard = common::test_lock();

    env::set_var("SECRET_KEY", "search_test_secret");
    let mock = common::MockUpstream::start();
    let _workspace = mock.workspace();
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    mock.set_tool_query(Some("should not be called"));
    mock.set_chunks(&["Direct answer."]);

    let static_root = resolve_static_root();
    let app = build_router(static_root);

    let home_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let set_cookie = home_response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .to_owned();
    let home_bytes = to_bytes(home_response.into_body(), 256 * 1024).await.unwrap();
    let home_text = std::str::from_utf8(&home_bytes).unwrap();
    let csrf_token = chatbot_test_support::extract_meta_csrf_token(home_text)
        .unwrap();

    // web_search: false
    let payload = json!({
        "message": "Hello",
        "set_name": "default",
        "model_name": "default",
        "web_search": false,
    });

    let chat_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .header("X-CSRF-Token", &csrf_token)
                .header(header::COOKIE, common::extract_cookie(&set_cookie))
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(chat_response.status(), StatusCode::OK);
    let body_bytes = to_bytes(chat_response.into_body(), 512 * 1024).await.unwrap();
    let body = std::str::from_utf8(&body_bytes).unwrap();

    assert!(
        !body.contains("<think>Searching"),
        "search should not run when web_search=false, got: {body}"
    );
    assert!(
        body.contains("Direct answer."),
        "expected regular stream chunk, got: {body}"
    );

    env::remove_var("BRAVE_API_KEY");
    assert_eq!(chatbot_server::test_instrumentation::take_error_count(), 0);
}

#[tokio::test]
async fn search_result_is_sent_in_real_openai_followup_request() {
    common::init_tracing();
    let _guard = common::test_lock();

    let mock = common::MockUpstream::start();
    mock.set_tool_query(Some("weather today"));
    mock.set_brave_results(Some("UNIQUE-BRAVE-RESULT-7f3a"));
    mock.set_chunks(&["final answer"]);
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    env::set_var("SECRET_KEY", "search_test_secret");

    let _workspace = mock.workspace();
    let app = build_router(resolve_static_root());
    let home = app.clone().oneshot(
        Request::builder().method(Method::GET).uri("/").body(Body::empty()).unwrap()
    ).await.expect("GET /");
    let cookie = home.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap().to_owned();
    let home_body = to_bytes(home.into_body(), 256 * 1024).await.unwrap();
    let csrf = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&home_body).unwrap()).expect("csrf token");
    let response = app.oneshot(Request::builder()
        .method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-CSRF-Token", csrf)
        .header(header::COOKIE, common::extract_cookie(&cookie))
        .body(Body::from(serde_json::to_vec(&json!({
            "message": "What is the weather today?", "set_name": "default",
            "model_name": "default", "web_search": true,
        })).unwrap())).unwrap()).await.expect("POST /chat");
    assert_eq!(response.status(), StatusCode::OK);
    let body_bytes = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
    let body = std::str::from_utf8(&body_bytes).unwrap().to_owned();

    env::remove_var("BRAVE_API_KEY");
    let requests = mock.requests();
    assert_eq!(requests.len(), 2, "exactly two model requests expected");
    let (request_one, request_two) = (&requests[0], &requests[1]);

    assert!(request_one["tools"].as_array().unwrap().iter().any(|tool| {
        tool["function"]["name"] == "brave_web_search"
    }), "first request must define brave_web_search: {request_one}");
    let messages = request_two["messages"].as_array().expect("second request messages");
    assert!(messages.iter().any(|message| {
        message["role"] == "user"
            && message["content"].as_array().is_some_and(|parts| {
                let content = parts.iter().filter_map(|part| part["text"].as_str()).collect::<String>();
                content.contains("[Web search results for \"weather today\"]")
                    && content.contains("UNIQUE-BRAVE-RESULT-7f3a")
            })
    }), "second request must contain injected Brave result: {request_two}");
    assert!(messages.iter().any(|message| {
        message["role"] == "user"
            && message["content"].as_array().is_some_and(|parts| {
                parts.iter().any(|part| part["text"].as_str().is_some_and(|text| text.contains("What is the weather today?")))
            })
    }), "second request must retain original question: {request_two}");
    assert!(body.contains("final answer"), "expected final answer, got: {body}");
    assert!(body.contains("<think>Search complete.</think>"), "expected search complete marker, got: {body}");
}

#[tokio::test]
async fn search_result_injected_into_augmented_messages() {
    common::init_tracing();
    let _guard = common::test_lock();

    // Brave results contain a unique token we can check made it to the model
    // (visible in the augmented user message that stream_chat receives).
    // The final chunks come from the scripted upstream, so the search
    // result text itself won't appear in the response — but no error should occur
    // and the response should stream successfully.
    let body = chat_with_search(
        Some("test-brave-key"),
        Some("Rust programming language"),
        Some("Rust is a systems language focused on safety and performance."),
        &["Here is what I found about Rust."],
    )
    .await;

    assert!(
        body.contains("Here is what I found about Rust."),
        "expected final stream chunk, got: {body}"
    );
    assert!(
        body.contains("<think>Searching for: Rust programming language...</think>"),
        "expected search think tag, got: {body}"
    );
    assert_eq!(
        chatbot_server::test_instrumentation::take_error_count(),
        0,
        "no 5xx errors expected"
    );
}

#[tokio::test]
async fn premium_search_provider_rejects_search_from_free_accounts() {
    common::init_tracing();
    let _guard = common::test_lock();

    env::set_var("SECRET_KEY", "search_test_secret");
    let mock = common::MockUpstream::start();
    let _workspace = common::TestWorkspace::with_config(&format!(
        r#"
search_providers:
  brave:
    tier: premium
    base_url: "{brave}"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "{base}"
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
    privacy_level: private
"#,
        brave = mock.brave_base_url(),
        base = mock.base_url(),
    ));
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    mock.set_chunks(&["Direct answer."]);

    let app = build_router(resolve_static_root());
    let home_response = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = common::extract_cookie(
        home_response.headers()[header::SET_COOKIE].to_str().unwrap(),
    );
    let home_bytes = to_bytes(home_response.into_body(), 256 * 1024).await.unwrap();
    let csrf_token = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&home_bytes).unwrap())
        .unwrap();

    let chat = |web_search: bool| {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/chat")
            .header(header::CONTENT_TYPE, "application/json")
            .header("X-CSRF-Token", &csrf_token)
            .header(header::COOKIE, &cookie)
            .body(Body::from(
                serde_json::to_vec(&json!({
                    "message": "Hello",
                    "set_name": "default",
                    "model_name": "default",
                    "web_search": web_search,
                }))
                .unwrap(),
            ))
            .unwrap();
        app.clone().oneshot(request)
    };

    let denied = chat(true).await.unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denial: serde_json::Value =
        serde_json::from_slice(&to_bytes(denied.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(denial["error"], "Web search requires a Premium account");

    let allowed = chat(false).await.unwrap();
    assert_eq!(allowed.status(), StatusCode::OK, "chat without search stays available");
    let _ = to_bytes(allowed.into_body(), 512 * 1024).await.unwrap();

    env::remove_var("BRAVE_API_KEY");
}
