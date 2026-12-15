use crate::common;

use std::{io::Write, sync::{Arc, Mutex}};

use axum::{body::{to_bytes, Body}, http::{header, Request, StatusCode}};
use chatbot_server::{build_router, resolve_static_root};
use serde_json::json;
use tower::ServiceExt;

#[derive(Clone)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Logs;
    fn make_writer(&'a self) -> Self::Writer { self.clone() }
}

/// Mock upstream that answers every model request with `status` and `body`.
fn upstream(status: StatusCode, body: String) -> common::MockUpstream {
    let mock = common::MockUpstream::start();
    mock.set_reply(common::Reply::Raw(status, body));
    mock
}

fn provider_config(base: &str, provider: &str) -> String {
    format!("llms:\n  - provider_name: default\n    type: {provider}\n    model_name: test\n    base_url: '{base}'\n    api_key: '${{OPENAI_API_KEY}}'\n    context_size: 4096\n    rate_limit_retries: 0\n")
}

async fn chat(base: &str, provider: &str, message: &str, search: bool) -> String {
    chat_with_config(&provider_config(base, provider), message, search).await
}

async fn chat_with_config(config: &str, message: &str, search: bool) -> String {
    std::env::set_var("SECRET_KEY", "provider_log_privacy_secret");
    let _workspace = common::TestWorkspace::with_config(config);
    let app = build_router(resolve_static_root());
    let home = app.clone().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = common::extract_cookie(home.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap());
    let html = to_bytes(home.into_body(), 512 * 1024).await.unwrap();
    let csrf = chatbot_test_support::extract_meta_csrf_token(std::str::from_utf8(&html).unwrap()).unwrap();
    let payload = json!({"message": message, "set_name": "default", "model_name": "default", "web_search": search});
    let response = app.oneshot(Request::builder().method("POST").uri("/chat")
        .header(header::COOKIE, cookie).header("X-CSRF-Token", csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string())).unwrap()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    String::from_utf8(to_bytes(response.into_body(), 512 * 1024).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn upstream_content_never_enters_logs() {
    let _lock = common::test_lock();
    let logs = Logs(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG)
        .with_ansi(false).with_writer(logs.clone()).finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Thread-local installs do not rebuild tracing's global callsite-interest
    // cache; rebuild here so capture does not depend on cross-test ordering.
    tracing::callsite::rebuild_interest_cache();
    let prompt = "SEC006_PRIVATE_PROMPT_4729";
    let delta = "SEC006_PRIVATE_CHUNK_8351";
    let secret = "SEC006_PRIVATE_KEY_6943";
    let error = format!("upstream echoed {prompt} and {secret}");
    for kind in ["xai", "openai"] {
        let success = if kind == "xai" {
            format!("data: {}\n\ndata: [DONE]\n\n", json!({"type":"response.output_text.delta","delta":delta}))
        } else {
            format!("data: {}\n\ndata: [DONE]\n\n", json!({"choices":[{"delta":{"content":delta}}]}))
        };
        let mock = upstream(StatusCode::OK, success);
        let answer = chat(&mock.base_url(), kind, prompt, false).await;
        assert!(answer.contains(delta));
        let mock = upstream(StatusCode::BAD_REQUEST, error.clone());
        let answer = chat(&mock.base_url(), kind, prompt, false).await;
        assert!(answer.contains("400"), "{answer}");
        assert!(!answer.contains(prompt) && !answer.contains(secret), "upstream echo must not reach client");
    }
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for sentinel in [prompt, delta, secret] {
        assert!(!output.contains(sentinel), "logs contain {sentinel}");
    }
    assert!(output.contains("400"), "status missing from logs");
}

#[tokio::test]
async fn in_band_sse_error_does_not_echo_private_content() {
    let _lock = common::test_lock();
    let logs = Logs(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG)
        .with_ansi(false).with_writer(logs.clone()).finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Thread-local installs do not rebuild tracing's global callsite-interest
    // cache; rebuild here so capture does not depend on cross-test ordering.
    tracing::callsite::rebuild_interest_cache();
    let prompt = "SEC012_PRIVATE_PROMPT_4729";
    let secret = "SEC012_PRIVATE_KEY_6943";
    let body = format!("data: {}\n\n", json!({"error": {"message": format!("upstream echoed {prompt} and {secret}"), "code": 502}}));

    for search in [false, true] {
        if search {
            std::env::set_var("BRAVE_API_KEY", "fake-brave-key");
        }
        let mock = upstream(StatusCode::OK, body.clone());
        let answer = chat(&mock.base_url(), "openai", prompt, search).await;
        if search {
            std::env::remove_var("BRAVE_API_KEY");
        }

        assert!(answer.contains("Error"), "in-band SSE error must terminate as error (search={search}): {answer}");
        for sentinel in [prompt, secret] {
            assert!(!answer.contains(sentinel), "client stream leaked {sentinel} (search={search}): {answer}");
        }
    }

    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for sentinel in [prompt, secret] {
        assert!(!output.contains(sentinel), "logs contain {sentinel}");
    }
}

#[tokio::test]
async fn search_query_never_enters_logs() {
    let _lock = common::test_lock();
    let logs = Logs(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt().with_max_level(tracing::Level::DEBUG)
        .with_ansi(false).with_writer(logs.clone()).finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // Thread-local installs do not rebuild tracing's global callsite-interest
    // cache; rebuild here so capture does not depend on cross-test ordering.
    tracing::callsite::rebuild_interest_cache();
    let query = "SEC006_PRIVATE_SEARCH_QUERY_1607";
    std::env::set_var("BRAVE_API_KEY", "fake-brave-key");
    let mock = common::MockUpstream::start();
    mock.set_tool_query(Some(query));
    mock.set_brave_results(Some("fake results"));
    mock.set_chunks(&["answer"]);
    let config = format!(
        "search_providers:\n  brave:\n    base_url: '{}'\n{}",
        mock.brave_base_url(),
        provider_config(&mock.base_url(), "openai")
    );
    let result = chat_with_config(&config, "hello", true).await;
    std::env::remove_var("BRAVE_API_KEY");
    assert_eq!(mock.brave_requests().len(), 1, "the search must reach the Brave upstream");
    assert!(result.contains(query), "query still shown to requesting client: {result}");
    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!output.contains(query), "search query entered tracing logs");
}
