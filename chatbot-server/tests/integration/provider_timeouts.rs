//! A hung LLM upstream ends the turn within the provider's `request_timeout`
//! with the documented `[Error]` text, and the generation lease is released
//! so the next turn goes through. Covers an upstream that never answers and
//! one that sends headers and a first delta and then stalls, for the
//! OpenAI-compatible and xAI providers, on the legacy and durable `/chat`.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService,
    config::{PrivacyLevel, ProviderConfig, SearchProvidersConfig},
    config_source::{ConfigSource, DestinationPolicy},
    enc_key::EncryptionKey,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, generation_deps::GenerationDeps, identity::RequestIdentity,
    policy::RatePolicy, resolve_static_root, services::AppServices,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tower::ServiceExt;

const KEY: &str = "provider-timeout-user-key";
const TIMEOUT_SECS: f64 = 0.5;
/// Far below the 300 s default, far above the configured timeout.
const BOUND: Duration = Duration::from_secs(20);

#[derive(Clone, Copy)]
enum Hang {
    /// Accept the request and never answer.
    Silent,
    /// Send 200 headers and one delta, then stall.
    MidStream,
}

fn sse_event(kind: &str, text: &str) -> String {
    let event = if kind == "xai" {
        json!({"type": "response.output_text.delta", "delta": text})
    } else {
        json!({"choices": [{"delta": {"content": text}}]})
    };
    format!("data: {event}\n\n")
}

async fn read_request(stream: &mut TcpStream) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.unwrap_or(0);
        if read == 0 {
            return;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buffer.len() >= end + 4 + length {
                return;
            }
        }
    }
}

/// Fake provider: the first request hangs as `hang`, later ones answer
/// "recovered". Hung sockets stay open until the test ends.
async fn spawn_upstream(kind: &'static str, hang: Hang) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                if let Hang::MidStream = hang {
                    let first = sse_event(kind, "partial");
                    let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
                    let chunk = format!("{:x}\r\n{first}\r\n", first.len());
                    let _ = stream.write_all(format!("{head}{chunk}").as_bytes()).await;
                    let _ = stream.flush().await;
                }
                held.push(stream);
                continue;
            }
            let body = format!("{}data: [DONE]\n\n", sse_event(kind, "recovered"));
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (base, hits, task)
}

struct Fixture {
    _root: tempfile::TempDir,
    app: Router,
    cookie: String,
    csrf: String,
    set_id: String,
    /// Set version before any turn; a failed turn persists nothing.
    version: u64,
    hits: Arc<AtomicUsize>,
    upstream: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.upstream.abort();
    }
}

async fn fixture(kind: &'static str, hang: Hang) -> Fixture {
    let (base, hits, upstream) = spawn_upstream(kind, hang).await;
    let provider = ProviderConfig {
        privacy_level: PrivacyLevel::Private, provider_name: "default".into(), provider_type: kind.into(),
        tier: None, model_name: "model".into(), context_size: Some(32768), base_url: base,
        api_key: Some("test-key".into()), allowed_providers: Vec::new(), request_timeout: Some(TIMEOUT_SECS),
        rate_limit_retries: Some(0), rate_limit_max_wait_secs: None, test_chunks: None,
        search: false, xai_search: false, xai_zdr: false,
    };
    let config = ConfigSource::new(true, 3600, "system".into(), "http://127.0.0.1:9".into())
        .with_destination_policy(DestinationPolicy::from_providers(
            &[provider.clone()], &SearchProvidersConfig::default(), PrivacyLevel::Private, PrivacyLevel::Private));
    let identity = RequestIdentity::with_store_and_config(Arc::new(HttpSessionStore::new(3600)), config.clone());
    let login = identity.finalize_login(None, "alice").unwrap();
    let root = tempfile::tempdir().unwrap();
    let accounts = AccountService::with_root_and_secret(root.path().to_owned(), "provider_timeout_secret");
    let key = EncryptionKey::from_header_value(KEY).unwrap();
    let mut users = accounts.users().unwrap();
    users.create_user("alice", "unused-password-hash").unwrap();
    users.ensure_key_verifier("alice", key.as_bytes()).unwrap();
    let chat = ChatService::with_storage_and_accounts(
        Arc::new(ChatSessionStore::new(3600, "system".into())), root.path().to_owned(), accounts.clone());
    let history = chat.history().unwrap();
    let default_set = history.ensure_default_set_id("alice", &key).unwrap();
    let version = history.load("alice", default_set, &key).unwrap().version.get();
    let set_id = default_set.to_string();
    let services = AppServices::with_owned_stores(identity)
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_config_source(config)
        .with_rate_policy(RatePolicy::new(0, 0))
        .with_generation_deps(GenerationDeps::new(
            HashMap::from([("default".into(), provider)]), "default".into(), false, false, None));
    Fixture {
        _root: root,
        app: build_router_with_services(resolve_static_root(), services),
        cookie: login.set_cookie.split(';').next().unwrap().to_owned(),
        csrf: login.csrf_token,
        set_id,
        version,
        hits,
        upstream,
    }
}

/// POST /chat and read the whole response, bounded by `BOUND`.
async fn chat(f: &Fixture, message: &str, durable: bool) -> (StatusCode, String, Duration) {
    let started = Instant::now();
    let mut request = Request::builder()
        .method("POST")
        .uri("/chat")
        .header(header::COOKIE, &f.cookie)
        .header("X-CSRF-Token", &f.csrf)
        .header("X-Enc-Key", KEY)
        .header(header::CONTENT_TYPE, "application/json");
    if durable {
        request = request.header("X-Generation-Mode", "durable");
    }
    let mut payload = json!({"set_id": f.set_id, "message": message});
    if durable {
        payload["expected_version"] = json!(f.version);
    }
    let body = Body::from(payload.to_string());
    let call = async {
        let response = f.app.clone().oneshot(request.body(body).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    };
    let (status, text) = tokio::time::timeout(BOUND, call)
        .await
        .unwrap_or_else(|_| panic!("/chat did not finish within {BOUND:?} of a hung upstream"));
    (status, text, started.elapsed())
}

async fn hung_turn_errors_then_next_turn_succeeds(kind: &'static str, hang: Hang) {
    let f = fixture(kind, hang).await;
    let (status, text, elapsed) = chat(&f, "first question", false).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("[Error]"), "a hung {kind} upstream must end in an error turn: {text}");
    assert!(!text.contains("recovered"), "the hung request must not be retried silently: {text}");
    if let Hang::MidStream = hang {
        assert!(text.contains("partial"), "text before the stall still streams: {text}");
    }
    assert!(elapsed >= Duration::from_secs_f64(TIMEOUT_SECS * 0.8), "ended before the timeout: {elapsed:?}");

    let (status, text, _) = chat(&f, "second question", false).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(text.contains("recovered") && !text.contains("[Error]"), "the lease must be released: {text}");
    assert_eq!(f.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn openai_upstream_that_never_answers_times_out() {
    hung_turn_errors_then_next_turn_succeeds("openai", Hang::Silent).await;
}

#[tokio::test]
async fn openai_upstream_that_stalls_mid_stream_times_out() {
    hung_turn_errors_then_next_turn_succeeds("openai", Hang::MidStream).await;
}

#[tokio::test]
async fn xai_upstream_that_never_answers_times_out() {
    hung_turn_errors_then_next_turn_succeeds("xai", Hang::Silent).await;
}

#[tokio::test]
async fn xai_upstream_that_stalls_mid_stream_times_out() {
    hung_turn_errors_then_next_turn_succeeds("xai", Hang::MidStream).await;
}

fn events(text: &str) -> Vec<Value> {
    text.lines().filter(|line| !line.trim().is_empty()).map(|line| serde_json::from_str(line).unwrap()).collect()
}

/// The page's durable path: the generation settles as failed within the
/// bound and the next admission is accepted, not refused as still active.
#[tokio::test]
async fn durable_generation_on_a_stalled_upstream_fails_and_frees_the_next_turn() {
    let f = fixture("openai", Hang::MidStream).await;
    let (status, text, _) = chat(&f, "first question", true).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{text}");
    let first = events(&text);
    assert!(
        first.iter().any(|event| event["type"] == "ended" && event["text"] == "failed"),
        "stalled generation must end as failed: {text}"
    );

    let (status, text, _) = chat(&f, "second question", true).await;
    assert_eq!(status, StatusCode::ACCEPTED, "next turn must be admitted: {text}");
    let second = events(&text);
    let reply: String = second
        .iter()
        .filter(|event| event["type"] == "delta")
        .map(|event| event["text"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(reply, "recovered", "{text}");
    assert!(second.iter().any(|event| event["type"] == "saved"), "{text}");
}
