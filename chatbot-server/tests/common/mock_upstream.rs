//! Scripted local OpenAI-compatible, xAI Responses and Brave Search upstreams.
//!
//! Tests point a provider `base_url` (and `search_providers.brave.base_url`)
//! at [`MockUpstream`], so generation runs the real provider HTTP/SSE code.
//! `POST /v1/chat/completions` and `POST /v1/responses` share one script and
//! differ only in event format. The server runs on its own thread and
//! runtime, so it serves sync and async tests alike and stops when the
//! handle drops.

use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use bytes::Bytes;
use serde_json::{json, Value};

/// Chunk that ends the SSE body with a transport error at that point; text
/// chunks before it reach the client first.
pub const STREAM_ERROR: &str = "__STREAM_ERROR__";

/// Text the server's Brave client puts before the scripted results.
pub const BRAVE_RESULT_PREFIX: &str = "https://search.mock/\n";

/// One scripted answer to a model request.
#[derive(Clone)]
pub enum Reply {
    /// Content deltas, then `[DONE]`. [`STREAM_ERROR`] aborts the body there.
    Chunks(Vec<String>),
    /// A `brave_web_search` tool call for this query (chat completions only).
    ToolCall(String),
    /// This status and raw body (`text/event-stream`).
    Raw(StatusCode, String),
    /// Accept the request and never answer.
    Hang,
    /// Send these content deltas, then stall without ending the body.
    StallAfter(Vec<String>),
}

/// A Brave Search request the mock received.
#[derive(Clone, Debug)]
pub struct BraveRequest {
    pub query: String,
    pub token: Option<String>,
}

#[derive(Default)]
struct Script {
    chunks: Vec<String>,
    delay: Duration,
    tool_query: Option<String>,
    queued: VecDeque<Reply>,
    fixed: Option<Reply>,
    requests: Vec<Value>,
    xai_requests: Vec<Value>,
    brave_results: Option<String>,
    brave_requests: Vec<BraveRequest>,
}

type Shared = Arc<Mutex<Script>>;

fn lock(script: &Shared) -> std::sync::MutexGuard<'_, Script> {
    script.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct MockUpstream {
    addr: SocketAddr,
    script: Shared,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl MockUpstream {
    /// Starts the mock. With no script, chat requests answer an empty stream
    /// and Brave requests answer HTTP 502.
    pub fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
        listener.set_nonblocking(true).expect("nonblocking mock listener");
        let addr = listener.local_addr().expect("mock upstream address");
        let script = Shared::default();
        let app = Router::new()
            .route("/v1/chat/completions", post(chat_completions))
            .route("/v1/responses", post(xai_responses))
            .route("/brave/llm/context", get(brave_search))
            .with_state(script.clone());
        let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("mock upstream runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                tokio::select! {
                    _ = axum::serve(listener, app) => {}
                    _ = stopped => {}
                }
            });
        });
        Self { addr, script, shutdown: Some(shutdown), thread: Some(thread) }
    }

    /// Provider `base_url` for this mock.
    pub fn base_url(&self) -> String {
        format!("http://{}/v1", self.addr)
    }

    /// `search_providers.brave.base_url` for this mock.
    pub fn brave_base_url(&self) -> String {
        format!("http://{}/brave", self.addr)
    }

    /// The standard single-provider test config, pointed at this mock.
    pub fn openai_config(&self) -> String {
        format!(
            r#"
search_providers:
  brave:
    base_url: "{brave}"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "{base}"
    api_key: "${{OPENAI_API_KEY}}"
    context_size: 4096
    # Test-only classification: the loopback mock retains nothing.
    privacy_level: private
"#,
            brave = self.brave_base_url(),
            base = self.base_url(),
        )
    }

    /// [`super::TestWorkspace`] with [`Self::openai_config`].
    pub fn workspace(&self) -> super::TestWorkspace {
        super::TestWorkspace::with_config(&self.openai_config())
    }

    /// Content deltas answered to every request without a queued reply.
    pub fn set_chunks(&self, chunks: &[&str]) {
        lock(&self.script).chunks = chunks.iter().map(|chunk| chunk.to_string()).collect();
    }

    /// Delay before each scripted delta.
    pub fn set_chunk_delay_ms(&self, delay_ms: u64) {
        lock(&self.script).delay = Duration::from_millis(delay_ms);
    }

    /// When set, every request that offers tools gets a `brave_web_search`
    /// call for this query instead of the content deltas.
    pub fn set_tool_query(&self, query: Option<&str>) {
        lock(&self.script).tool_query = query.map(str::to_owned);
    }

    /// Brave answers one result whose snippet is `results` (the server shows
    /// it as [`BRAVE_RESULT_PREFIX`] + `results`); `None` answers HTTP 502.
    pub fn set_brave_results(&self, results: Option<&str>) {
        lock(&self.script).brave_results = results.map(str::to_owned);
    }

    /// Answer the next model request with `reply`, before the defaults.
    pub fn push_reply(&self, reply: Reply) {
        lock(&self.script).queued.push_back(reply);
    }

    /// Answer every request without a queued reply with `reply`, in place of
    /// the content deltas and tool query.
    pub fn set_reply(&self, reply: Reply) {
        lock(&self.script).fixed = Some(reply);
    }

    /// JSON bodies of the chat-completions requests received so far.
    pub fn requests(&self) -> Vec<Value> {
        lock(&self.script).requests.clone()
    }

    pub fn request_count(&self) -> usize {
        lock(&self.script).requests.len()
    }

    /// JSON bodies of the xAI Responses requests received so far.
    pub fn xai_requests(&self) -> Vec<Value> {
        lock(&self.script).xai_requests.clone()
    }

    pub fn brave_requests(&self) -> Vec<BraveRequest> {
        lock(&self.script).brave_requests.clone()
    }
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Dialect {
    ChatCompletions,
    XaiResponses,
}

fn delta(dialect: Dialect, chunk: &str) -> Bytes {
    let event = match dialect {
        Dialect::ChatCompletions => json!({"choices": [{"delta": {"content": chunk}}]}),
        Dialect::XaiResponses => json!({"type": "response.output_text.delta", "delta": chunk}),
    };
    Bytes::from(format!("data: {event}\n\n"))
}

fn done(dialect: Dialect) -> Bytes {
    match dialect {
        Dialect::ChatCompletions => Bytes::from_static(b"data: [DONE]\n\n"),
        Dialect::XaiResponses => {
            Bytes::from_static(b"data: {\"type\":\"response.completed\"}\n\ndata: [DONE]\n\n")
        }
    }
}

fn sse(status: StatusCode, body: Body) -> Response {
    (status, [(header::CONTENT_TYPE, "text/event-stream")], body).into_response()
}

async fn chat_completions(State(script): State<Shared>, Json(request): Json<Value>) -> Response {
    answer(script, Dialect::ChatCompletions, request).await
}

async fn xai_responses(State(script): State<Shared>, Json(request): Json<Value>) -> Response {
    answer(script, Dialect::XaiResponses, request).await
}

async fn answer(script: Shared, dialect: Dialect, request: Value) -> Response {
    let (reply, delay) = {
        let mut script = lock(&script);
        let offers_tools = dialect == Dialect::ChatCompletions
            && request.get("tools").is_some_and(|tools| !tools.is_null());
        match dialect {
            Dialect::ChatCompletions => script.requests.push(request),
            Dialect::XaiResponses => script.xai_requests.push(request),
        }
        let reply = match script.queued.pop_front().or_else(|| script.fixed.clone()) {
            Some(reply) => reply,
            None => match (&script.tool_query, offers_tools) {
                (Some(query), true) => Reply::ToolCall(query.clone()),
                _ => Reply::Chunks(script.chunks.clone()),
            },
        };
        (reply, script.delay)
    };
    match reply {
        Reply::Chunks(chunks) => sse(StatusCode::OK, Body::from_stream(async_stream::stream! {
            for chunk in chunks {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                if chunk == STREAM_ERROR {
                    // Let the server flush earlier deltas before the abort.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    yield Err(std::io::Error::other("scripted stream error"));
                    return;
                }
                yield Ok(delta(dialect, &chunk));
            }
            yield Ok(done(dialect));
        })),
        Reply::ToolCall(query) => {
            let arguments = json!({"query": query}).to_string();
            let call = json!({"choices": [{"delta": {"tool_calls": [{
                "index": 0,
                "function": {"name": "brave_web_search", "arguments": arguments},
            }]}}]});
            sse(StatusCode::OK, Body::from(format!("data: {call}\n\ndata: [DONE]\n\n")))
        }
        Reply::Raw(status, body) => sse(status, Body::from(body)),
        Reply::Hang => std::future::pending().await,
        Reply::StallAfter(chunks) => sse(StatusCode::OK, Body::from_stream(async_stream::stream! {
            for chunk in chunks {
                yield Ok::<_, std::io::Error>(delta(dialect, &chunk));
            }
            std::future::pending::<()>().await;
        })),
    }
}

async fn brave_search(
    State(script): State<Shared>,
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let mut script = lock(&script);
    script.brave_requests.push(BraveRequest {
        query: params.get("q").cloned().unwrap_or_default(),
        token: headers
            .get("x-subscription-token")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    });
    match &script.brave_results {
        Some(results) => Json(json!({"grounding": {"generic": [{
            "url": BRAVE_RESULT_PREFIX.trim_end(),
            "title": null,
            "snippets": [results],
        }]}}))
        .into_response(),
        None => StatusCode::BAD_GATEWAY.into_response(),
    }
}
