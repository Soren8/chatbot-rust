use std::{
    env,
    sync::{Arc, Mutex, OnceLock},
};

use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
};
use chatbot_core::{
    account_service::AccountService,
    agent_log::{AgentLog, ThreadId},
    agent_thread::{EventBody, ThreadEvent},
    enc_key::EncryptionKey,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, identity::RequestIdentity, resolve_static_root,
    services::AppServices, threads::hub::ThreadHub,
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::broadcast,
    time::{timeout, Duration},
};
use tower::ServiceExt;

mod common;

const ALICE: &str = "web_search_alice";
const KEY_A: &str = "test-fernet-key-web-search";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
}

struct Actor {
    cookie: String,
    csrf: String,
}

struct Setup {
    _workspace: common::TestWorkspace,
    app: axum::Router,
    identity: Arc<HttpSessionStore>,
    hub: Arc<ThreadHub>,
}

impl Setup {
    fn new(port: u16, provider_privacy: &str) -> Self {
        env::set_var("SECRET_KEY", "agent-web-search-integration-test-secret");
        let config = format!(
            r#"
llms:
  - provider_name: local
    type: openai
    model_name: gpt-test
    base_url: http://127.0.0.1:{port}/v1
    api_key: "${{OPENAI_API_KEY}}"
    privacy_level: {provider_privacy}
external_connections:
  enabled: true
  allowed_users: [{ALICE}]
  allow_public_https: true
  targets: []
"#
        );
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(
            workspace.path().join("accounts"),
            "agent-web-search-verifier-secret",
        );
        accounts
            .users()
            .unwrap()
            .ensure_key_verifier(ALICE, KEY_A.as_bytes())
            .unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(
            Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
            workspace.path().to_path_buf(),
            accounts.clone(),
        );
        let hub = Arc::new(ThreadHub::new(Arc::new(
            AgentLog::open(workspace.path()).unwrap(),
        )));
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_thread_hub(hub.clone());
        Self {
            _workspace: workspace,
            app: build_router_with_services(resolve_static_root(), services),
            identity,
            hub,
        }
    }

    fn actor(&self) -> Actor {
        let login = self.identity.finalize_login(None, ALICE, true).unwrap();
        Actor {
            cookie: common::extract_cookie(&login.set_cookie),
            csrf: login.csrf_token,
        }
    }

    async fn call(&self, actor: &Actor, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &actor.cookie)
                    .header("X-Enc-Key", KEY_A)
                    .header("X-CSRF-Token", &actor.csrf)
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn thread(&self, actor: &Actor, privacy: &str) -> (String, ThreadId) {
        let (status, result) = self
            .call(
                actor,
                Method::POST,
                "/threads",
                json!({
                    "runtime":"native", "privacy":privacy, "custody":"attended",
                    "title":"Search", "settings":{"model":"local"}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{result}");
        let id = serde_json::from_value(result["thread"]["id"].clone()).unwrap();
        (format!("/threads/{id}"), id)
    }

    async fn events(&self, id: ThreadId) -> broadcast::Receiver<Arc<ThreadEvent>> {
        self.hub
            .load(ALICE, id, &EncryptionKey::from_header_value(KEY_A).unwrap())
            .await
            .unwrap()
            .events
            .subscribe()
    }
}

fn tool_call() -> String {
    let delta = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_search","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"rust async\"}"}}]},"finish_reason":null}]});
    format!(
        "data: {delta}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]})
    )
}

fn message(text: &str) -> String {
    format!(
        "data: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"delta":{"content":text},"finish_reason":"stop"}]})
    )
}

async fn model_server(streams: Vec<String>) -> (u16, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::<Value>::new()));
    let recorded = requests.clone();
    tokio::spawn(async move {
        let mut streams = streams.into_iter();
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buffer = [0u8; 8192];
            let header_end = loop {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 {
                    break None;
                }
                request.extend_from_slice(&buffer[..count]);
                if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") {
                    break Some(index + 4);
                }
            };
            let Some(header_end) = header_end else { continue };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length:")?.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while request.len() < header_end + length {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 { break; }
                request.extend_from_slice(&buffer[..count]);
            }
            recorded.lock().unwrap().push(
                serde_json::from_slice(&request[header_end..]).unwrap_or(Value::Null),
            );
            let body = streams.next().unwrap_or_else(|| message("done"));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        }
    });
    (port, requests)
}

async fn restore_env(vars: &[(&str, Option<String>)]) {
    for (name, value) in vars {
        match value {
            Some(value) => env::set_var(name, value),
            None => env::remove_var(name),
        }
    }
}

#[tokio::test]
async fn web_search_tool_call_records_search_item_without_injected_user_message() {
    let _guard = serial();
    let old = [
        ("BRAVE_API_KEY", env::var("BRAVE_API_KEY").ok()),
        ("CHATBOT_TEST_BRAVE_RESULTS", env::var("CHATBOT_TEST_BRAVE_RESULTS").ok()),
    ];
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    env::set_var("CHATBOT_TEST_BRAVE_RESULTS", "Rust async: https://example.test — unique search result");
    let (port, _) = model_server(vec![tool_call(), message("Here is the answer.")]).await;
    let setup = Setup::new(port, "non_private");
    let actor = setup.actor();
    let (path, id) = setup.thread(&actor, "non_private").await;
    let mut events = setup.events(id).await;
    let (status, response) = setup
        .call(
            &actor,
            Method::POST,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"Search for Rust async"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");

    let mut items: Vec<serde_json::Value> = Vec::new();
    timeout(Duration::from_secs(30), async {
        loop {
            let event = events.recv().await.unwrap();
            match &event.body {
                EventBody::ItemStarted { item }
                | EventBody::ItemUpdated { item }
                | EventBody::ItemCompleted { item } => {
                    let value = serde_json::to_value(item).unwrap();
                    let id = value["id"].clone();
                    if let Some(existing) = items.iter_mut().find(|item| item["id"] == id) {
                        *existing = value;
                    } else {
                        items.push(value);
                    }
                },
                EventBody::TurnCompleted { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("turn completes");

    let searches: Vec<_> = items.iter().filter(|item| item["type"] == "web_search").collect();
    assert!(!searches.is_empty(), "expected web-search item, got {items:?}");
    assert!(searches.iter().any(|item| {
        item["status"] == "completed"
            && item["results"].to_string().contains("unique search result")
    }), "expected completed search with stub result, got {searches:?}");
    assert_eq!(
        items.iter().filter(|item| item["type"] == "user_message").count(),
        1,
        "search tool results must not become injected user messages: {items:?}"
    );
    restore_env(&old).await;
}

#[tokio::test]
async fn chat_web_search_rejects_private_set_like_legacy() {
    let _guard = serial();
    let old = [
        ("BRAVE_API_KEY", env::var("BRAVE_API_KEY").ok()),
        ("CHATBOT_TEST_BRAVE_RESULTS", env::var("CHATBOT_TEST_BRAVE_RESULTS").ok()),
    ];
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    env::set_var("CHATBOT_TEST_BRAVE_RESULTS", "Rust async: https://example.test — unique chat search result");
    let (port, requests) = model_server(vec![tool_call(), message("Here is the answer.")]).await;
    let setup = Setup::new(port, "non_private");
    let actor = setup.actor();
    let (status, set) = setup
        .call(&actor, Method::POST, "/create_set", json!({"set_name":"search chat"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let (status, privacy) = setup
        .call(
            &actor,
            Method::POST,
            "/set_privacy",
            json!({"set_id":set["set_id"],"expected_version":set["version"],"privacy_level":"private"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{privacy}");
    let response = setup
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/chat")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &actor.cookie)
                .header("X-Enc-Key", KEY_A)
                .header("X-CSRF-Token", &actor.csrf)
                .body(Body::from(json!({
                    "message":"Search for Rust async",
                    "set_id":set["set_id"],
                    "model_name":"local",
                    "web_search":true
                }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 1024 * 1024).await.unwrap();
    assert_eq!(parts.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&body));
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({"error":"privacy_restricted","destination":"model"}));
    assert!(!parts.headers.contains_key("X-Thread-Id"), "ineligible search must be rejected before bridge turn");
    assert!(requests.lock().unwrap().is_empty(), "privacy denial must precede provider calls");
    restore_env(&old).await;
}

#[tokio::test]
async fn chat_web_search_uses_native_thread_search_tool() {
    let _guard = serial();
    let old = [
        ("BRAVE_API_KEY", env::var("BRAVE_API_KEY").ok()),
        ("CHATBOT_TEST_BRAVE_RESULTS", env::var("CHATBOT_TEST_BRAVE_RESULTS").ok()),
    ];
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    env::set_var("CHATBOT_TEST_BRAVE_RESULTS", "Rust async: https://example.test — unique chat search result");
    let (port, requests) = model_server(vec![tool_call(), message("Here is the answer.")]).await;
    let setup = Setup::new(port, "non_private");
    let actor = setup.actor();
    let (status, set) = setup.call(&actor, Method::POST, "/create_set", json!({"set_name":"search chat"})).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let (status, privacy) = setup.call(&actor, Method::POST, "/set_privacy", json!({"set_id":set["set_id"],"expected_version":set["version"],"privacy_level":"non_private"})).await;
    assert_eq!(status, StatusCode::OK, "{privacy}");
    let response = setup.app.clone().oneshot(Request::builder().method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json").header(header::COOKIE, &actor.cookie)
        .header("X-Enc-Key", KEY_A).header("X-CSRF-Token", &actor.csrf)
        .body(Body::from(json!({"message":"Search for Rust async","set_id":set["set_id"],"model_name":"local","web_search":true}).to_string())).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 1024 * 1024).await.unwrap();
    assert_eq!(parts.status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert!(parts.headers.contains_key("X-Thread-Id"));
    assert!(String::from_utf8_lossy(&body).contains("Here is the answer."));
    let thread_id = serde_json::from_value(json!(parts.headers["X-Thread-Id"].to_str().unwrap())).unwrap();
    let loaded = setup.hub.load(ALICE, thread_id, &EncryptionKey::from_header_value(KEY_A).unwrap()).await.unwrap();
    let records = setup.hub.log().read(ALICE, thread_id, &loaded.run_key, 0, usize::MAX).unwrap();
    let events = records.iter().map(|record| chatbot_core::agent_thread::decode(thread_id, record).unwrap()).collect::<Vec<_>>();
    assert!(events.iter().any(|event| matches!(&event.body,
        EventBody::ItemCompleted { item: chatbot_core::agent_thread::ThreadItem::UserMessage { content, .. } }
            if content.iter().any(|input| matches!(input, chatbot_core::agent_thread::UserInput::Text { text } if text == "Search for Rust async"))
    )), "stored user message must remain unchanged: {events:?}");
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "expected native agent to search then answer: {requests:?}");
    assert!(requests[0]["tools"].as_array().unwrap().iter().any(|tool| tool["function"]["name"] == "web_search"));
    assert!(requests[1].to_string().contains("unique chat search result"), "fake search backend result should be returned to the native agent: {requests:?}");
    drop(requests);
    restore_env(&old).await;
}

#[tokio::test]
async fn chat_web_search_without_brave_rejects_non_xai_provider() {
    let _guard = serial();
    let old = env::var("BRAVE_API_KEY").ok();
    env::remove_var("BRAVE_API_KEY");
    let (port, requests) = model_server(vec![message("Should not be requested.")]).await;
    let setup = Setup::new(port, "non_private");
    let actor = setup.actor();
    let (status, set) = setup.call(&actor, Method::POST, "/create_set", json!({"set_name":"search without backend"})).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let (status, privacy) = setup.call(&actor, Method::POST, "/set_privacy", json!({"set_id":set["set_id"],"expected_version":set["version"],"privacy_level":"non_private"})).await;
    assert_eq!(status, StatusCode::OK, "{privacy}");
    let response = setup.app.clone().oneshot(Request::builder().method(Method::POST).uri("/chat")
        .header(header::CONTENT_TYPE, "application/json").header(header::COOKIE, &actor.cookie)
        .header("X-Enc-Key", KEY_A).header("X-CSRF-Token", &actor.csrf)
        .body(Body::from(json!({"message":"Search for Rust async","set_id":set["set_id"],"model_name":"local","web_search":true}).to_string())).unwrap()).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = to_bytes(body, 1024 * 1024).await.unwrap();
    assert_eq!(parts.status, StatusCode::FORBIDDEN, "{}", String::from_utf8_lossy(&body));
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({"error":"privacy_restricted","destination":"native_search"}));
    assert!(!parts.headers.contains_key("X-Thread-Id"));
    assert!(requests.lock().unwrap().is_empty(), "unavailable search backend must reject before provider request");
    match old { Some(value) => env::set_var("BRAVE_API_KEY", value), None => env::remove_var("BRAVE_API_KEY") }
}

#[tokio::test]
async fn chat_without_web_search_omits_native_search_tool() {
    let _guard = serial();
    let old = [
        ("BRAVE_API_KEY", env::var("BRAVE_API_KEY").ok()),
        ("CHATBOT_TEST_BRAVE_RESULTS", env::var("CHATBOT_TEST_BRAVE_RESULTS").ok()),
    ];
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    env::set_var("CHATBOT_TEST_BRAVE_RESULTS", "must not be used");
    let (port, requests) = model_server(vec![message("No search."), message("Still no search.")]).await;
    let setup = Setup::new(port, "non_private");
    let actor = setup.actor();
    let (status, set) = setup.call(&actor, Method::POST, "/create_set", json!({"set_name":"chat without search"})).await;
    assert_eq!(status, StatusCode::OK, "{set}");
    let (status, privacy) = setup.call(&actor, Method::POST, "/set_privacy", json!({"set_id":set["set_id"],"expected_version":set["version"],"privacy_level":"non_private"})).await;
    assert_eq!(status, StatusCode::OK, "{privacy}");

    for web_search in [None, Some(false)] {
        let mut payload = json!({"message":"Answer without searching","set_id":set["set_id"],"model_name":"local"});
        if let Some(web_search) = web_search {
            payload["web_search"] = json!(web_search);
        }
        let response = setup.app.clone().oneshot(Request::builder().method(Method::POST).uri("/chat")
            .header(header::CONTENT_TYPE, "application/json").header(header::COOKIE, &actor.cookie)
            .header("X-Enc-Key", KEY_A).header("X-CSRF-Token", &actor.csrf)
            .body(Body::from(payload.to_string())).unwrap()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("search"));
    }

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "expected one native request per chat turn: {requests:?}");
    for request in requests.iter() {
        let tools = request["tools"].as_array().expect("provider tools list");
        assert!(!tools.iter().any(|tool| tool["function"]["name"] == "web_search"), "search disabled but web_search was offered: {tools:?}");
    }
    drop(requests);
    restore_env(&old).await;
}

#[tokio::test]
async fn private_thread_has_no_web_search_tool() {
    let _guard = serial();
    let old = [
        ("BRAVE_API_KEY", env::var("BRAVE_API_KEY").ok()),
        ("CHATBOT_TEST_BRAVE_RESULTS", env::var("CHATBOT_TEST_BRAVE_RESULTS").ok()),
    ];
    env::set_var("BRAVE_API_KEY", "test-brave-key");
    env::set_var("CHATBOT_TEST_BRAVE_RESULTS", "must not be used");
    let (port, requests) = model_server(vec![message("Private answer.")]).await;
    let setup = Setup::new(port, "private");
    let actor = setup.actor();
    let (path, id) = setup.thread(&actor, "private").await;
    let mut events = setup.events(id).await;
    let (status, response) = setup
        .call(
            &actor,
            Method::POST,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"Answer privately"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    timeout(Duration::from_secs(30), async {
        loop {
            if matches!(events.recv().await.unwrap().body, EventBody::TurnCompleted { .. }) {
                break;
            }
        }
    })
    .await
    .expect("turn completes");

    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "expected one provider request");
    let tools = requests[0]["tools"].as_array().expect("provider tools list");
    assert!(
        !tools.iter().any(|tool| tool["function"]["name"] == "web_search"),
        "private provider request must omit web_search: {tools:?}"
    );
    drop(requests);
    restore_env(&old).await;
}
