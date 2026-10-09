use std::{sync::{Arc, Mutex, OnceLock}, time::Duration};

use axum::{body::{to_bytes, Body}, http::{header, Method, Request, StatusCode}, Router};
use chatbot_core::{account_service::AccountService, agent_log::AgentLog, enc_key::EncryptionKey, session::{ChatService, ChatSessionStore}, session_identity::HttpSessionStore};
use chatbot_server::{build_router_with_services, identity::RequestIdentity, resolve_static_root, services::AppServices, threads::hub::ThreadHub};
use serde_json::{json, Value};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener, time::timeout};
use tower::ServiceExt;

mod common;

const ALICE: &str = "agent_memories_alice";
const KEY_A: &str = "test-fernet-key-agent-memories-alice";
const BOB: &str = "agent_memories_bob";
const KEY_B: &str = "test-fernet-key-agent-memories-bob";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

async fn model_server() -> (u16, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            let mut buffer = [0u8; 8192];
            let header_end = loop {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 { break None; }
                request.extend_from_slice(&buffer[..count]);
                if let Some(index) = request.windows(4).position(|window| window == b"\r\n\r\n") { break Some(index + 4); }
            };
            let Some(header_end) = header_end else { continue; };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length = headers.lines().find_map(|line| line.strip_prefix("content-length:")?.trim().parse::<usize>().ok()).unwrap_or(0);
            while request.len() < header_end + length {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 { break; }
                request.extend_from_slice(&buffer[..count]);
            }
            recorded.lock().unwrap().push(serde_json::from_slice(&request[header_end..]).unwrap_or(Value::Null));
            let body = format!("data: {}\n\ndata: {}\n\ndata: [DONE]\n\n", json!({"choices":[{"delta":{"content":"done"},"finish_reason":null}]}), json!({"choices":[{"delta":{},"finish_reason":"stop"}]}));
            let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    (port, requests)
}

struct Setup { _workspace: common::TestWorkspace, app: Router, identity: Arc<HttpSessionStore> }
impl Setup {
    fn new(port: u16) -> Self {
        std::env::set_var("SECRET_KEY", "agent-memories-integration-test-secret");
        std::env::set_var("AGENT_MEMORIES_KEY", "test");
        let config = format!(r#"
llms:
  - provider_name: local
    type: openai
    model_name: gpt-test
    base_url: http://127.0.0.1:{port}/v1
    api_key: "${{AGENT_MEMORIES_KEY}}"
    privacy_level: private
external_connections:
  enabled: true
  allowed_users: [{ALICE}, {BOB}]
  allow_public_https: true
  targets: []
"#);
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(workspace.path().join("accounts"), "agent-memories-verifier-secret");
        for (user, key) in [(ALICE, KEY_A), (BOB, KEY_B)] {
            accounts.users().unwrap().ensure_key_verifier(user, key.as_bytes()).unwrap();
        }
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(Arc::new(ChatSessionStore::new(3600, "You are helpful".into())), workspace.path().to_path_buf(), accounts.clone());
        let hub = Arc::new(ThreadHub::new(Arc::new(AgentLog::open(workspace.path()).unwrap())));
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(identity.clone(), true))
            .with_chat_service(chat).with_account_service(accounts.clone())
            .with_agent_memories_service(chatbot_core::agent_memories::AgentMemoriesService::open(workspace.path(), accounts.clone()).unwrap())
            .with_thread_hub(hub);
        Self { _workspace: workspace, app: build_router_with_services(resolve_static_root(), services), identity }
    }
    fn actor(&self, username: &str, key: &str) -> Actor {
        let login = self.identity.finalize_login(None, username, true).unwrap();
        Actor { cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, key: key.to_owned() }
    }
    async fn request(&self, actor: &Actor, method: Method, path: &str, value: Option<Value>) -> (StatusCode, Value) {
        let response = self.app.clone().oneshot(Request::builder().method(method).uri(path)
            .header(header::COOKIE, &actor.cookie).header("X-Enc-Key", &actor.key).header("X-CSRF-Token", &actor.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.map_or_else(String::new, |v| v.to_string()))).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
    async fn thread(&self, actor: &Actor) -> String {
        let (status, created) = self.request(actor, Method::POST, "/threads", Some(json!({"runtime":"native","privacy":"private","custody":"attended","title":"Memories","settings":{"model":"local"}}))).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id = created["thread"]["id"].as_str().unwrap();
        format!("/threads/{id}")
    }
}
struct Actor { cookie: String, csrf: String, key: String }

#[tokio::test]
async fn memory_put_get_and_per_user_isolation() {
    let _guard = serial();
    let (port, _) = model_server().await;
    let setup = Setup::new(port);
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let (status, body) = setup.request(&alice, Method::PUT, "/agent/memories", Some(json!({"text":"likes Rust"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], "likes Rust");
    let (status, body) = setup.request(&alice, Method::GET, "/agent/memories", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], "likes Rust");
    let (status, body) = setup.request(&bob, Method::GET, "/agent/memories", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], "");
}

#[tokio::test]
async fn rejects_memory_over_16_kib() {
    let _guard = serial();
    let (port, _) = model_server().await;
    let setup = Setup::new(port);
    let actor = setup.actor(ALICE, KEY_A);
    let (status, _) = setup.request(&actor, Method::PUT, "/agent/memories", Some(json!({"text":"x".repeat(16 * 1024 + 1)}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn native_turn_includes_nonempty_memory_without_workspace() {
    let _guard = serial();
    let (port, requests) = model_server().await;
    let setup = Setup::new(port);
    let actor = setup.actor(ALICE, KEY_A);
    let (status, body) = setup.request(&actor, Method::PUT, "/agent/memories", Some(json!({"text":"Prefers concise answers."}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let path = setup.thread(&actor).await;
    let (status, body) = setup.request(&actor, Method::POST, &format!("{path}/turns"), Some(json!({"input":[{"type":"text","text":"hello"}]}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    timeout(Duration::from_secs(10), async {
        loop {
            if let Some(request) = requests.lock().unwrap().first().cloned() {
                let serialized = request.to_string();
                assert!(serialized.contains("<user_memories>"), "{serialized}");
                assert!(serialized.contains("Prefers concise answers."), "{serialized}");
                break;
            }
            tokio::task::yield_now().await;
        }
    }).await.unwrap();
}
