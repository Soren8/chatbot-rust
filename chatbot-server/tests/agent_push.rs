use axum::{body::{to_bytes, Body}, http::{header, Method, Request, StatusCode}, Router};
use chatbot_core::{account_service::AccountService, session::{ChatService, ChatSessionStore}, session_identity::HttpSessionStore};
use chatbot_server::{build_router_with_services, identity::RequestIdentity, resolve_static_root, services::AppServices, threads::hub::ThreadHub};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

mod common;

const USER: &str = "push_alice";
const KEY: &str = "test-fernet-key-push-alice";

struct Setup {
    _workspace: common::TestWorkspace,
    app: Router,
    cookie: String,
    csrf: String,
    key: String,
}

impl Setup {
    fn new() -> Self {
        std::env::set_var("SECRET_KEY", "agent-push-integration-test-secret");
        let workspace = common::TestWorkspace::with_config(
            "llms: []\nexternal_connections:\n  enabled: true\n  allowed_users: [push_alice]\n  targets: []\n",
        );
        let accounts = AccountService::with_root_and_secret(workspace.path().join("accounts"), "agent-push-verifier-secret");
        accounts.users().unwrap().ensure_key_verifier(USER, KEY.as_bytes()).unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(Arc::new(ChatSessionStore::new(3600, "helpful".into())), workspace.path().to_path_buf(), accounts.clone());
        let hub = Arc::new(ThreadHub::new(Arc::new(chatbot_core::agent_log::AgentLog::open(workspace.path()).unwrap())));
        let push = chatbot_core::agent_push::AgentPushService::open(workspace.path(), accounts.clone()).unwrap();
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(identity.clone(), true))
            .with_chat_service(chat).with_account_service(accounts).with_thread_hub(hub)
            .with_agent_push_service(push);
        let login = identity.finalize_login(None, USER, true).unwrap();
        Self { _workspace: workspace, app: build_router_with_services(resolve_static_root(), services), cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, key: KEY.into() }
    }

    async fn call(&self, actor: bool, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method.clone()).uri(path).header(header::CONTENT_TYPE, "application/json");
        if actor {
            req = req.header(header::COOKIE, &self.cookie).header("X-Enc-Key", &self.key);
            if method != Method::GET { req = req.header("X-CSRF-Token", &self.csrf); }
        }
        let response = self.app.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn device_registration_requires_authentication() {
    let setup = Setup::new();
    let (status, _) = setup.call(false, Method::POST, "/devices", json!({"platform":"android","token":"fcm-token"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_user_can_register_a_device_token() {
    let setup = Setup::new();
    let (status, body) = setup.call(true, Method::POST, "/devices", json!({"platform":"android","token":"fcm-token"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

struct RecordingSender(std::sync::Mutex<Vec<(String, Value)>>);

impl chatbot_server::agent_push::PushSender for RecordingSender {
    fn send<'a>(&'a self, token: &'a str, payload: chatbot_server::agent_push::PushPayload) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        self.0.lock().unwrap().push((token.to_owned(), serde_json::to_value(payload).unwrap()));
        Box::pin(async { false })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn questions_are_pushed_to_registered_devices_without_content() {
    std::env::set_var("SECRET_KEY", "agent-push-integration-test-secret");
    let workspace = common::TestWorkspace::with_config(
        "llms: []\nexternal_connections:\n  enabled: true\n  allowed_users: [push_alice]\n  targets: []\n",
    );
    let accounts = AccountService::with_root_and_secret(workspace.path().join("accounts"), "agent-push-verifier-secret");
    accounts.users().unwrap().ensure_key_verifier(USER, KEY.as_bytes()).unwrap();
    let identity = Arc::new(HttpSessionStore::new(3600));
    let chat = ChatService::with_storage_and_accounts(Arc::new(ChatSessionStore::new(3600, "helpful".into())), workspace.path().to_path_buf(), accounts.clone());
    let log = Arc::new(chatbot_core::agent_log::AgentLog::open(workspace.path()).unwrap());
    let hub = Arc::new(ThreadHub::new(log.clone()));
    let push = chatbot_core::agent_push::AgentPushService::open(workspace.path(), accounts.clone()).unwrap();
    let recorder = Arc::new(RecordingSender(std::sync::Mutex::new(Vec::new())));
    let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(identity.clone(), true))
        .with_chat_service(chat).with_account_service(accounts).with_thread_hub(hub.clone())
        .with_agent_push_service(push).with_push_sender(recorder.clone());
    let login = identity.finalize_login(None, USER, true).unwrap();
    let setup = Setup { _workspace: workspace, app: build_router_with_services(resolve_static_root(), services), cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, key: KEY.into() };
    let (status, body) = setup.call(true, Method::POST, "/devices", json!({"platform":"android","token":"fcm-token"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let key = chatbot_core::enc_key::EncryptionKey::from_header_value(KEY).unwrap();
    let (thread, _) = log.create_thread(
        chatbot_core::agent_log::NewThread {
            owner: USER.into(),
            conversation_id: None,
            runtime: chatbot_core::agent_log::RuntimeKind::Native,
            privacy: chatbot_core::config::PrivacyLevel::Private,
            custody: chatbot_core::agent_log::CustodyMode::Attended,
            parent_thread_id: None,
            agent_path: None,
        },
        &key,
        1,
    ).unwrap();
    let loaded = hub.load(USER, thread.id, &key).await.unwrap();
    let request_id = chatbot_core::agent_log::RequestId::new();
    loaded.emit(
        log,
        None,
        chatbot_core::agent_thread::EventOrigin::Native,
        chatbot_core::agent_thread::EventBody::UserInputRequested { request_id, questions: Vec::new() },
        2,
    ).await.unwrap();

    let mut sent = Vec::new();
    for _ in 0..50 {
        sent = recorder.0.lock().unwrap().clone();
        if !sent.is_empty() { break; }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(sent, vec![("fcm-token".to_owned(), json!({"kind":"question","thread_id":thread.id,"request_id":request_id}))]);
}
