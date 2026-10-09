use std::{net::{IpAddr, Ipv4Addr}, sync::{Arc, Mutex, OnceLock}, time::Duration};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Path, State},
    http::{header, Method, Request, StatusCode},
    response::{sse::{Event, KeepAlive, Sse}, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use chatbot_core::{
    account_service::AccountService,
    agent_connections::{ConnectionInput, ConnectionService},
    agent_log::{AgentLog, ThreadId},
    agent_thread::{ApprovalKind, EventBody, ThreadEvent, TurnStatus},
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services, identity::RequestIdentity, resolve_static_root,
    services::AppServices, threads::hub::ThreadHub,
};
use serde_json::{json, Value};
use tokio::{net::TcpListener, sync::broadcast, time::{timeout, Duration as TokioDuration}};
use tower::ServiceExt;

mod common;

const ALICE: &str = "remote_opencode_alice";
const KEY: &str = "test-fernet-key-remote-opencode";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
struct RemoteState {
    calls: Arc<Mutex<Vec<(String, String, Value)>>>,
    prompts: broadcast::Sender<String>,
    permissions: broadcast::Sender<()>,
}
impl Default for RemoteState {
    fn default() -> Self {
        let (prompts, _) = broadcast::channel(16);
        let (permissions, _) = broadcast::channel(16);
        Self { calls: Arc::default(), prompts, permissions }
    }
}

async fn create_session(State(state): State<RemoteState>, body: Bytes) -> Json<Value> {
    state.calls.lock().unwrap().push(("POST".into(), "/session".into(), serde_json::from_slice(&body).unwrap_or(Value::Null)));
    Json(json!({"id":"remote-session-1"}))
}
async fn prompt(State(state): State<RemoteState>, Path(id): Path<String>, body: Bytes) -> StatusCode {
    let value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    state.calls.lock().unwrap().push(("POST".into(), format!("/session/{id}/prompt_async"), value.clone()));
    let _ = state.prompts.send(value["parts"][0]["text"].as_str().unwrap_or_default().to_owned());
    StatusCode::NO_CONTENT
}
async fn abort(State(state): State<RemoteState>, Path(id): Path<String>) -> StatusCode {
    state.calls.lock().unwrap().push(("POST".into(), format!("/session/{id}/abort"), Value::Null));
    StatusCode::NO_CONTENT
}
async fn permission(State(state): State<RemoteState>, Path((id, permission)): Path<(String, String)>, Json(body): Json<Value>) -> StatusCode {
    state.calls.lock().unwrap().push(("POST".into(), format!("/session/{id}/permissions/{permission}"), body));
    let _ = state.permissions.send(());
    StatusCode::NO_CONTENT
}
async fn events(State(state): State<RemoteState>) -> impl IntoResponse {
    let mut prompts = state.prompts.subscribe();
    let output = async_stream::stream! {
        yield Ok::<Event, std::convert::Infallible>(Event::default().data(json!({"type":"server.connected"}).to_string()));
        if let Ok(text) = prompts.recv().await {
            if text.contains("interrupt-test") {
                std::future::pending::<()>().await;
            } else if text.contains("permission-test") {
                let mut permissions = state.permissions.subscribe();
                yield Ok(Event::default().data(json!({"type":"permission.asked","properties":{"sessionID":"remote-session-1","id":"perm-1","permission":"bash","metadata":{"command":"echo approved"}}}).to_string()));
                if permissions.recv().await.is_ok() {
                    yield Ok(Event::default().data(json!({"type":"session.idle","properties":{"sessionID":"remote-session-1"}}).to_string()));
                }
            } else if text.contains("stream-test") {
                yield Ok(Event::default().data(json!({"type":"message.part.updated","properties":{"sessionID":"remote-session-1","messageID":"m1","part":{"id":"p1","messageID":"m1","type":"text","text":"remote hello"}}}).to_string()));
                yield Ok(Event::default().data(json!({"type":"session.idle","properties":{"sessionID":"remote-session-1"}}).to_string()));
            }
        }
    };
    Sse::new(output).keep_alive(KeepAlive::new().interval(Duration::from_secs(30)))
}

#[derive(Clone)]
struct Actor { cookie: String, csrf: String, key: String }
struct Setup {
    _workspace: common::TestWorkspace,
    app: Router,
    identity: Arc<HttpSessionStore>,
    hub: Arc<ThreadHub>,
    connections: ConnectionService,
    remote: RemoteState,
    remote_url: String,
}
impl Setup {
    async fn new() -> Self {
        std::env::set_var("SECRET_KEY", "remote-opencode-integration-test-secret");
        let remote = RemoteState::default();
        let remote_app = Router::new()
            .route("/session", post(create_session))
            .route("/session/{id}/prompt_async", post(prompt))
            .route("/session/{id}/abort", post(abort))
            .route("/session/{id}/permissions/{permission}", post(permission))
            .route("/event", get(events))
            .with_state(remote.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, remote_app).await.unwrap(); });
        let url = format!("http://{address}");
        let config = format!(r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${{OPENAI_API_KEY}}"
external_connections:
  enabled: true
  allowed_users: [{ALICE}]
  allow_public_https: false
  targets:
    - id: local-opencode
      base_url: {url}
      allowed_users: [{ALICE}]
      allowed_ips: [127.0.0.1]
      allow_tunneled_http: true
"#);
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(workspace.path().join("accounts"), "remote-opencode-verifier-secret");
        accounts.users().unwrap().ensure_key_verifier(ALICE, KEY.as_bytes()).unwrap();
        let connections = ConnectionService::open(workspace.path(), accounts.clone()).unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(Arc::new(ChatSessionStore::new(3600, "You are helpful".into())), workspace.path().to_path_buf(), accounts.clone());
        let hub = Arc::new(ThreadHub::new(Arc::new(AgentLog::open(workspace.path()).unwrap())));
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(identity.clone(), true))
            .with_chat_service(chat).with_account_service(accounts).with_connection_service(connections.clone()).with_thread_hub(hub.clone());
        Self { _workspace: workspace, app: build_router_with_services(resolve_static_root(), services), identity, hub, connections, remote, remote_url: url }
    }
    fn actor(&self) -> Actor {
        let login = self.identity.finalize_login(None, ALICE, true).unwrap();
        Actor { cookie: common::extract_cookie(&login.set_cookie), csrf: login.csrf_token, key: KEY.into() }
    }
    async fn call(&self, actor: &Actor, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method.clone()).uri(path).header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &actor.cookie).header("X-Enc-Key", &actor.key);
        if method != Method::GET { request = request.header("X-CSRF-Token", &actor.csrf); }
        let response = self.app.clone().oneshot(request.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap_or(Value::Null) })
    }
    async fn connection(&self, actor: &Actor) -> String {
        let created = self.connections.create(ALICE, &chatbot_core::enc_key::EncryptionKey::from_header_value(KEY).unwrap(), ConnectionInput {
            name: "Test OpenCode".into(), base_url: self.remote_url.clone(), username: "opencode".into(), password: "fake-password".into(),
        }).unwrap();
        let _ = actor;
        created.id.to_string()
    }
    async fn create_thread(&self, actor: &Actor, connection: &str, privacy: &str) -> (String, ThreadId) {
        let (status, result) = self.call(actor, Method::POST, "/threads", json!({"runtime":"opencode","privacy":privacy,"custody":"attended","title":"Remote","settings":{"model":"opencode"},"connection_id":connection})).await;
        assert_eq!(status, StatusCode::CREATED, "{result}");
        let id: ThreadId = serde_json::from_value(result["thread"]["id"].clone()).unwrap();
        (format!("/threads/{id}"), id)
    }
    async fn events(&self, id: ThreadId) -> broadcast::Receiver<Arc<ThreadEvent>> {
        self.hub.load(ALICE, id, &chatbot_core::enc_key::EncryptionKey::from_header_value(KEY).unwrap()).await.unwrap().events.subscribe()
    }
    async fn start(&self, actor: &Actor, path: &str, text: &str) {
        let (status, body) = self.call(actor, Method::POST, &format!("{path}/turns"), json!({"input":[{"type":"text","text":text}]})).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    }
}
async fn until_turn_done(events: &mut broadcast::Receiver<Arc<ThreadEvent>>) -> Vec<Arc<ThreadEvent>> {
    let mut seen = Vec::new();
    timeout(TokioDuration::from_secs(10), async {
        loop {
            let event = events.recv().await.unwrap();
            let done = matches!(event.body, EventBody::TurnCompleted { .. });
            seen.push(event);
            if done { break; }
        }
    }).await.expect("remote turn completed");
    seen
}

#[tokio::test]
async fn remote_opencode_turn_streams_text_and_completes() {
    let _guard = serial();
    let setup = Setup::new().await;
    let actor = setup.actor();
    let connection = setup.connection(&actor).await;
    let (path, id) = setup.create_thread(&actor, &connection, "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&actor, &path, "stream-test").await;
    let seen = until_turn_done(&mut events).await;
    assert!(seen.iter().any(|event| matches!(&event.body, EventBody::AgentMessageDelta { delta, .. } if delta == "remote hello")));
    assert!(matches!(&seen.last().unwrap().body, EventBody::TurnCompleted { turn } if turn.status == TurnStatus::Completed));
}

#[tokio::test]
async fn remote_opencode_permission_round_trips_through_approval() {
    let _guard = serial();
    let setup = Setup::new().await;
    let actor = setup.actor();
    let connection = setup.connection(&actor).await;
    let (path, id) = setup.create_thread(&actor, &connection, "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&actor, &path, "permission-test").await;
    let request = timeout(TokioDuration::from_secs(10), async {
        loop { if let EventBody::ApprovalRequested { request } = &events.recv().await.unwrap().body { break request.clone(); } }
    }).await.expect("approval requested");
    assert!(matches!(request.kind, ApprovalKind::Exec { .. }));
    let (status, result) = setup.call(&actor, Method::POST, &format!("{path}/approvals/{}", request.id), json!({"decision":"approved"})).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    let seen = until_turn_done(&mut events).await;
    assert!(seen.iter().any(|event| matches!(&event.body, EventBody::ApprovalResolved { request_id, .. } if *request_id == request.id)));
    assert!(setup.remote.calls.lock().unwrap().iter().any(|(_, path, body)| path.ends_with("/permissions/perm-1") && body == &json!({"response":"once"})));
}

#[tokio::test]
async fn remote_opencode_interrupt_aborts_session() {
    let _guard = serial();
    let setup = Setup::new().await;
    let actor = setup.actor();
    let connection = setup.connection(&actor).await;
    let (path, id) = setup.create_thread(&actor, &connection, "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&actor, &path, "interrupt-test").await;
    let turn_id = timeout(TokioDuration::from_secs(10), async {
        loop { if let EventBody::TurnStarted { turn } = &events.recv().await.unwrap().body { break turn.id; } }
    }).await.expect("turn started");
    let result = setup.call(&actor, Method::POST, &format!("{path}/turns/{turn_id}/interrupt"), Value::Null).await;
    assert_eq!(result.0, StatusCode::ACCEPTED, "{}", result.1);
    let seen = until_turn_done(&mut events).await;
    assert!(matches!(&seen.last().unwrap().body, EventBody::TurnCompleted { turn } if turn.status == TurnStatus::Interrupted));
    assert!(setup.remote.calls.lock().unwrap().iter().any(|(_, path, _)| path == "/session/remote-session-1/abort"));
}

#[tokio::test]
async fn remote_opencode_rejects_private_thread() {
    let _guard = serial();
    let setup = Setup::new().await;
    let actor = setup.actor();
    let connection = setup.connection(&actor).await;
    let (status, result) = setup.call(&actor, Method::POST, "/threads", json!({"runtime":"opencode","privacy":"private","custody":"attended","title":"Private","settings":{"model":"opencode"},"connection_id":connection})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{result}");
    assert_eq!(result["error"], "invalid_remote_opencode_thread");
}
