use std::{
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use agent_runner::{
    server::{serve, RunnerConfig},
    PtyLimits, PtyManager,
};
use agent_runner_client::{ClientOptions, RunnerClient};
use axum::{
    body::{to_bytes, Body},
    http::{header, Method, Request, StatusCode},
    Router,
};
use chatbot_core::{
    account_service::AccountService,
    agent_log::AgentLog,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services,
    identity::RequestIdentity,
    resolve_static_root,
    runners::{ConnectFuture, RunnerConnector, RunnerRegistry},
    services::AppServices,
    threads::hub::ThreadHub,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::{io::duplex, net::TcpStream, time::timeout};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use tower::ServiceExt;

mod common;

const ALICE: &str = "term_alice";
const BOB: &str = "term_bob";
const KEY_A: &str = "test-fernet-key-term-alice";
const KEY_B: &str = "test-fernet-key-term-bob";

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

struct DuplexConnector;

impl RunnerConnector for DuplexConnector {
    fn connect(&self) -> ConnectFuture {
        Box::pin(async {
            let (client_stream, server_stream) = duplex(256 * 1024);
            let config = RunnerConfig {
                heartbeat: Duration::from_millis(200),
                ..RunnerConfig::new("secret")
            };
            tokio::spawn(async move {
                let _ = serve(server_stream, config, PtyManager::new(PtyLimits::default())).await;
            });
            RunnerClient::connect(
                client_stream,
                "secret",
                ClientOptions {
                    request_timeout: Duration::from_secs(5),
                    heartbeat_timeout: Duration::from_secs(2),
                    git_timeout: Duration::from_secs(10),
                },
            )
            .await
            .map(|(client, _)| client)
        })
    }
}

struct Actor {
    cookie: String,
    csrf: String,
    key: String,
}

struct Setup {
    _workspace: common::TestWorkspace,
    _runner_root: tempfile::TempDir,
    app: Router,
    identity: Arc<HttpSessionStore>,
}

impl Setup {
    fn new(with_runner: bool) -> Self {
        std::env::set_var("SECRET_KEY", "agent-terminal-integration-test-secret");
        let config = format!(
            r#"
llms:
  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${{OPENAI_API_KEY}}"
external_connections:
  enabled: true
  allowed_users: [{ALICE}, {BOB}]
  allow_public_https: true
  targets: []
"#
        );
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(
            workspace.path().join("accounts"),
            "agent-terminal-verifier-secret",
        );
        let users = accounts.users().unwrap();
        users.ensure_key_verifier(ALICE, KEY_A.as_bytes()).unwrap();
        users.ensure_key_verifier(BOB, KEY_B.as_bytes()).unwrap();
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(
            Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
            workspace.path().to_path_buf(),
            accounts.clone(),
        );
        let log = Arc::new(AgentLog::open(workspace.path()).unwrap());
        let runner_root = tempfile::tempdir().unwrap();
        let mut services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_thread_hub(Arc::new(ThreadHub::new(log)));
        if with_runner {
            services = services.with_runner_registry(Arc::new(RunnerRegistry::new(
                Arc::new(DuplexConnector),
                runner_root.path().to_path_buf(),
                vec![ALICE.to_owned(), BOB.to_owned()],
            )));
        }
        Self {
            _workspace: workspace,
            _runner_root: runner_root,
            app: build_router_with_services(resolve_static_root(), services),
            identity,
        }
    }

    fn actor(&self, username: &str, secret: &str) -> Actor {
        let login = self.identity.finalize_login(None, username, true).unwrap();
        Actor {
            cookie: common::extract_cookie(&login.set_cookie),
            csrf: login.csrf_token,
            key: secret.into(),
        }
    }

    async fn post(&self, actor: &Actor, path: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(path)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::COOKIE, &actor.cookie)
                    .header("X-Enc-Key", &actor.key)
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

    async fn thread(&self, actor: &Actor) -> String {
        let (status, created) = self
            .post(
                actor,
                "/threads",
                json!({
                    "runtime":"native", "privacy":"private", "custody":"attended",
                    "title":"Terminal", "settings":{"model":"model-a"}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        format!("/threads/{}", created["thread"]["id"].as_str().unwrap())
    }

    async fn terminal(&self, actor: &Actor, thread: &str) -> String {
        let (status, body) = self
            .post(actor, &format!("{thread}/terminals"), json!({"kind":"shell"}))
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["terminal_id"].as_str().unwrap().to_owned()
    }

    async fn serve(&self) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = self.app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("ws://{addr}")
    }
}

async fn open(base: &str, path: &str, actor: &Actor, csrf: &str) -> Socket {
    let mut request = format!("{base}{path}").into_client_request().unwrap();
    request
        .headers_mut()
        .insert(header::COOKIE, actor.cookie.parse().unwrap());
    let (mut socket, _) = connect_async(request).await.unwrap();
    socket
        .send(Message::text(json!({"csrf":csrf,"key":actor.key}).to_string()))
        .await
        .unwrap();
    socket
}

async fn next(socket: &mut Socket) -> Option<Message> {
    timeout(Duration::from_secs(10), socket.next())
        .await
        .expect("terminal message timed out")
        .and_then(Result::ok)
}

/// Reads frames until `done` holds, returning terminal output and control messages.
async fn read_while(
    socket: &mut Socket,
    mut done: impl FnMut(&str, &[Value]) -> bool,
) -> (String, Vec<Value>) {
    let mut output = String::new();
    let mut controls = Vec::new();
    while !done(&output, &controls) {
        match next(socket).await {
            Some(Message::Binary(bytes)) => output.push_str(&String::from_utf8_lossy(&bytes)),
            Some(Message::Text(text)) => controls.push(serde_json::from_str(text.as_str()).unwrap()),
            other => panic!("socket ended early: {other:?}; saw {output:?} {controls:?}"),
        }
    }
    (output, controls)
}

async fn next_json(socket: &mut Socket, kind: &str) -> Value {
    let (_, controls) = read_while(socket, |_, controls| {
        controls.last().is_some_and(|value| value["type"] == kind)
    })
    .await;
    controls.last().unwrap().clone()
}

/// Waits for `needle` in the output and a lease message reporting `holder`.
async fn output_and_lease(socket: &mut Socket, needle: &str, holder: Value) -> String {
    read_while(socket, |output, controls| {
        output.contains(needle)
            && controls
                .iter()
                .any(|value| value["type"] == "lease" && value["holder"] == holder)
    })
    .await
    .0
}

async fn read_until(socket: &mut Socket, needle: &str) -> String {
    read_while(socket, |output, _| output.contains(needle)).await.0
}

#[tokio::test]
async fn shell_terminal_streams_output_resizes_and_reports_exit() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor(ALICE, KEY_A);
    let thread = setup.thread(&alice).await;
    let terminal = setup.terminal(&alice, &thread).await;
    let base = setup.serve().await;
    let path = format!("{thread}/terminals/{terminal}");
    let mut socket = open(&base, &path, &alice, &alice.csrf).await;
    let attached = next_json(&mut socket, "attached").await;
    assert_eq!(attached["truncated"], false);
    assert_eq!(next_json(&mut socket, "lease").await["holder"], Value::Null);

    socket
        .send(Message::binary(b"echo hi-$((1+1))\n".to_vec()))
        .await
        .unwrap();
    output_and_lease(&mut socket, "hi-2", json!("self")).await;

    socket
        .send(Message::text(json!({"resize":[100,30]}).to_string()))
        .await
        .unwrap();
    socket
        .send(Message::binary(b"stty size\n".to_vec()))
        .await
        .unwrap();
    read_until(&mut socket, "30 100").await;

    let (status, body) = setup
        .post(&alice, &format!("{path}/kill"), Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    next_json(&mut socket, "exited").await;
}

#[tokio::test]
async fn second_viewer_waits_for_lease_and_can_take_control() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor(ALICE, KEY_A);
    let thread = setup.thread(&alice).await;
    let terminal = setup.terminal(&alice, &thread).await;
    let base = setup.serve().await;
    let path = format!("{thread}/terminals/{terminal}");

    let mut first = open(&base, &path, &alice, &alice.csrf).await;
    next_json(&mut first, "attached").await;
    next_json(&mut first, "lease").await;
    first
        .send(Message::binary(b"echo first-$((2+2))\n".to_vec()))
        .await
        .unwrap();
    output_and_lease(&mut first, "first-4", json!("self")).await;

    let mut second = open(&base, &path, &alice, &alice.csrf).await;
    next_json(&mut second, "attached").await;
    output_and_lease(&mut second, "first-4", json!("other")).await;

    second
        .send(Message::binary(b"echo ignored-$((3+3))\n".to_vec()))
        .await
        .unwrap();
    assert_eq!(next_json(&mut second, "lease").await["holder"], "other");

    second
        .send(Message::text(json!({"take_control":true}).to_string()))
        .await
        .unwrap();
    assert_eq!(next_json(&mut second, "lease").await["holder"], "self");
    assert_eq!(next_json(&mut first, "lease").await["holder"], "other");
    second
        .send(Message::binary(b"echo second-$((4+4))\n".to_vec()))
        .await
        .unwrap();
    let output = read_until(&mut second, "second-8").await;
    assert!(!output.contains("ignored-6"), "{output}");
}

#[tokio::test]
async fn sockets_without_valid_auth_or_ownership_are_closed() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let thread = setup.thread(&alice).await;
    let terminal = setup.terminal(&alice, &thread).await;
    let base = setup.serve().await;
    let path = format!("{thread}/terminals/{terminal}");

    let mut bad_csrf = open(&base, &path, &alice, "wrong-csrf").await;
    assert!(matches!(next(&mut bad_csrf).await, Some(Message::Close(_)) | None));

    let mut other_user = open(&base, &path, &bob, &bob.csrf).await;
    assert!(matches!(next(&mut other_user).await, Some(Message::Close(_)) | None));

    let (status, _) = setup
        .post(&bob, &format!("{thread}/terminals"), json!({"kind":"shell"}))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = setup
        .post(&alice, &format!("{thread}/terminals"), json!({"kind":"python"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn terminals_require_a_configured_runner() {
    let _guard = serial();
    let setup = Setup::new(false);
    let alice = setup.actor(ALICE, KEY_A);
    let thread = setup.thread(&alice).await;
    let (status, body) = setup
        .post(&alice, &format!("{thread}/terminals"), json!({"kind":"shell"}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "agent_runner_unavailable");
}
