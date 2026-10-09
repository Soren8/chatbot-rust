use std::{
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use agent_runner::{
    sandbox::SandboxMode,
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
    agent_log::{AgentLog, ThreadId},
    agent_thread::{ApprovalKind, EventBody, ItemStatus, ThreadEvent, ThreadItem},
    enc_key::EncryptionKey,
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
    workspaces::WorkspaceService,
};
use chatbot_server::{
    build_router_with_services,
    identity::RequestIdentity,
    resolve_static_root,
    runners::{ConnectFuture, RunnerConnector, RunnerRegistry},
    services::AppServices,
    threads::{hub::ThreadHub, runner_tools::{self, PermissionProfile}},
};
use serde_json::{json, Value};
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::broadcast,
    time::timeout,
};
use tower::ServiceExt;

mod common;

const ALICE: &str = "runner_tools_alice";
const KEY_A: &str = "test-fernet-key-runner-tools-alice";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}
/// Chat-completions stream that calls one tool.
fn tool_call(name: &str, arguments: Value) -> String {
    let delta = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":format!("call_{name}"),"type":"function","function":{"name":name,"arguments":arguments.to_string()}}]},"finish_reason":null}]});
    format!(
        "data: {delta}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"delta":{},"finish_reason":"tool_calls"}]})
    )
}

fn message(text: &str) -> String {
    format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({"choices":[{"delta":{"content":text},"finish_reason":null}]}),
        json!({"choices":[{"delta":{},"finish_reason":"stop"}]})
    )
}

/// Serves `streams` in order, one per request, recording each request body.
async fn model_server(streams: Vec<String>) -> (u16, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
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
            let Some(header_end) = header_end else {
                continue;
            };
            let headers = String::from_utf8_lossy(&request[..header_end]).to_ascii_lowercase();
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length:")?.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while request.len() < header_end + length {
                let count = socket.read(&mut buffer).await.unwrap_or(0);
                if count == 0 {
                    break;
                }
                request.extend_from_slice(&buffer[..count]);
            }
            recorded
                .lock()
                .unwrap()
                .push(serde_json::from_slice(&request[header_end..]).unwrap_or(Value::Null));
            let body = streams.next().unwrap_or_else(|| message("done"));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });
    (port, requests)
}

struct DuplexConnector;

impl RunnerConnector for DuplexConnector {
    fn connect(&self) -> ConnectFuture {
        Box::pin(async {
            let (client_stream, server_stream) = duplex(256 * 1024);
            let config = RunnerConfig {
                heartbeat: Duration::from_millis(200),
                sandbox: SandboxMode::Disabled,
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
    runner_dir: tempfile::TempDir,
    app: Router,
    identity: Arc<HttpSessionStore>,
    hub: Arc<ThreadHub>,
}

impl Setup {
    fn new(port: u16) -> Self {
        std::env::set_var("SECRET_KEY", "agent-runner-tools-integration-test-secret");
        std::env::set_var("AGENT_RUNNER_TOOLS_KEY", "test");
        let config = format!(
            r#"
llms:
  - provider_name: local
    type: openai
    model_name: gpt-test
    base_url: http://127.0.0.1:{port}/v1
    api_key: "${{AGENT_RUNNER_TOOLS_KEY}}"
    privacy_level: private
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
            "agent-runner-tools-verifier-secret",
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
        let runner_dir = tempfile::tempdir().unwrap();
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts.clone())
        .with_agent_rules_service(chatbot_core::agent_rules::AgentRulesService::open(workspace.path(), accounts.clone()).unwrap())
        .with_workspace_service(WorkspaceService::open(workspace.path(), accounts).unwrap())
        .with_thread_hub(hub.clone())
        .with_runner_registry(Arc::new(RunnerRegistry::new(
            Arc::new(DuplexConnector),
            runner_dir.path().join("workspaces"),
            vec![ALICE.to_owned()],
        )));
        Self {
            _workspace: workspace,
            runner_dir,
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
            key: KEY_A.into(),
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
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn request(&self, actor: &Actor, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &actor.cookie)
            .header("X-Enc-Key", &actor.key)
            .header("X-CSRF-Token", &actor.csrf);
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let response = self.app.clone().oneshot(
            builder.body(Body::from(body.map_or_else(String::new, |value| value.to_string()))).unwrap(),
        ).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    async fn delete(&self, actor: &Actor, path: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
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
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn thread(&self, actor: &Actor) -> (String, ThreadId) {
        let (status, created) = self
            .post(
                actor,
                "/threads",
                json!({
                    "runtime":"native", "privacy":"private", "custody":"attended",
                    "title":"Tools", "settings":{"model":"local"}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id: ThreadId = serde_json::from_value(created["thread"]["id"].clone()).unwrap();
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

    async fn start(&self, actor: &Actor, path: &str, text: &str) {
        let (status, body) = self
            .post(
                actor,
                &format!("{path}/turns"),
                json!({"input":[{"type":"text","text":text}]}),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    }

    fn workspace(&self, id: ThreadId) -> PathBuf {
        self.runner_dir
            .path()
            .join("workspaces")
            .join(ALICE)
            .join(id.to_string())
    }
}

/// Collects events until the turn completes, answering approvals with `decide`.
async fn run_turn(
    setup: &Setup,
    actor: &Actor,
    path: &str,
    events: &mut broadcast::Receiver<Arc<ThreadEvent>>,
    decide: impl Fn(&ApprovalKind) -> Value,
) -> Vec<Arc<ThreadEvent>> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(30), async {
        loop {
            let event = events.recv().await.unwrap();
            if let EventBody::ApprovalRequested { request } = &event.body {
                let (status, body) = setup
                    .post(
                        actor,
                        &format!("{path}/approvals/{}", request.id),
                        json!({"decision": decide(&request.kind)}),
                    )
                    .await;
                assert_eq!(status, StatusCode::OK, "{body}");
            }
            let done = matches!(event.body, EventBody::TurnCompleted { .. });
            seen.push(event);
            if done {
                break;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("turn did not complete: {seen:#?}"));
    seen
}
fn git(dir: &std::path::Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?}");
}

#[tokio::test]
async fn undo_reports_large_untracked_files_as_skipped() {
    let _guard = serial();
    let (port, _requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"dd if=/dev/zero of=large.bin bs=1M count=11 status=none"})),
        message("done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(&workspace).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join("tracked.txt"), "original\n").unwrap();
    git(&workspace, &["add", "tracked.txt"]);
    git(&workspace, &["commit", "-q", "-m", "init"]);

    setup.start(&alice, &path, "create large file").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    let turn_id = seen
        .iter()
        .find_map(|event| match &event.body {
            EventBody::TurnStarted { turn } => Some(turn.id),
            _ => None,
        })
        .unwrap();

    let (status, confirmation) = setup
        .post(
            &alice,
            &format!("{path}/turns/{turn_id}/undo"),
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{confirmation}");
    assert_eq!(confirmation["paths"], json!(["large.bin"]), "{confirmation}");

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns/{turn_id}/undo"),
            json!({"expected_paths": ["large.bin"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["skipped"], json!(["large.bin"]), "{body}");
    assert!(workspace.join("large.bin").exists());
}
