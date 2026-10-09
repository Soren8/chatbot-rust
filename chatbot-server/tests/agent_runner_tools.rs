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

fn tool_outputs(request: &Value) -> Vec<String> {
    request["messages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|message| message["role"] == "tool")
        .map(|message| message["content"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn commands(events: &[Arc<ThreadEvent>]) -> Vec<(String, ItemStatus, String)> {
    events
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ItemCompleted {
                item:
                    ThreadItem::CommandExecution {
                        command,
                        status,
                        output,
                        ..
                    },
            } => Some((
                command.clone(),
                status.clone(),
                serde_json::to_value(output).unwrap()["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn view_image_returns_the_image_to_the_model() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("view_image", json!({"path":"pixel.png"})),
        message("seen"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(&workspace).unwrap();
    let mut bytes = std::io::Cursor::new(Vec::new());
    image::RgbImage::new(1, 1)
        .write_to(&mut bytes, image::ImageFormat::Png)
        .unwrap();
    let bytes = bytes.into_inner();
    std::fs::write(workspace.join("pixel.png"), &bytes).unwrap();

    setup.start(&alice, &path, "look at this").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |kind| {
        panic!("unexpected approval: {kind:?}")
    })
    .await;

    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemCompleted {
            item: ThreadItem::ImageView { path, .. }
        } if path == "pixel.png"
    )));
    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert!(tool_outputs(&requests[1])
        .iter()
        .any(|output| output == &format!("image pixel.png (image/png, {} bytes)\n[image omitted]", bytes.len())));
}

#[tokio::test]
async fn native_turns_run_workspace_tools_through_the_runner() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"echo native-hello"})),
        tool_call("list_dir", json!({"path":"."})),
        tool_call("exec_command", json!({"cmd":"touch made.txt"})),
        tool_call("exec_command", json!({"cmd":"rm -rf ../old"})),
        message("all done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    std::fs::create_dir_all(setup.workspace(id)).unwrap();
    std::fs::write(setup.workspace(id).join("seed.txt"), "seed").unwrap();
    std::fs::create_dir_all(setup.workspace(id).join("../old")).unwrap();

    setup.start(&alice, &path, "use the tools").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;

    let first = requests.lock().unwrap()[0].clone();
    let names: Vec<&str> = first["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .collect();
    for name in [
        "exec_command",
        "write_stdin",
        "read_file",
        "list_dir",
        "grep_files",
        "apply_patch",
    ] {
        assert!(names.contains(&name), "{name} missing from {names:?}");
    }

    let approvals: Vec<&ApprovalKind> = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ApprovalRequested { request } => Some(&request.kind),
            _ => None,
        })
        .collect();
    assert_eq!(approvals.len(), 1, "only the unsafe command asks: {approvals:?}");
    match approvals[0] {
        ApprovalKind::Exec { argv, .. } => assert_eq!(argv[2], "rm -rf ../old"),
        other => panic!("expected exec approval, got {other:?}"),
    }

    let commands = commands(&seen);
    assert_eq!(commands.len(), 3, "{commands:?}");
    assert_eq!(commands[0].0, "echo native-hello");
    assert_eq!(commands[0].1, ItemStatus::Completed);
    assert!(commands[0].2.contains("native-hello"), "{commands:?}");
    assert_eq!(commands[1].1, ItemStatus::Completed);
    assert_eq!(commands[2].1, ItemStatus::Completed);
    assert!(setup.workspace(id).join("made.txt").exists());
    assert!(!setup.workspace(id).join("../old").exists());

    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 5);
    assert!(tool_outputs(&requests[1])
        .iter()
        .any(|output| output.contains("native-hello")));
    assert!(tool_outputs(&requests[2])
        .iter()
        .any(|output| output.contains("seed.txt")));
}

#[tokio::test]
async fn denied_and_forbidden_tools_do_not_run() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"rm -rf ../keep"})),
        tool_call(
            "apply_patch",
            json!({"input":"*** Begin Patch\n*** Add File: patched.txt\n+hi\n*** End Patch\n"}),
        ),
        message("stopped"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    std::fs::create_dir_all(setup.workspace(id).join("../keep")).unwrap();

    setup.start(&alice, &path, "try things").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| {
        json!({"denied":{"reason":"no"}})
    })
    .await;

    let kinds: Vec<&ApprovalKind> = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ApprovalRequested { request } => Some(&request.kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds.len(), 2, "{kinds:?}");
    assert!(matches!(kinds[0], ApprovalKind::Exec { .. }));
    match kinds[1] {
        ApprovalKind::Patch { changes, .. } => {
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].path, "patched.txt");
        }
        other => panic!("expected patch approval, got {other:?}"),
    }
    assert!(setup.workspace(id).join("../keep").exists());
    assert!(!setup.workspace(id).join("patched.txt").exists());

    let requests = requests.lock().unwrap().clone();
    assert!(tool_outputs(&requests[1])
        .iter()
        .any(|output| output.contains("approval denied")));
}

#[tokio::test]
async fn approved_patches_apply_through_the_runner() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call(
            "apply_patch",
            json!({"input":"*** Begin Patch\n*** Add File: patched.txt\n+hi\n*** End Patch\n"}),
        ),
        message("patched"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;

    setup.start(&alice, &path, "patch it").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;

    assert_eq!(
        std::fs::read_to_string(setup.workspace(id).join("patched.txt")).unwrap(),
        "hi\n"
    );
    let changes: Vec<_> = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ItemCompleted {
                item:
                    ThreadItem::FileChange {
                        changes, status, ..
                    },
            } => Some((changes.clone(), status.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0].1, ItemStatus::Completed);
    assert_eq!(changes[0].0[0].path, "patched.txt");
    assert!(changes[0].0[0].unified_diff.contains("+hi"), "{changes:?}");

    let requests = requests.lock().unwrap().clone();
    assert!(tool_outputs(&requests[1])
        .iter()
        .any(|output| output == "A patched.txt"));
}

#[tokio::test]
async fn project_docs_and_skills_reach_the_model_once() {
    let _guard = serial();
    let (port, requests) = model_server(vec![message("first"), message("second")]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents/skills/ship")).unwrap();
    std::fs::write(workspace.join("AGENTS.md"), "Use tabs.").unwrap();
    std::fs::write(
        workspace.join(".agents/skills/ship/SKILL.md"),
        "---\nname: ship\ndescription: Release the crate\n---\n",
    )
    .unwrap();

    setup.start(&alice, &path, "hello").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    setup.start(&alice, &path, "again").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;

    let requests = requests.lock().unwrap().clone();
    let contents = |request: &Value, needle: &str| -> Vec<(String, String)> {
        request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|message| {
                let text = message["content"].as_str()?;
                text.contains(needle).then(|| {
                    (
                        message["role"].as_str().unwrap_or_default().to_owned(),
                        text.to_owned(),
                    )
                })
            })
            .collect()
    };
    let docs = contents(&requests[0], "<project_instructions");
    assert_eq!(docs.len(), 1, "{:#}", requests[0]);
    assert_eq!(docs[0].0, "user");
    assert!(docs[0].1.contains("Use tabs."), "{}", docs[0].1);
    assert!(docs[0]
        .1
        .contains(&format!("path=\"{}\"", workspace.join("AGENTS.md").display())));
    let skills = contents(&requests[0], "Release the crate");
    assert_eq!(skills.len(), 1, "{:#}", requests[0]);
    assert_eq!(skills[0].0, "system");
    assert!(skills[0].1.contains("ship"));

    assert_eq!(contents(&requests[1], "<project_instructions").len(), 1);
    assert_eq!(contents(&requests[1], "Release the crate").len(), 1);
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
async fn turns_report_their_diff_and_can_be_undone() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call(
            "exec_command",
            json!({"cmd":"echo changed > tracked.txt && echo new > new.txt"}),
        ),
        message("edited"),
        message("after undo"),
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

    setup.start(&alice, &path, "edit").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    let turn_id = seen
        .iter()
        .find_map(|event| match &event.body {
            EventBody::TurnStarted { turn } => Some(turn.id),
            _ => None,
        })
        .unwrap();
    let diff_at = seen
        .iter()
        .position(|event| matches!(event.body, EventBody::TurnDiff { .. }))
        .expect("turn diff");
    let EventBody::TurnDiff { unified_diff, exact } = &seen[diff_at].body else {
        unreachable!()
    };
    assert!(exact);
    assert!(unified_diff.contains("+changed"), "{unified_diff}");
    assert!(unified_diff.contains("new.txt"), "{unified_diff}");
    assert!(diff_at < seen.len() - 1, "diff precedes TurnCompleted");

    let undo = format!("{path}/turns/{turn_id}/undo");
    let (status, body) = setup.post(&alice, &undo, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "confirmation_required", "{body}");
    assert_eq!(body["paths"], json!(["new.txt", "tracked.txt"]));
    assert_eq!(
        std::fs::read_to_string(workspace.join("tracked.txt")).unwrap(),
        "changed\n"
    );

    let (status, body) = setup
        .post(
            &alice,
            &undo,
            json!({"expected_paths":["tracked.txt", "new.txt"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["restored"], json!(["tracked.txt"]));
    assert_eq!(body["deleted"], json!(["new.txt"]));
    assert_eq!(
        std::fs::read_to_string(workspace.join("tracked.txt")).unwrap(),
        "original\n"
    );
    assert!(!workspace.join("new.txt").exists());
    let notice = timeout(Duration::from_secs(5), async {
        loop {
            let event = events.recv().await.unwrap();
            if let EventBody::ItemCompleted {
                item: ThreadItem::Notice { text, .. },
            } = &event.body
            {
                break text.clone();
            }
        }
    })
    .await
    .unwrap();
    assert!(notice.contains("reverted"), "{notice}");

    setup.start(&alice, &path, "next").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    let requests = requests.lock().unwrap().clone();
    let reverted = requests[2]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| {
            message["role"] == "system"
                && message["content"]
                    .as_str()
                    .is_some_and(|text| text.contains("reverted"))
        })
        .count();
    assert_eq!(reverted, 1, "{:#}", requests[2]);
}

#[tokio::test]
async fn forks_copy_history_and_the_workspace_at_a_turn() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"echo changed > tracked.txt"})),
        message("edited"),
        tool_call("exec_command", json!({"cmd":"echo later > tracked.txt"})),
        message("second"),
        message("forked"),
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
    std::fs::write(workspace.join("draft.txt"), "untracked\n").unwrap();

    setup.start(&alice, &path, "edit").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    setup.start(&alice, &path, "again").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    let second = seen
        .iter()
        .find_map(|event| match &event.body {
            EventBody::TurnStarted { turn } => Some(turn.id),
            _ => None,
        })
        .unwrap();

    let (status, body) = setup
        .post(&alice, &format!("{path}/fork"), json!({"at_turn": second}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let fork: ThreadId = serde_json::from_value(body["thread"]["id"].clone()).unwrap();
    assert_ne!(fork, id);
    let forked = setup.workspace(fork);
    assert_eq!(
        std::fs::read_to_string(forked.join("tracked.txt")).unwrap(),
        "changed\n"
    );
    assert_eq!(
        std::fs::read_to_string(forked.join("draft.txt")).unwrap(),
        "untracked\n"
    );
    assert_eq!(
        std::fs::read_to_string(workspace.join("tracked.txt")).unwrap(),
        "later\n"
    );

    let fork_path = format!("/threads/{fork}");
    let mut fork_events = setup.events(fork).await;
    setup.start(&alice, &fork_path, "branch off").await;
    run_turn(&setup, &alice, &fork_path, &mut fork_events, |_| json!("approved")).await;
    let requests = requests.lock().unwrap().clone();
    let texts: Vec<String> = requests[4]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|message| message["content"].as_str().map(str::to_owned))
        .collect();
    assert!(texts.iter().any(|text| text == "edit"), "{texts:?}");
    assert!(texts.iter().any(|text| text == "edited"), "{texts:?}");
    assert!(!texts.iter().any(|text| text == "again"), "{texts:?}");
    assert!(texts.iter().any(|text| text == "branch off"), "{texts:?}");

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/fork"),
            json!({"at_turn": "00000000-0000-7000-8000-000000000000"}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}

#[tokio::test]
async fn workspaces_with_a_running_thread_cannot_be_deleted() {
    let _guard = serial();
    let (port, _requests) = model_server(vec![
        tool_call(
            "apply_patch",
            json!({"input":"*** Begin Patch\n*** Add File: held.txt\n+hi\n*** End Patch\n"}),
        ),
        message("done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (status, created) = setup
        .post(&alice, "/workspaces", json!({"name":"Busy","privacy":"private"}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let workspace_id = created["workspace"]["id"].as_str().unwrap().to_owned();
    let (status, thread) = setup
        .post(
            &alice,
            "/threads",
            json!({
                "runtime":"native", "privacy":"private", "custody":"attended",
                "settings":{"model":"local"}, "workspace_id": workspace_id
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{thread}");
    let id: ThreadId = serde_json::from_value(thread["thread"]["id"].clone()).unwrap();
    let path = format!("/threads/{id}");
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "patch it").await;
    let request_id = timeout(Duration::from_secs(10), async {
        loop {
            if let EventBody::ApprovalRequested { request } = &events.recv().await.unwrap().body {
                break request.id;
            }
        }
    })
    .await
    .unwrap();

    let target = format!("/workspaces/{workspace_id}");
    let confirm = json!({"expected_revision":1,"confirm_name":"Busy"});
    let (status, body) = setup.delete(&alice, &target, confirm.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "thread_running");

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/approvals/{request_id}"),
            json!({"decision":"approved"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    timeout(Duration::from_secs(10), async {
        while !matches!(events.recv().await.unwrap().body, EventBody::TurnCompleted { .. }) {}
    })
    .await
    .unwrap();
    let (status, body) = setup.delete(&alice, &target, confirm).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn repository_config_restricts_native_turns() {
    let _guard = serial();
    let patch = json!({"input":"*** Begin Patch\n*** Add File: patched.txt\n+hi\n*** End Patch\n"});
    let (port, requests) = model_server(vec![
        tool_call("apply_patch", patch),
        message("done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(
        workspace.join(".agents/config.toml"),
        r#"permission_profile = "read-only"
disabled_tools = ["grep_files"]
"#,
    )
    .unwrap();

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({
                "input":[{"type":"text","text":"patch it"}],
                "settings":{"model":"local","permission_profile":"full-auto"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = run_turn(&setup, &alice, &path, &mut events, |kind| {
        panic!("unexpected approval: {kind:?}")
    })
    .await;

    assert!(!seen
        .iter()
        .any(|event| matches!(event.body, EventBody::ApprovalRequested { .. })));
    assert!(!workspace.join("patched.txt").exists());
    let request = requests.lock().unwrap()[0].clone();
    let names: Vec<&str> = request["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .collect();
    assert!(names.contains(&"read_file"), "{names:?}");
    assert!(!names.contains(&"grep_files"), "{names:?}");

    let config = r#"
permission_profile = "read-only"
disabled_tools = ["exec_command", "load_skill", "repo_status"]
"#;
    let parsed = runner_tools::parse_repo_config(config).unwrap();
    assert_eq!(parsed.profile, Some(PermissionProfile::ReadOnly));
    assert_eq!(parsed.disabled_tools, vec!["exec_command", "load_skill", "repo_status"]);
    assert_eq!(
        runner_tools::stricter_profile(PermissionProfile::FullAuto, PermissionProfile::Auto),
        PermissionProfile::Auto
    );
    assert_eq!(
        runner_tools::stricter_profile(PermissionProfile::Review, PermissionProfile::FullAuto),
        PermissionProfile::Review
    );
}

#[tokio::test]
async fn trusted_repository_rules_forbid_exec_commands() {
    let _guard = serial();
    let (port, _) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"rm foo"})),
        message("done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents/rules")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(
        workspace.join(".agents/rules/x.rules"),
        "prefix_rule(pattern=[\"rm\"], decision=\"forbidden\")\n",
    )
    .unwrap();

    setup.start(&alice, &path, "remove foo").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval"))
        .await;

    assert!(commands(&seen).iter().any(|(command, _, output)| {
        command == "rm foo" && output.contains("exec denied")
    }));
}

#[tokio::test]
async fn operator_rules_forbid_exec_commands() {
    let _guard = serial();
    let rules_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        rules_dir.path().join("x.rules"),
        "prefix_rule(pattern=[\"touch\"], decision=\"forbidden\")\n",
    )
    .unwrap();
    std::env::set_var("CHATBOT_AGENT_RULES_DIR", rules_dir.path());
    let (port, _) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"touch forbidden.txt"})),
        message("done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    std::fs::create_dir_all(setup.workspace(id)).unwrap();

    setup.start(&alice, &path, "touch it").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval"))
        .await;
    std::env::remove_var("CHATBOT_AGENT_RULES_DIR");

    assert!(!setup.workspace(id).join("forbidden.txt").exists());
    assert!(commands(&seen).iter().any(|(command, _, output)| {
        command == "touch forbidden.txt" && output.contains("exec denied")
    }));
}

#[tokio::test]
async fn permission_profiles_set_the_sandbox_and_approval_policy() {
    let _guard = serial();
    let patch = json!({"input":"*** Begin Patch\n*** Add File: patched.txt\n+hi\n*** End Patch\n"});
    let (port, requests) = model_server(vec![
        tool_call("apply_patch", patch.clone()),
        tool_call("exec_command", json!({"cmd":"echo read-only"})),
        message("read only"),
        tool_call("apply_patch", patch),
        tool_call("exec_command", json!({"cmd":"rm -rf ../keep"})),
        message("full auto"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    std::fs::create_dir_all(setup.workspace(id).join("../keep")).unwrap();
    let turn = |profile: &str| {
        json!({
            "input":[{"type":"text","text":profile}],
            "settings":{"model":"local","permission_profile":profile}
        })
    };
    let no_approvals = |kind: &ApprovalKind| -> Value { panic!("unexpected approval {kind:?}") };

    let (status, body) = setup
        .post(&alice, &format!("{path}/turns"), turn("everything"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unsupported_permission_profile");

    let (status, body) = setup
        .post(&alice, &format!("{path}/turns"), turn("read-only"))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = run_turn(&setup, &alice, &path, &mut events, no_approvals).await;
    assert!(!setup.workspace(id).join("patched.txt").exists());
    let sandboxes: Vec<_> = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ItemCompleted {
                item: ThreadItem::CommandExecution { sandbox, .. },
            } => Some(sandbox.profile.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sandboxes, vec!["read_only".to_owned()]);
    assert!(tool_outputs(&requests.lock().unwrap()[1])
        .iter()
        .any(|output| output.contains("read-only")));

    let (status, body) = setup
        .post(&alice, &format!("{path}/turns"), turn("full-auto"))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    run_turn(&setup, &alice, &path, &mut events, no_approvals).await;
    assert_eq!(
        std::fs::read_to_string(setup.workspace(id).join("patched.txt")).unwrap(),
        "hi\n"
    );
    assert!(setup.workspace(id).join("../keep").exists());
    let requests = requests.lock().unwrap().clone();
    assert!(tool_outputs(&requests[5])
        .iter()
        .any(|output| output.contains("exec denied")));
}

#[tokio::test]
async fn skills_load_by_mention_or_through_load_skill() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("load_skill", json!({"name":"secret"})),
        tool_call("load_skill", json!({"name":"lint"})),
        message("done"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    for (name, frontmatter, body) in [
        ("ship", "", "Run the release."),
        ("lint", "", "Run clippy."),
        ("secret", "allow_implicit_invocation: false\n", "Rotate keys."),
    ] {
        let dir = workspace.join(".agents/skills").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("SKILL.md"),
            format!("---\nname: {name}\ndescription: {name} skill\n{frontmatter}---\n{body}\n"),
        )
        .unwrap();
    }

    setup.start(&alice, &path, "please $ship it, not $unknown").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;

    let requests = requests.lock().unwrap().clone();
    let names: Vec<&str> = requests[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|tool| tool["function"]["name"].as_str())
        .collect();
    assert!(names.contains(&"load_skill"), "{names:?}");
    let injected: Vec<&Value> = requests[0]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| {
            message["content"]
                .as_str()
                .is_some_and(|text| text.contains("<skill name=\""))
        })
        .collect();
    assert_eq!(injected.len(), 1, "{:#}", requests[0]);
    assert_eq!(injected[0]["role"], "user");
    assert!(injected[0]["content"].as_str().unwrap().contains("Run the release."));
    assert!(tool_outputs(&requests[1])
        .iter()
        .any(|output| output.contains("cannot be loaded") && !output.contains("Rotate keys")));
    assert!(tool_outputs(&requests[2])
        .iter()
        .any(|output| output.contains("Run clippy.")));
}

#[tokio::test]
async fn reviews_run_read_only_on_a_child_history() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"git diff HEAD"})),
        tool_call(
            "apply_patch",
            json!({"input":"*** Begin Patch\n*** Add File: patched.txt\n+hi\n*** End Patch\n"}),
        ),
        message("Finding: tracked.txt:1 lost its content"),
        message("noted"),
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
    std::fs::write(workspace.join("tracked.txt"), "").unwrap();

    let (status, body) = setup
        .post(&alice, &format!("{path}/review"), json!({"target":"uncommitted"}))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = run_turn(&setup, &alice, &path, &mut events, |kind| {
        panic!("unexpected approval {kind:?}")
    })
    .await;

    let reviews: Vec<(bool, Option<String>, Vec<serde_json::Value>)> = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ItemCompleted {
                item: ThreadItem::Review { entered, review, .. },
            } => Some((
                *entered,
                review.as_ref().and_then(|r| r.summary.clone()),
                review.as_ref().map(|r| r.findings.clone()).unwrap_or_default(),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(reviews.len(), 2, "{reviews:?}");
    assert!(reviews[0].0);
    assert!(!reviews[1].0);
    assert!(reviews[1].1.as_deref().unwrap().contains("Finding"));
    assert_eq!(reviews[1].2.len(), 1);
    assert_eq!(reviews[1].2[0]["path"], "tracked.txt");
    assert_eq!(reviews[1].2[0]["line"], 1);
    assert_eq!(reviews[1].2[0]["text"], "lost its content");
    assert!(!setup.workspace(id).join("patched.txt").exists());
    let sandboxes: Vec<String> = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ItemCompleted {
                item: ThreadItem::CommandExecution { sandbox, .. },
            } => Some(sandbox.profile.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(sandboxes, vec!["read_only".to_owned()]);

    setup.start(&alice, &path, "thanks").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;

    let requests = requests.lock().unwrap().clone();
    let first = requests[0].to_string();
    assert!(first.contains("git diff HEAD"), "{first}");
    let follow_up = requests[3].to_string();
    assert!(follow_up.contains("<review_result>"), "{follow_up}");
    assert!(follow_up.contains("lost its content"), "{follow_up}");
    assert!(!follow_up.contains("Do not modify files"), "{follow_up}");
    assert!(!follow_up.contains("read-only"), "{follow_up}");
}

#[tokio::test]
async fn user_exec_rules_are_editable_and_amendments_apply_across_threads() {
    let _guard = serial();
    let (port, _) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"rm -rf ../first"})), message("first"),
        tool_call("exec_command", json!({"cmd":"rm -rf ../second"})), message("second"),
    ]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    std::fs::create_dir_all(setup.workspace(id).join("../first")).unwrap();
    setup.start(&alice, &path, "first").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| {
        json!({"approved_amendment":{"prefix":["rm","-rf"]}})
    }).await;
    assert_eq!(commands(&seen).len(), 1);

    let (other_path, other_id) = setup.thread(&alice).await;
    let mut other_events = setup.events(other_id).await;
    std::fs::create_dir_all(setup.workspace(other_id).join("../second")).unwrap();
    setup.start(&alice, &other_path, "second").await;
    let seen = run_turn(&setup, &alice, &other_path, &mut other_events, |kind| {
        panic!("unexpected second-thread approval: {kind:?}")
    }).await;
    assert!(!seen.iter().any(|event| matches!(event.body, EventBody::ApprovalRequested { .. })));

    let rules = "prefix_rule(pattern=[\"touch\"], decision=\"allow\")\n";
    let (status, body) = setup.request(&alice, Method::PUT, "/agent/rules", Some(json!({"text": rules}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = setup.request(&alice, Method::GET, "/agent/rules", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["text"], rules);
    let (status, body) = setup.request(&alice, Method::PUT, "/agent/rules", Some(json!({"text":"not_a_rule("}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn session_approvals_and_amendments_cover_later_commands() {
    let _guard = serial();
    let (port, _requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"rm -rf ../a"})),
        tool_call("exec_command", json!({"cmd":"rm -rf ../a"})),
        tool_call("exec_command", json!({"cmd":"rm -rf ../b"})),
        message("first"),
        tool_call("exec_command", json!({"cmd":"rm -rf ../c"})),
        tool_call("exec_command", json!({"cmd":"rm -r ../d"})),
        message("second"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    for dir in ["a", "b", "c", "d"] {
        std::fs::create_dir_all(setup.workspace(id).join("..").join(dir)).unwrap();
    }
    let asked = |seen: &[Arc<ThreadEvent>]| -> Vec<String> {
        seen.iter()
            .filter_map(|event| match &event.body {
                EventBody::ApprovalRequested {
                    request:
                        chatbot_core::agent_thread::ApprovalRequest {
                            kind: ApprovalKind::Exec { argv, .. },
                            ..
                        },
                } => Some(argv[2].clone()),
                _ => None,
            })
            .collect()
    };

    setup.start(&alice, &path, "first").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |kind| match kind {
        ApprovalKind::Exec { argv, .. } if argv[2] == "rm -rf ../a" => json!("approved_for_session"),
        _ => json!({"approved_amendment":{"prefix":["rm","-rf"]}}),
    })
    .await;
    assert_eq!(asked(&seen), vec!["rm -rf ../a", "rm -rf ../b"]);

    setup.start(&alice, &path, "second").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| {
        json!({"denied":{"reason":"no"}})
    })
    .await;
    assert_eq!(asked(&seen), vec!["rm -r ../d"]);
    assert!(!setup.workspace(id).join("../c").exists());
    assert!(setup.workspace(id).join("../d").exists());

    let restarted = ThreadHub::new(setup.hub.log());
    let loaded = restarted
        .load(ALICE, id, &EncryptionKey::from_header_value(KEY_A).unwrap())
        .await
        .unwrap();
    let cwd = setup.workspace(id).to_string_lossy().into_owned();
    let covers = |cmd: &str| {
        loaded.grants.covers(
            &["bash".into(), "-lc".into(), cmd.into()],
            &cwd,
            "workspace_write",
        )
    };
    assert!(covers("rm -rf ../a"));
    assert!(covers("rm -rf ../elsewhere"));
    assert!(!covers("rm -r ../d"));
    assert!(!loaded.grants.covers(
        &["bash".into(), "-lc".into(), "rm -r ../a".into()],
        &cwd,
        "read_only",
    ));
}

#[tokio::test]
async fn untrusted_repositories_load_no_project_context_and_default_to_read_only() {
    let _guard = serial();
    let patch = json!({"input":"*** Begin Patch\n*** Add File: patched.txt\n+hi\n*** End Patch\n"});
    let (port, requests) = model_server(vec![
        tool_call("load_skill", json!({"name":"ship"})),
        tool_call("apply_patch", patch),
        message("untrusted"),
        message("trusted"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents/skills/ship")).unwrap();
    std::fs::write(workspace.join("AGENTS.md"), "Use tabs.").unwrap();
    std::fs::write(
        workspace.join(".agents/skills/ship/SKILL.md"),
        "---\nname: ship\ndescription: Release the crate\n---\nRun cargo publish.\n",
    )
    .unwrap();
    let loaded = setup
        .hub
        .load(ALICE, id, &EncryptionKey::from_header_value(KEY_A).unwrap())
        .await
        .unwrap();
    let attach = |trusted: bool| EventBody::RepositoryAttached {
        repository: chatbot_core::agent_thread::ThreadRepository {
            connection_id: uuid::Uuid::nil(),
            owner: "octo".into(),
            name: "repo".into(),
            base_branch: "main".into(),
            branch: "agent/test".into(),
            private: true,
            trusted,
        },
    };
    loaded
        .emit(
            setup.hub.log(),
            None,
            chatbot_core::agent_thread::EventOrigin::Control,
            attach(false),
            1,
        )
        .await
        .unwrap();
    events.recv().await.unwrap();

    setup.start(&alice, &path, "$ship hello").await;
    run_turn(&setup, &alice, &path, &mut events, |kind| {
        panic!("unexpected approval {kind:?}")
    })
    .await;
    assert!(!workspace.join("patched.txt").exists());
    let first = requests.lock().unwrap()[0].to_string();
    assert!(!first.contains("Use tabs."), "{first}");
    assert!(!first.contains("Release the crate"), "{first}");
    assert!(!first.contains("Run cargo publish."), "{first}");
    let outputs = tool_outputs(&requests.lock().unwrap()[2]);
    assert!(
        outputs.iter().any(|output| output.contains("untrusted")),
        "{outputs:?}"
    );
    assert!(
        outputs.iter().any(|output| output.contains("read-only")),
        "{outputs:?}"
    );

    loaded
        .emit(
            setup.hub.log(),
            None,
            chatbot_core::agent_thread::EventOrigin::Control,
            attach(true),
            2,
        )
        .await
        .unwrap();
    events.recv().await.unwrap();
    setup.start(&alice, &path, "again").await;
    run_turn(&setup, &alice, &path, &mut events, |_| json!("approved")).await;
    let last = requests.lock().unwrap()[3].to_string();
    assert!(last.contains("Use tabs."), "{last}");
    assert!(last.contains("Release the crate"), "{last}");
}

#[tokio::test]
async fn pre_tool_hook_can_block_a_tool() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("apply_patch", json!({"input":"*** Begin Patch\\n*** Add File: patched.txt\\n+hi\\n*** End Patch\\n"})),
        message("stopped"),
    ])
    .await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "PreToolUse"
matcher = "apply_patch"
command = "echo '{\"decision\":\"block\",\"reason\":\"no patches\"}'"
"#).unwrap();
    let (status, body) = setup.post(&alice, &format!("{path}/turns"), json!({"input":[{"type":"text","text":"patch it"}],"settings":{"model":"local","permission_profile":"full-auto"}})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;
    assert!(!workspace.join("patched.txt").exists());
    assert!(tool_outputs(&requests.lock().unwrap()[1]).iter().any(|output| output.contains("blocked by hook: no patches")));
    assert!(seen.iter().any(|event| matches!(event.body, EventBody::ItemCompleted { item: ThreadItem::Hook { .. } })));
}

#[tokio::test]
async fn permission_request_hook_allows_exec_without_approval() {
    let _guard = serial();
    let (port, _requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"rm -rf ../allowed"})),
        message("done"),
    ]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "PermissionRequest"
command = "echo '{\"decision\":\"allow\"}'"
"#).unwrap();

    std::fs::create_dir_all(workspace.join("../allowed")).unwrap();
    setup.start(&alice, &path, "run the command").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |kind| {
        panic!("unexpected approval: {kind:?}")
    }).await;

    assert!(!seen.iter().any(|event| matches!(event.body, EventBody::ApprovalRequested { .. })));
    assert!(!workspace.join("../allowed").exists());
}

#[tokio::test]
async fn permission_request_hook_denies_exec() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("exec_command", json!({"cmd":"rm -rf ../denied"})),
        message("done"),
    ]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "PermissionRequest"
command = "echo '{\"decision\":\"deny\",\"reason\":\"blocked by permission hook\"}'"
"#).unwrap();

    std::fs::create_dir_all(workspace.join("../denied")).unwrap();
    setup.start(&alice, &path, "run the command").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |kind| {
        panic!("unexpected approval: {kind:?}")
    }).await;

    assert!(requests.lock().unwrap()[1].to_string().contains("blocked by permission hook"));
    assert!(workspace.join("../denied").exists());
    assert!(!seen.iter().any(|event| matches!(event.body, EventBody::ApprovalRequested { .. })));
}

#[tokio::test]
async fn pre_compact_hook_veto_keeps_history_uncompacted() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        message("history marker from earlier turn"),
        message("history marker from later turn"),
    ]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "PreCompact"
command = "echo '{\"decision\":\"block\",\"reason\":\"keep history\"}'"
"#).unwrap();

    setup.start(&alice, &path, "first history turn").await;
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;
    let (status, body) = setup.post(&alice, &format!("{path}/compact"), json!({})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = timeout(Duration::from_secs(30), async {
        loop {
            let event = events.recv().await.unwrap();
            let done = matches!(event.body, EventBody::TurnCompleted { .. });
            let compact_done = matches!(event.body, EventBody::HistoryReplace { .. });
            if done || compact_done { break; }
        }
    }).await;
    assert!(seen.is_err(), "vetoed compaction should not start a turn");

    setup.start(&alice, &path, "second history turn").await;
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;
    let model_requests = requests.lock().unwrap();
    assert!(model_requests[1].to_string().contains("first history turn"));
    assert!(model_requests[1].to_string().contains("history marker from earlier turn"));
}

#[tokio::test]
async fn user_prompt_submit_hook_can_block_without_calling_the_model() {
    let _guard = serial();
    let (port, requests) = model_server(vec![message("unexpected")]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "UserPromptSubmit"
command = "echo '{\"decision\":\"block\",\"reason\":\"prompt rejected\"}'"
"#).unwrap();

    setup.start(&alice, &path, "do not run").await;
    let seen = run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;

    assert!(requests.lock().unwrap().is_empty());
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemCompleted { item: ThreadItem::Notice { text, .. } }
            if text.contains("prompt rejected")
    )));
}

#[tokio::test]
async fn stop_hook_block_continues_turn_with_reason() {
    let _guard = serial();
    let (port, requests) = model_server(vec![message("first answer"), message("finished")]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "Stop"
command = "if test ! -f .stop-marker; then touch .stop-marker; echo '{\"decision\":\"block\",\"reason\":\"check the final answer\"}'; fi"
"#).unwrap();

    setup.start(&alice, &path, "hello").await;
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;

    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].to_string().contains("check the final answer"));
}

#[tokio::test]
async fn user_prompt_submit_hook_adds_context_to_the_model_request() {
    let _guard = serial();
    let (port, requests) = model_server(vec![message("done")]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "UserPromptSubmit"
command = "echo '{\"additional_context\":\"prompt context X\"}'"
"#).unwrap();

    setup.start(&alice, &path, "hello").await;
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;

    let request = requests.lock().unwrap()[0].to_string();
    assert!(request.contains("prompt context X"), "{request}");
}

#[tokio::test]
async fn session_start_hook_runs_only_on_the_first_turn() {
    let _guard = serial();
    let (port, requests) = model_server(vec![message("first"), message("second")]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "SessionStart"
command = "echo '{\"additional_context\":\"session context Y\"}'; echo ran >> .session-start-count"
"#).unwrap();

    setup.start(&alice, &path, "first").await;
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;
    setup.start(&alice, &path, "second").await;
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;

    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    assert!(requests[0].to_string().contains("session context Y"));
    assert_eq!(std::fs::read_to_string(workspace.join(".session-start-count")).unwrap().lines().count(), 1);
}

#[tokio::test]
async fn post_tool_hook_adds_context() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("read_file", json!({"path":"seed.txt"})),
        message("done"),
    ]).await;
    let setup = Setup::new(port);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice).await;
    let mut events = setup.events(id).await;
    let workspace = setup.workspace(id);
    std::fs::create_dir_all(workspace.join(".agents")).unwrap();
    git(&workspace, &["init", "-q"]);
    std::fs::write(workspace.join("seed.txt"), "seed").unwrap();
    std::fs::write(workspace.join(".agents/config.toml"), r#"
[[hooks]]
event = "PostToolUse"
matcher = "read_file"
command = "echo '{\"additional_context\":\"remember X\"}'"
"#).unwrap();
    let (status, body) = setup.post(&alice, &format!("{path}/turns"), json!({"input":[{"type":"text","text":"read it"}],"settings":{"model":"local","permission_profile":"full-auto"}})).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    run_turn(&setup, &alice, &path, &mut events, |_| panic!("unexpected approval")).await;
    assert!(tool_outputs(&requests.lock().unwrap()[1]).iter().any(|output| output.contains("remember X")));
}
