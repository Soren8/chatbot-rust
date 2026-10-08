use std::{
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use agent_runner::{
    harness::session::HarnessPrograms,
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
    agent_thread::{EventBody, ThreadEvent, ThreadItem, TurnStatus},
    enc_key::EncryptionKey,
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
use serde_json::{json, Value};
use tokio::{io::duplex, sync::broadcast, time::timeout};
use tower::ServiceExt;

mod common;

const ALICE: &str = "harness_alice";
const KEY_A: &str = "test-fernet-key-harness-alice";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

struct DuplexConnector {
    claude: String,
}

impl RunnerConnector for DuplexConnector {
    fn connect(&self) -> ConnectFuture {
        let claude = self.claude.clone();
        Box::pin(async move {
            let (client_stream, server_stream) = duplex(256 * 1024);
            let config = RunnerConfig {
                heartbeat: Duration::from_millis(200),
                harnesses: HarnessPrograms {
                    claude,
                    codex: "codex-not-installed".into(),
                    opencode: "opencode-not-installed".into(),
                },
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

/// Records its arguments and working directory, then answers like
/// `claude -p --output-format stream-json`. Prompts containing "slow" hang.
const FAKE_CLAUDE: &str = r#"#!/bin/sh
printf 'argv %s\n' "$*" >> "$(dirname "$0")/calls.log"
printf 'cwd %s\n' "$(pwd)" >> "$(dirname "$0")/calls.log"
read -r line
case "$line" in *slow*) exec sleep 30;; esac
printf '%s\n' '{"type":"system","subtype":"init","model":"claude-test"}'
printf '%s\n' '{"type":"assistant","message":{"id":"msg_1","content":[{"type":"text","text":"hello from claude"}]}}'
printf '%s\n' '{"type":"result","subtype":"success","usage":{"input_tokens":3,"output_tokens":2}}'
"#;

impl Setup {
    fn new(with_runner: bool) -> Self {
        std::env::set_var("SECRET_KEY", "agent-harness-integration-test-secret");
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
  allowed_users: [{ALICE}]
  allow_public_https: true
  targets: []
"#
        );
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(
            workspace.path().join("accounts"),
            "agent-harness-verifier-secret",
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
        let claude = runner_dir.path().join("fake-claude");
        std::fs::write(&claude, FAKE_CLAUDE).unwrap();
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_thread_hub(hub.clone());
        if with_runner {
            services = services.with_runner_registry(Arc::new(RunnerRegistry::new(
                Arc::new(DuplexConnector {
                    claude: claude.to_string_lossy().into_owned(),
                }),
                runner_dir.path().join("workspaces"),
                vec![ALICE.to_owned()],
            )));
        }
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

    async fn thread(&self, actor: &Actor, runtime: &str, privacy: &str) -> (String, ThreadId) {
        let (status, created) = self
            .post(
                actor,
                "/threads",
                json!({
                    "runtime":runtime, "privacy":privacy, "custody":"attended",
                    "title":"Harness", "settings":{"model":"sonnet"}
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

    async fn start(&self, actor: &Actor, path: &str, text: &str) -> String {
        let (status, body) = self
            .post(
                actor,
                &format!("{path}/turns"),
                json!({"input":[{"type":"text","text":text}]}),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        body["turn_id"].as_str().unwrap().to_owned()
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.runner_dir.path().join("calls.log")).unwrap_or_default()
    }

    fn workspace(&self, id: ThreadId) -> PathBuf {
        self.runner_dir
            .path()
            .join("workspaces")
            .join(ALICE)
            .join(id.to_string())
    }
}

/// Collects events until the turn completes.
async fn turn_events(events: &mut broadcast::Receiver<Arc<ThreadEvent>>) -> Vec<Arc<ThreadEvent>> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(15), async {
        loop {
            let event = events.recv().await.unwrap();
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

fn completed(events: &[Arc<ThreadEvent>]) -> chatbot_core::agent_thread::TurnSummary {
    match &events.last().unwrap().body {
        EventBody::TurnCompleted { turn } => turn.clone(),
        other => panic!("expected turn_completed, got {other:?}"),
    }
}

#[tokio::test]
async fn claude_turns_start_a_session_then_resume_it() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "claude", "non_private").await;
    let mut events = setup.events(id).await;

    let first = setup.start(&alice, &path, "hello").await;
    let seen = turn_events(&mut events).await;
    assert!(seen
        .iter()
        .all(|event| event.turn_id.map(|turn| turn.to_string()) == Some(first.clone())));
    match &seen[0].body {
        EventBody::TurnStarted { turn } => assert_eq!(turn.ordinal, 0),
        other => panic!("expected turn_started, got {other:?}"),
    }
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemCompleted {
            item: ThreadItem::UserMessage { .. }
        }
    )));
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemCompleted { item: ThreadItem::AgentMessage { text, .. } } if text == "hello from claude"
    )));
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::HarnessSession { harness, session } if harness == "claude" && *session == id.to_string()
    )));
    assert!(!seen
        .iter()
        .any(|event| matches!(event.body, EventBody::ThreadSettingsChanged { .. })));
    let turn = completed(&seen);
    assert_eq!(turn.id.to_string(), first);
    assert_eq!(turn.ordinal, 0);
    assert_eq!(turn.status, TurnStatus::Completed);
    assert_eq!(turn.model, "sonnet");

    setup.start(&alice, &path, "again").await;
    let turn = completed(&turn_events(&mut events).await);
    assert_eq!(turn.ordinal, 1);
    assert_eq!(turn.status, TurnStatus::Completed);

    let calls = setup.calls();
    let argv = calls
        .lines()
        .filter(|line| line.starts_with("argv "))
        .collect::<Vec<_>>();
    assert_eq!(argv.len(), 2, "{calls}");
    assert!(argv[0].contains(&format!("--session-id {id}")), "{calls}");
    assert!(argv[1].contains(&format!("--resume {id}")), "{calls}");
    assert!(
        argv.iter().all(|line| line.contains("--model sonnet")),
        "{calls}"
    );
    let cwd = setup.workspace(id).canonicalize().unwrap();
    assert!(calls.contains(&format!("cwd {}", cwd.display())), "{calls}");
}

#[tokio::test]
async fn interrupting_a_harness_turn_stops_the_harness() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "claude", "non_private").await;
    let mut events = setup.events(id).await;
    let turn = setup.start(&alice, &path, "slow").await;
    timeout(Duration::from_secs(10), async {
        while !setup.calls().contains("cwd ") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("harness never started");

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns/{turn}/steer"),
            json!({"input":[{"type":"text","text":"more"}]}),
        )
        .await;
    assert_ne!(status, StatusCode::ACCEPTED, "{body}");
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns/{turn}/interrupt"),
            Value::Null,
        )
        .await;
    assert_eq!(body["accepted"], true, "{status} {body}");
    let summary = completed(&turn_events(&mut events).await);
    assert_eq!(summary.status, TurnStatus::Interrupted);
}

#[tokio::test]
async fn harness_turns_require_a_runner_and_a_non_private_thread() {
    let _guard = serial();
    let setup = Setup::new(false);
    let alice = setup.actor();
    let (path, _) = setup.thread(&alice, "claude", "non_private").await;
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"hi"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "agent_runner_unavailable");

    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, _) = setup.thread(&alice, "codex", "private").await;
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"hi"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "privacy_denied");

    let (path, _) = setup.thread(&alice, "acp", "non_private").await;
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"hi"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unsupported_runtime");
}
