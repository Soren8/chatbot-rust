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
    agent_thread::{
        AgentStateSummary, ApprovalKind, CollabTool, CompactionPhase, EventBody, FileChangeEntry, FileChangeKind, ItemStatus,
        PlanStep, PlanStepStatus, ReviewDecision, ThreadEvent, ThreadItem, TurnStatus,
    },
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
    programs: HarnessPrograms,
}

impl RunnerConnector for DuplexConnector {
    fn connect(&self) -> ConnectFuture {
        let programs = self.programs.clone();
        Box::pin(async move {
            let (client_stream, server_stream) = duplex(256 * 1024);
            let config = RunnerConfig {
                heartbeat: Duration::from_millis(200),
                harnesses: programs,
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

/// Records its arguments and working directory, then answers like
/// `claude -p --output-format stream-json`. Prompts containing "slow" hang;
/// prompts containing "crash" exit before the session starts; prompts
/// containing "killed" die mid-turn after the session started; prompts
/// containing "permission" wait for a `release` file before answering.
const FAKE_CLAUDE: &str = r#"#!/bin/sh
d=$(dirname "$0")
printf 'argv %s\n' "$*" >> "$d/calls.log"
printf 'cwd %s\n' "$(pwd)" >> "$d/calls.log"
for a in "$@"; do printf '%s\n' "$a"; done > "$d/claude-args.tmp"
mv "$d/claude-args.tmp" "$d/claude-args"
read -r line
case "$line" in
  *slow*) exec sleep 30;;
  *crash*) exit 1;;
  *killed*)
    printf '%s\n' '{"type":"system","subtype":"init","model":"claude-test"}'
    printf '%s\n' '{"type":"assistant","message":{"id":"msg_1","content":[{"type":"text","text":"working"}]}}'
    kill -9 $$;;
  *permission*) while [ ! -f "$d/release" ]; do sleep 0.05; done;;
esac
printf '%s\n' '{"type":"system","subtype":"init","model":"claude-test"}'
printf '%s\n' '{"type":"assistant","message":{"id":"msg_1","content":[{"type":"text","text":"hello from claude"}]}}'
printf '%s\n' '{"type":"result","subtype":"success","usage":{"input_tokens":3,"output_tokens":2}}'
"#;

/// Records the config it was started with, then fails to start.
const FAKE_OPENCODE: &str = r#"#!/bin/sh
echo "$OPENCODE_CONFIG_CONTENT" > "$(dirname "$0")/opencode-config.json"
exit 1
"#;

const FAKE_ACP: &str = r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$(dirname "$0")/acp.log"
  case "$line" in
    *'"method":"initialize"'*) echo '{"id":1,"result":{}}' ;;
    *'"method":"session/new"'*) echo '{"id":2,"result":{"sessionId":"acp-session"}}' ;;
    *'"method":"session/prompt"'*)
      echo '{"id":3,"result":{"stopReason":"end_turn"}}'
      exit 0 ;;
  esac
done
"#;

/// Speaks the Codex app-server protocol: every turn asks to run a command,
/// or to apply a patch when the prompt contains "edit", and completes once the
/// approval is answered. Prompts containing "items" emit one of each item
/// kind and complete without an approval.
const FAKE_CODEX: &str = r#"#!/bin/sh
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$(dirname "$0")/codex.log"
  case "$line" in
    *'"initialize"'*) echo '{"id":1,"result":{}}' ;;
    *'thread/start'*) echo '{"id":2,"result":{"thread":{"id":"cx-thread"}}}' ;;
    *'thread/resume'*) echo '{"id":2,"result":{"thread":{"id":"cx-thread"}}}' ;;
    *'turn/start'*items*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"userMessage","id":"u1","content":[{"type":"text","text":"show items","text_elements":[]}]}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"reasoning","id":"r1","summary":["thinking"],"content":[]}}}'
      printf '%s\n' '{"method":"item/started","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"commandExecution","id":"c1","command":"ls","commandActions":[],"cwd":"/work","source":"agent","status":"inProgress"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"commandExecution","id":"c1","command":"ls","commandActions":[],"cwd":"/work","source":"agent","status":"completed","aggregatedOutput":"a.png","exitCode":0,"durationMs":5}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"mcpToolCall","id":"m1","server":"docs","tool":"search","arguments":{},"status":"failed","error":{"message":"boom"}}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"dynamicToolCall","id":"d1","tool":"lookup","namespace":"ns","arguments":{},"status":"completed"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"webSearch","id":"w1","query":"rust"}}}'
      printf '%s\n' '{"method":"item/started","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"contextCompaction","id":"k1"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"contextCompaction","id":"k1"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"enteredReviewMode","id":"v1","review":"current changes"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"imageView","id":"g1","path":"/work/a.png"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"collabAgentToolCall","id":"a1","tool":"spawnAgent","status":"completed","prompt":"look","agentsStates":{"child-1":{"status":"pendingInit"}},"receiverThreadIds":["child-1"],"senderThreadId":"cx-thread"}}}'
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"subAgentActivity","id":"a2","agentPath":"/root/explorer","agentThreadId":"child-1","kind":"completed"}}}'
      printf '%s\n' '{"method":"turn/plan/updated","params":{"threadId":"cx-thread","turnId":"cx-turn","explanation":"why","plan":[{"step":"read","status":"inProgress"}]}}'
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
    *'turn/start'*edit*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      printf '%s\n' '{"method":"item/started","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"fileChange","id":"p1","status":"inProgress","changes":[{"path":"README.md","kind":{"type":"update","move_path":null},"diff":"@@ -1 +1 @@\n-old\n+new\n"}]}}}'
      echo '{"id":8,"method":"item/fileChange/requestApproval","params":{"threadId":"cx-thread","turnId":"cx-turn","itemId":"p1","reason":null,"grantRoot":null}}' ;;
    *'"id":8'*)
      printf '%s\n' '{"method":"item/completed","params":{"threadId":"cx-thread","turnId":"cx-turn","item":{"type":"fileChange","id":"p1","status":"completed","changes":[{"path":"README.md","kind":{"type":"update","move_path":null},"diff":"@@ -1 +1 @@\n-old\n+new\n"}]}}}'
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
    *'turn/start'*killed*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      kill -9 $$ ;;
    *'turn/start'*describe*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
    *'turn/start'*wider*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"id":9,"method":"item/permissions/requestApproval","params":{"threadId":"cx-thread","turnId":"cx-turn","itemId":"n1","environmentId":null,"startedAtMs":1,"cwd":"/work","reason":"fetch crates","permissions":{"network":{"enabled":true},"fileSystem":null}}}' ;;
    *'"id":9'*)
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
    *'turn/start'*question*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"id":10,"method":"item/tool/requestUserInput","params":{"threadId":"cx-thread","turnId":"cx-turn","itemId":"q","isBlocking":true,"questions":[{"id":"q1","header":"Mode","question":"Which mode?","isOther":true,"options":[{"label":"A","description":"first"}]}]}}' ;;
    *'"id":10'*)
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
    *'turn/start'*elicit*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"id":11,"method":"mcpServer/elicitation/request","params":{"threadId":"cx-thread","turnId":"cx-turn","serverName":"jira","mode":"form","message":"File the ticket?","requestedSchema":{"type":"object","properties":{"project":{"type":"string","title":"Project","oneOf":[{"const":"ops","title":"Operations"},{"const":"web","title":"Website"}]},"points":{"type":"integer","title":"Points"},"urgent":{"type":"boolean","title":"Urgent"},"note":{"type":"string","description":"Anything else?"}}}}}' ;;
    *'"id":11'*)
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
    *'turn/start'*)
      echo '{"id":3,"result":{"turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"method":"turn/started","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"inProgress"}}}'
      echo '{"id":7,"method":"item/commandExecution/requestApproval","params":{"threadId":"cx-thread","turnId":"cx-turn","itemId":"i1","command":"cargo test","cwd":"/work","reason":"run tests"}}' ;;
    *'"id":7'*)
      echo '{"method":"turn/completed","params":{"threadId":"cx-thread","turn":{"id":"cx-turn","status":"completed"}}}' ;;
  esac
done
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
        let script = |name: &str, body: &str| {
            let path = runner_dir.path().join(name);
            std::fs::write(&path, body).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            path.to_string_lossy().into_owned()
        };
        let programs = HarnessPrograms {
            claude: script("fake-claude", FAKE_CLAUDE),
            codex: script("fake-codex", FAKE_CODEX),
            opencode: script("fake-opencode", FAKE_OPENCODE),
            acp: script("fake-acp", FAKE_ACP),
        };
        let mut services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_thread_hub(hub.clone());
        if with_runner {
            services = services.with_runner_registry(Arc::new(RunnerRegistry::new(
                Arc::new(DuplexConnector { programs }),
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
        self.post_with_key(actor, path, body, None).await
    }

    async fn post_with_key(
        &self,
        actor: &Actor,
        path: &str,
        body: Value,
        key: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &actor.cookie)
            .header("X-Enc-Key", &actor.key)
            .header("X-CSRF-Token", &actor.csrf);
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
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

    fn codex_calls(&self) -> Vec<Value> {
        std::fs::read_to_string(self.runner_dir.path().join("codex.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect()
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

    let (path, id) = setup.thread(&alice, "acp", "non_private").await;
    let mut events = setup.events(id).await;
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"hello ACP"}]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = turn_events(&mut events).await;
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    let calls = std::fs::read_to_string(setup.runner_dir.path().join("acp.log")).unwrap();
    let started = calls.lines().map(|line| serde_json::from_str::<Value>(line).unwrap()).collect::<Vec<_>>();
    let prompt = started.iter().find(|line| line["method"] == "session/prompt").unwrap();
    assert_eq!(prompt["params"]["prompt"][0]["text"], "hello ACP");
}

#[tokio::test]
async fn codex_approvals_wait_for_the_user_decision() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "run the tests").await;

    let mut before = Vec::new();
    let request = timeout(Duration::from_secs(15), async {
        loop {
            let event = events.recv().await.unwrap();
            before.push(event.clone());
            if let EventBody::ApprovalRequested { request } = &event.body {
                return request.clone();
            }
        }
    })
    .await
    .expect("approval was requested");
    match &request.kind {
        ApprovalKind::Exec {
            argv, cwd, reason, ..
        } => {
            assert_eq!(argv, &vec!["cargo test".to_owned()]);
            assert_eq!(cwd, "/work");
            assert_eq!(reason.as_deref(), Some("run tests"));
        }
        other => panic!("expected exec approval, got {other:?}"),
    }
    assert!(!setup.codex_calls().iter().any(|line| line["id"] == 7));
    let start = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["method"] == "thread/start")
        .unwrap();
    assert_eq!(start["params"]["approvalPolicy"], "on-request");

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/approvals/{}", request.id),
            json!({"decision":"approved"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = turn_events(&mut events).await;
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ApprovalResolved { request_id, decision: ReviewDecision::Approved }
            if *request_id == request.id
    )));
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    let reply = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["id"] == 7)
        .expect("approval answered");
    assert_eq!(reply["result"]["decision"], "accept");
    assert!(before.iter().any(|event| matches!(
        &event.body,
        EventBody::HarnessSession { session, .. } if session == "cx-thread"
    )));
}

#[tokio::test]
async fn harness_turns_forward_image_inputs() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    let image = "data:image/png;base64,AAAA";
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"describe"},{"type":"image","url":image}]}),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let seen = turn_events(&mut events).await;
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    let start = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["method"] == "turn/start")
        .expect("turn started");
    assert_eq!(
        start["params"]["input"],
        json!([
            {"type":"text","text":"describe","textElements":[]},
            {"type":"image","url":image},
        ])
    );
}

#[tokio::test]
async fn codex_permission_requests_wait_for_the_user_decision() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "needs wider access").await;

    let request = next_request(&mut events).await;
    match &request.kind {
        ApprovalKind::McpTool { server, tool, args } => {
            assert_eq!((server.as_str(), tool.as_str()), ("codex", "permissions"));
            assert_eq!(
                args,
                &json!({"reason":"fetch crates","permissions":{"network":{"enabled":true},"fileSystem":null}})
            );
        }
        other => panic!("expected permissions approval, got {other:?}"),
    }
    assert!(!setup.codex_calls().iter().any(|line| line["id"] == 9));

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/approvals/{}", request.id),
            json!({"decision":"approved_for_session"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = turn_events(&mut events).await;
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    let reply = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["id"] == 9)
        .expect("permission request answered");
    assert_eq!(
        reply["result"],
        json!({"permissions":{"network":{"enabled":true}},"scope":"session"})
    );
}

#[tokio::test]
async fn codex_user_input_requests_wait_for_the_answers() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "ask a question").await;

    let (request_id, questions) = timeout(Duration::from_secs(15), async {
        loop {
            if let EventBody::UserInputRequested { request_id, questions } =
                &events.recv().await.unwrap().body
            {
                return (*request_id, questions.clone());
            }
        }
    })
    .await
    .expect("user input requested");
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].id, "q1");
    assert_eq!(questions[0].header.as_deref(), Some("Mode"));
    assert_eq!(questions[0].question, "Which mode?");
    assert_eq!(questions[0].options[0].label, "A");
    assert_eq!(questions[0].allow_free_text, Some(true));
    assert!(!setup.codex_calls().iter().any(|line| line["id"] == 10));

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/user_input/{request_id}"),
            json!({"answers":[{"question_id":"q1","selected":["A"],"text":"quickly"}]}),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let seen = turn_events(&mut events).await;
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemCompleted { item: ThreadItem::UserInputRequest { answers: Some(answers), .. } }
            if answers[0].selected == ["A"]
    )));
    let reply = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["id"] == 10)
        .expect("user input request answered");
    assert_eq!(reply["result"], json!({"answers":{"q1":{"answers":["A","quickly"]}}}));
}

#[tokio::test]
async fn codex_mcp_elicitation_forms_are_asked_as_questions() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "elicit a ticket").await;

    let (request_id, questions) = timeout(Duration::from_secs(15), async {
        loop {
            if let EventBody::UserInputRequested { request_id, questions } =
                &events.recv().await.unwrap().body
            {
                return (*request_id, questions.clone());
            }
        }
    })
    .await
    .expect("elicitation asked");
    let ids: Vec<&str> = questions.iter().map(|question| question.id.as_str()).collect();
    assert_eq!(ids, ["_action", "note", "points", "project", "urgent"]);
    assert_eq!(questions[0].header.as_deref(), Some("jira"));
    assert_eq!(questions[0].question, "File the ticket?");
    let labels = |index: usize| -> Vec<String> {
        questions[index].options.iter().map(|option| option.label.clone()).collect()
    };
    assert_eq!(labels(0), ["Accept", "Decline"]);
    assert_eq!(questions[1].question, "Anything else?");
    assert_eq!(questions[2].allow_free_text, Some(true));
    assert_eq!(labels(3), ["Operations", "Website"]);
    assert_eq!(labels(4), ["true", "false"]);
    assert!(!setup.codex_calls().iter().any(|line| line["id"] == 11));

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/user_input/{request_id}"),
            json!({"answers":[
                {"question_id":"_action","selected":["Accept"]},
                {"question_id":"project","selected":["Website"]},
                {"question_id":"points","selected":[],"text":"3"},
                {"question_id":"urgent","selected":["false"]},
                {"question_id":"note","selected":[],"text":""}
            ]}),
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let seen = turn_events(&mut events).await;
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    let reply = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["id"] == 11)
        .expect("elicitation answered");
    assert_eq!(
        reply["result"],
        json!({"action":"accept","content":{"project":"web","points":3,"urgent":false}})
    );
}

#[tokio::test]
async fn codex_file_changes_reach_the_thread_and_patch_approvals() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "edit the readme").await;

    let mut before = Vec::new();
    let request = timeout(Duration::from_secs(15), async {
        loop {
            let event = events.recv().await.unwrap();
            before.push(event.clone());
            if let EventBody::ApprovalRequested { request } = &event.body {
                return request.clone();
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("approval was not requested: {before:#?}"));
    let expected = vec![FileChangeEntry {
        path: "README.md".into(),
        kind: FileChangeKind::Update { move_path: None },
        unified_diff: "@@ -1 +1 @@\n-old\n+new\n".into(),
    }];
    match &request.kind {
        ApprovalKind::Patch { changes, .. } => assert_eq!(changes, &expected),
        other => panic!("expected patch approval, got {other:?}"),
    }
    assert!(before.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemStarted {
            item: ThreadItem::FileChange { changes, status: ItemStatus::InProgress, .. }
        } if *changes == expected
    )), "{before:#?}");

    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/approvals/{}", request.id),
            json!({"decision":"approved"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let seen = turn_events(&mut events).await;
    assert!(seen.iter().any(|event| matches!(
        &event.body,
        EventBody::ItemCompleted {
            item: ThreadItem::FileChange { changes, status: ItemStatus::Completed, .. }
        } if *changes == expected
    )), "{seen:#?}");
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
}

#[tokio::test]
async fn codex_items_are_normalized_into_thread_items() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "show items").await;
    let seen = turn_events(&mut events).await;
    assert_eq!(completed(&seen).status, TurnStatus::Completed);
    let items = seen
        .iter()
        .filter_map(|event| match &event.body {
            EventBody::ItemStarted { item }
            | EventBody::ItemUpdated { item }
            | EventBody::ItemCompleted { item } => Some(item.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let has = |check: &dyn Fn(&ThreadItem) -> bool| items.iter().any(check);
    let user_messages = items
        .iter()
        .filter(|item| matches!(item, ThreadItem::UserMessage { .. }))
        .count();
    assert_eq!(user_messages, 1, "{items:#?}");
    assert!(
        has(&|item| matches!(item, ThreadItem::Reasoning { summary, .. } if summary == &["thinking"])),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::CommandExecution { status: ItemStatus::InProgress, .. }
        )),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::CommandExecution {
                status: ItemStatus::Completed,
                exit_code: Some(0),
                duration_ms: Some(5),
                ..
            }
        )),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::McpToolCall { status: ItemStatus::Failed, error: Some(error), .. }
                if error == "boom"
        )),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::ToolCall { tool, namespace: Some(namespace), status: ItemStatus::Completed, .. }
                if tool == "lookup" && namespace == "ns"
        )),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(item, ThreadItem::WebSearch { query, .. } if query == "rust")),
        "{items:#?}"
    );
    for expected in [CompactionPhase::Started, CompactionPhase::Completed] {
        assert!(
            has(&|item| matches!(item, ThreadItem::ContextCompaction { phase, .. } if *phase == expected)),
            "{items:#?}"
        );
    }
    assert!(
        has(&|item| matches!(item, ThreadItem::Review { entered: true, .. })),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(item, ThreadItem::ImageView { path, .. } if path == "/work/a.png")),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::SubagentCall { tool: CollabTool::SpawnAgent, target_paths, prompt, states, status: ItemStatus::Completed, .. }
                if target_paths == &["child-1"]
                    && prompt.as_deref() == Some("look")
                    && states == &[AgentStateSummary { path: "child-1".into(), status: "pending_init".into() }]
        )),
        "{items:#?}"
    );
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::SubagentCall { tool: CollabTool::Wait, target_paths, states, status: ItemStatus::Completed, .. }
                if target_paths == &["/root/explorer"]
                    && states == &[AgentStateSummary { path: "/root/explorer".into(), status: "completed".into() }]
        )),
        "{items:#?}"
    );
    let plan = vec![PlanStep {
        step: "read".into(),
        status: PlanStepStatus::InProgress,
    }];
    assert!(
        has(&|item| matches!(
            item,
            ThreadItem::Plan { explanation: Some(explanation), steps, .. }
                if explanation == "why" && *steps == plan
        )),
        "{items:#?}"
    );
}

#[tokio::test]
async fn opencode_turns_ask_before_running_commands() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "opencode", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "hello").await;
    turn_events(&mut events).await;
    let config: Value = serde_json::from_str(
        &std::fs::read_to_string(setup.runner_dir.path().join("opencode-config.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(config, json!({"permission":{"bash":"ask"}}));
}

#[tokio::test]
async fn harness_threads_reject_native_compaction() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, _) = setup.thread(&alice, "claude", "non_private").await;
    let (status, body) = setup
        .post(&alice, &format!("{path}/compact"), json!({}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unsupported_runtime");
}

#[tokio::test]
async fn claude_sessions_that_never_started_are_not_resumed() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "claude", "non_private").await;
    let mut events = setup.events(id).await;

    setup.start(&alice, &path, "crash").await;
    let seen = turn_events(&mut events).await;
    assert!(matches!(completed(&seen).status, TurnStatus::Failed(_)));
    assert!(!seen
        .iter()
        .any(|event| matches!(event.body, EventBody::HarnessSession { .. })));

    setup.start(&alice, &path, "again").await;
    let turn = completed(&turn_events(&mut events).await);
    assert_eq!(turn.status, TurnStatus::Completed);
    let calls = setup.calls();
    let argv = calls
        .lines()
        .filter(|line| line.starts_with("argv "))
        .collect::<Vec<_>>();
    assert_eq!(argv.len(), 2, "{calls}");
    assert!(argv[1].contains(&format!("--session-id {id}")), "{calls}");
}

#[tokio::test]
async fn a_harness_killed_mid_turn_fails_the_turn_and_is_resumed_next() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "claude", "non_private").await;
    let mut events = setup.events(id).await;

    setup.start(&alice, &path, "killed").await;
    let seen = turn_events(&mut events).await;
    assert_eq!(
        completed(&seen).status,
        TurnStatus::Failed(chatbot_core::agent_thread::TurnError::RunnerUnavailable)
    );
    assert!(seen
        .iter()
        .any(|event| matches!(event.body, EventBody::HarnessSession { .. })));

    setup.start(&alice, &path, "again").await;
    let turn = completed(&turn_events(&mut events).await);
    assert_eq!(turn.status, TurnStatus::Completed);
    let calls = setup.calls();
    let argv = calls
        .lines()
        .filter(|line| line.starts_with("argv "))
        .collect::<Vec<_>>();
    assert_eq!(argv.len(), 2, "{calls}");
    assert!(argv[1].contains(&format!("--resume {id}")), "{calls}");
}

#[tokio::test]
async fn a_codex_app_server_killed_mid_turn_is_resumed_next() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "codex", "non_private").await;
    let mut events = setup.events(id).await;

    setup.start(&alice, &path, "killed").await;
    let seen = turn_events(&mut events).await;
    assert_eq!(
        completed(&seen).status,
        TurnStatus::Failed(chatbot_core::agent_thread::TurnError::RunnerUnavailable)
    );

    setup.start(&alice, &path, "describe").await;
    let turn = completed(&turn_events(&mut events).await);
    assert_eq!(turn.status, TurnStatus::Completed);
    let resume = setup
        .codex_calls()
        .into_iter()
        .find(|line| line["method"] == "thread/resume")
        .expect("second turn resumes the Codex thread");
    assert_eq!(resume["params"]["threadId"], "cx-thread");
}

#[tokio::test]
async fn retried_posts_with_an_idempotency_key_replay_the_first_result() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let create = json!({
        "runtime":"claude", "privacy":"non_private", "custody":"attended",
        "title":"Harness", "settings":{"model":"sonnet"}
    });
    let first = setup
        .post_with_key(&alice, "/threads", create.clone(), Some("create-thread-key-0001"))
        .await;
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.1);
    let again = setup
        .post_with_key(&alice, "/threads", create, Some("create-thread-key-0001"))
        .await;
    assert_eq!(again, first);
    let id: ThreadId = serde_json::from_value(first.1["thread"]["id"].clone()).unwrap();
    let path = format!("/threads/{id}");
    let mut events = setup.events(id).await;

    let turn = json!({"input":[{"type":"text","text":"slow"}]});
    let started = setup
        .post_with_key(&alice, &format!("{path}/turns"), turn.clone(), Some("start-turn-key-00001"))
        .await;
    assert_eq!(started.0, StatusCode::ACCEPTED, "{}", started.1);
    let retried = setup
        .post_with_key(&alice, &format!("{path}/turns"), turn, Some("start-turn-key-00001"))
        .await;
    assert_eq!(retried, started);
    let (status, body) = setup
        .post_with_key(
            &alice,
            &format!("{path}/turns"),
            json!({"input":[{"type":"text","text":"other"}]}),
            Some("start-turn-key-00001"),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "operation_id_reused");

    let turn_id = started.1["turn_id"].as_str().unwrap();
    timeout(Duration::from_secs(10), async {
        while !setup.calls().contains("cwd ") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("harness never started");
    let (status, body) = setup
        .post(&alice, &format!("{path}/turns/{turn_id}/interrupt"), Value::Null)
        .await;
    assert!(status.is_success(), "{body}");
    turn_events(&mut events).await;
    let calls = setup.calls();
    assert_eq!(
        calls.lines().filter(|line| line.starts_with("argv ")).count(),
        1,
        "{calls}"
    );
}

#[tokio::test]
async fn claude_permission_prompts_wait_for_the_user_decision() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "claude", "non_private").await;
    let mut events = setup.events(id).await;
    setup.start(&alice, &path, "needs permission").await;

    let args_path = setup.runner_dir.path().join("claude-args");
    let args = timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(args) = std::fs::read_to_string(&args_path) {
                return args;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("claude started");
    let args = args.lines().collect::<Vec<_>>();
    let flag = |name: &str| args[args.iter().position(|arg| *arg == name).unwrap() + 1];
    assert_eq!(flag("--permission-prompt-tool"), "mcp__chatbot__approve");
    let config: Value = serde_json::from_str(flag("--mcp-config")).unwrap();
    let server = config["mcpServers"]["chatbot"].clone();

    // Plays Claude's side of the permission prompt tool.
    let call = |tool: &str, input: Value| {
        let request = reqwest::Client::new()
            .post(server["url"].as_str().unwrap())
            .header("Authorization", server["headers"]["Authorization"].as_str().unwrap())
            .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"approve","arguments":{"tool_name":tool,"input":input}}}))
            .send();
        tokio::spawn(async move {
            let response: Value = request.await.unwrap().json().await.unwrap();
            serde_json::from_str::<Value>(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap()
        })
    };
    let bash = call("Bash", json!({"command":"cargo test","description":"Run tests"}));
    let request = next_request(&mut events).await;
    match &request.kind {
        ApprovalKind::Exec { argv, reason, .. } => {
            assert_eq!(argv, &vec!["cargo test".to_owned()]);
            assert_eq!(reason.as_deref(), Some("Run tests"));
        }
        other => panic!("expected exec approval, got {other:?}"),
    }
    let (status, body) = setup
        .post(&alice, &format!("{path}/approvals/{}", request.id), json!({"decision":"approved"}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        timeout(Duration::from_secs(15), bash).await.unwrap().unwrap(),
        json!({"behavior":"allow","updatedInput":{"command":"cargo test","description":"Run tests"}})
    );

    let fetch = call("mcp__docs__fetch", json!({"url":"https://example.com"}));
    let request = next_request(&mut events).await;
    assert_eq!(
        request.kind,
        ApprovalKind::McpTool {
            server: "docs".into(),
            tool: "fetch".into(),
            args: json!({"url":"https://example.com"}),
        }
    );
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/approvals/{}", request.id),
            json!({"decision":{"denied":{"reason":null}}}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        timeout(Duration::from_secs(15), fetch).await.unwrap().unwrap()["behavior"],
        "deny"
    );

    std::fs::write(setup.runner_dir.path().join("release"), "").unwrap();
    assert_eq!(completed(&turn_events(&mut events).await).status, TurnStatus::Completed);
}

async fn next_request(
    events: &mut broadcast::Receiver<Arc<ThreadEvent>>,
) -> chatbot_core::agent_thread::ApprovalRequest {
    timeout(Duration::from_secs(15), async {
        loop {
            if let EventBody::ApprovalRequested { request } = &events.recv().await.unwrap().body {
                return request.clone();
            }
        }
    })
    .await
    .expect("approval was requested")
}
