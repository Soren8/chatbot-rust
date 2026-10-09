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
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
    workspaces::WorkspaceService,
};
use chatbot_server::{
    build_router_with_services, identity::RequestIdentity, resolve_static_root,
    runners::{ConnectFuture, RunnerConnector, RunnerRegistry},
    services::AppServices,
};
use serde_json::{json, Value};
use tokio::io::duplex;
use tower::ServiceExt;

mod common;

const ALICE: &str = "mcp_alice";
const BOB: &str = "mcp_bob";
const KEY_A: &str = "test-fernet-key-mcp-alice";
const KEY_B: &str = "test-fernet-key-mcp-bob";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(|e| e.into_inner())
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

#[derive(Clone)]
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
}

impl Setup {
    fn new() -> Self {
        std::env::set_var("SECRET_KEY", "agent-mcp-server-integration-test-secret");
        let config = format!(
            "\nllms:\n  - provider_name: default\n    type: openai\n    model_name: gpt-test\n    base_url: https://api.openai.com/v1\n    api_key: \"${{OPENAI_API_KEY}}\"\nexternal_connections:\n  enabled: true\n  allowed_users: [{ALICE}, {BOB}]\n  allow_public_https: true\n  targets: []\n"
        );
        let workspace = common::TestWorkspace::with_config(&config);
        let accounts = AccountService::with_root_and_secret(
            workspace.path().join("accounts"),
            "agent-mcp-server-verifier-secret",
        );
        let users = accounts.users().unwrap();
        for (user, key) in [(ALICE, KEY_A), (BOB, KEY_B)] {
            users.ensure_key_verifier(user, key.as_bytes()).unwrap();
        }
        let identity = Arc::new(HttpSessionStore::new(3600));
        let chat = ChatService::with_storage_and_accounts(
            Arc::new(ChatSessionStore::new(3600, "You are helpful".into())),
            workspace.path().to_path_buf(),
            accounts.clone(),
        );
        let runner_dir = tempfile::tempdir().unwrap();
        let services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts.clone())
        .with_workspace_service(WorkspaceService::open(workspace.path(), accounts).unwrap())
        .with_runner_registry(Arc::new(RunnerRegistry::new(
            Arc::new(DuplexConnector),
            runner_dir.path().join("workspaces"),
            vec![ALICE.to_owned(), BOB.to_owned()],
        )));
        Self {
            _workspace: workspace,
            runner_dir,
            app: build_router_with_services(resolve_static_root(), services),
            identity,
        }
    }

    fn actor(&self, user: &str, key: &str) -> Actor {
        let login = self.identity.finalize_login(None, user, true).unwrap();
        Actor {
            cookie: common::extract_cookie(&login.set_cookie),
            csrf: login.csrf_token,
            key: key.into(),
        }
    }

    async fn request(
        &self,
        actor: &Actor,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &actor.cookie)
            .header("X-Enc-Key", &actor.key)
            .header("X-CSRF-Token", &actor.csrf);
        if body.is_some() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        let response = self
            .app
            .clone()
            .oneshot(builder.body(Body::from(body.map_or_else(String::new, |v| v.to_string()))).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (status, if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() })
    }

    async fn workspace(&self, actor: &Actor) -> String {
        let (status, response) = self.request(
            actor,
            Method::POST,
            "/workspaces",
            Some(json!({"name":"MCP Workspace","privacy":"private"})),
        ).await;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        let id = response["workspace"]["id"].as_str().unwrap();
        let scratch = self.runner_dir.path().join("workspaces").join(ALICE).join("workspaces").join(id).join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::write(scratch.join("hello.txt"), "hello from workspace").unwrap();
        format!("/workspaces/{id}/mcp")
    }

    async fn mcp(&self, actor: &Actor, path: &str, body: Value) -> (StatusCode, Value) {
        self.request(actor, Method::POST, path, Some(body)).await
    }
}

#[tokio::test]
async fn workspace_mcp_initializes_lists_and_reads_only_workspace_tools() {
    let _guard = serial();
    let setup = Setup::new();
    let actor = setup.actor(ALICE, KEY_A);
    let path = setup.workspace(&actor).await;

    let (status, initialized) = setup.mcp(&actor, &path, json!({
        "jsonrpc":"2.0", "id":1, "method":"initialize",
        "params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}
    })).await;
    assert_eq!(status, StatusCode::OK, "{initialized}");
    assert_eq!(initialized["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(initialized["result"]["capabilities"]["tools"].is_object(), true);

    let (status, listed) = setup.mcp(&actor, &path, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let names: Vec<_> = listed["result"]["tools"].as_array().unwrap().iter().filter_map(|tool| tool["name"].as_str()).collect();
    assert!(names.contains(&"read_file"));
    assert!(names.contains(&"list_dir"));
    assert!(names.contains(&"grep_files"));
    assert!(names.contains(&"exec_command"));
    assert!(!names.contains(&"apply_patch"));
    assert!(!names.contains(&"write_stdin"));

    let (status, read) = setup.mcp(&actor, &path, json!({
        "jsonrpc":"2.0","id":3,"method":"tools/call",
        "params":{"name":"read_file","arguments":{"path":"hello.txt"}}
    })).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert!(read["result"]["content"][0]["text"].as_str().unwrap().contains("hello from workspace"));
}

#[tokio::test]
async fn workspace_mcp_refuses_policy_prompts_and_hides_other_users_workspaces() {
    let _guard = serial();
    let setup = Setup::new();
    let alice = setup.actor(ALICE, KEY_A);
    let bob = setup.actor(BOB, KEY_B);
    let path = setup.workspace(&alice).await;

    let (status, refused) = setup.mcp(&alice, &path, json!({
        "jsonrpc":"2.0","id":4,"method":"tools/call",
        "params":{"name":"exec_command","arguments":{"cmd":"touch forbidden.txt"}}
    })).await;
    assert_eq!(status, StatusCode::OK, "{refused}");
    assert_eq!(refused["result"]["isError"], true);
    assert!(!setup.runner_dir.path().join("workspaces").join(ALICE).join("workspaces").join(path.trim_start_matches("/workspaces/").trim_end_matches("/mcp")).join("scratch/forbidden.txt").exists());

    assert_eq!(setup.mcp(&bob, &path, json!({"jsonrpc":"2.0","id":5,"method":"ping"})).await.0, StatusCode::NOT_FOUND);
}
