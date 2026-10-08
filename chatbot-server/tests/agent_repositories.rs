use std::{
    path::Path,
    process::Command,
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
    agent_log::{AgentLog, ThreadId},
    agent_thread::{EventBody, ThreadEvent},
    enc_key::EncryptionKey,
    github::{GithubError, GithubHttp},
    github_connections::GithubConnectionService,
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
    threads::hub::ThreadHub,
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

const ALICE: &str = "repo_alice";
const KEY_A: &str = "test-fernet-key-repo-alice";
const TOKEN: &str = "ghp-repo-token";

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

struct DuplexConnector;

impl RunnerConnector for DuplexConnector {
    fn connect(&self) -> ConnectFuture {
        Box::pin(async move {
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
                    request_timeout: Duration::from_secs(10),
                    heartbeat_timeout: Duration::from_secs(2),
                    git_timeout: Duration::from_secs(10),
                },
            )
            .await
            .map(|(client, _)| client)
        })
    }
}

/// Answers `GET /repos/{owner}/{name}` (`octo/public` is public) and
/// `POST /repos/{owner}/{name}/pulls`, recording every request.
#[derive(Default)]
struct FakeGithub {
    requests: Mutex<Vec<(String, String, String, Value)>>,
}

impl GithubHttp for FakeGithub {
    fn request(
        &self,
        method: &str,
        url: &str,
        bearer: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value), GithubError> {
        self.requests.lock().unwrap().push((
            method.into(),
            url.into(),
            bearer.into(),
            body.cloned().unwrap_or(Value::Null),
        ));
        let path = url.strip_prefix("https://github.test/api").unwrap();
        Ok(match (method, path) {
            ("GET", "/repos/octo/repo") => (200, json!({"default_branch":"main","private":true})),
            ("GET", "/repos/octo/public") => {
                (200, json!({"default_branch":"main","private":false}))
            }
            ("POST", "/repos/octo/repo/pulls") => (
                201,
                json!({"number":7,"html_url":"https://github.com/octo/repo/pull/7"}),
            ),
            _ => (404, json!({"message":"Not Found"})),
        })
    }
}

struct Actor {
    cookie: String,
    csrf: String,
}

struct Setup {
    _workspace: common::TestWorkspace,
    dir: tempfile::TempDir,
    app: Router,
    identity: Arc<HttpSessionStore>,
    hub: Arc<ThreadHub>,
    github: Arc<FakeGithub>,
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args(args)
        .current_dir(cwd)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// A bare `octo/<name>.git` remote with one commit on `main`.
fn remote(root: &Path, name: &str) {
    let seed = root.join(format!("seed-{name}"));
    std::fs::create_dir_all(&seed).unwrap();
    git(&seed, &["init", "-q", "-b", "main"]);
    std::fs::write(seed.join("README.md"), "hello\n").unwrap();
    git(&seed, &["add", "README.md"]);
    git(&seed, &["commit", "-q", "-m", "initial"]);
    std::fs::create_dir_all(root.join("remotes/octo")).unwrap();
    git(
        root,
        &[
            "clone",
            "-q",
            "--bare",
            seed.to_str().unwrap(),
            root.join(format!("remotes/octo/{name}.git"))
                .to_str()
                .unwrap(),
        ],
    );
}

impl Setup {
    fn new(with_runner: bool) -> Self {
        Self::build(with_runner, None)
    }

    /// A runner-backed setup whose `local` provider is the model at `port`.
    fn with_model(port: u16) -> Self {
        Self::build(true, Some(port))
    }

    fn build(with_runner: bool, model_port: Option<u16>) -> Self {
        std::env::set_var("SECRET_KEY", "agent-repositories-integration-test-secret");
        std::env::set_var("AGENT_REPOSITORIES_MODEL_KEY", "test");
        let model = match model_port {
            Some(port) => format!(
                r#"  - provider_name: local
    type: openai
    model_name: gpt-test
    base_url: http://127.0.0.1:{port}/v1
    api_key: "${{AGENT_REPOSITORIES_MODEL_KEY}}"
    privacy_level: private"#
            ),
            None => r#"  - provider_name: default
    type: openai
    model_name: gpt-test
    base_url: https://api.openai.com/v1
    api_key: "${OPENAI_API_KEY}""#
                .to_owned(),
        };
        let config = format!(
            r#"
llms:
{model}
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
            "agent-repositories-verifier-secret",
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
        let connections =
            GithubConnectionService::open(workspace.path(), accounts.clone()).unwrap();
        let workspaces = WorkspaceService::open(workspace.path(), accounts.clone()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        remote(dir.path(), "repo");
        remote(dir.path(), "public");
        let github = Arc::new(FakeGithub::default());
        let mut services = AppServices::with_owned_stores(RequestIdentity::with_store_and_csrf(
            identity.clone(),
            true,
        ))
        .with_chat_service(chat)
        .with_account_service(accounts)
        .with_thread_hub(hub.clone())
        .with_github_connection_service(connections)
        .with_workspace_service(workspaces)
        .with_github_http(Some(github.clone()), "https://github.test/api".into())
        .with_github_git_base(format!("file://{}/remotes", dir.path().display()));
        if with_runner {
            services = services.with_runner_registry(Arc::new(RunnerRegistry::new(
                Arc::new(DuplexConnector),
                dir.path().join("workspaces"),
                vec![ALICE.to_owned()],
            )));
        }
        Self {
            _workspace: workspace,
            dir,
            app: build_router_with_services(resolve_static_root(), services),
            identity,
            hub,
            github,
        }
    }

    fn actor(&self) -> Actor {
        let login = self.identity.finalize_login(None, ALICE, true).unwrap();
        Actor {
            cookie: common::extract_cookie(&login.set_cookie),
            csrf: login.csrf_token,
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
                    .header("X-Enc-Key", KEY_A)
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

    async fn get(&self, actor: &Actor, path: &str) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::COOKIE, &actor.cookie)
                    .header("X-Enc-Key", KEY_A)
                    .body(Body::empty())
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

    async fn thread(&self, actor: &Actor, privacy: &str) -> (String, ThreadId) {
        self.thread_in_workspace(actor, privacy, None).await
    }

    async fn thread_in_workspace(
        &self,
        actor: &Actor,
        privacy: &str,
        workspace_id: Option<uuid::Uuid>,
    ) -> (String, ThreadId) {
        let (status, created) = self
            .post(
                actor,
                "/threads",
                json!({
                    "runtime":"claude", "privacy":privacy, "custody":"attended",
                    "title":"Repo", "settings":{"model":"sonnet"},
                    "workspace_id":workspace_id
                }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let id: ThreadId = serde_json::from_value(created["thread"]["id"].clone()).unwrap();
        (format!("/threads/{id}"), id)
    }

    async fn create_workspace(&self, actor: &Actor, privacy: &str) -> uuid::Uuid {
        let (status, created) = self
            .post(
                actor,
                "/workspaces",
                json!({"name":"Repo workspace","privacy":privacy}),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        serde_json::from_value(created["workspace"]["id"].clone()).unwrap()
    }

    async fn connection(&self, actor: &Actor, body: Value) -> String {
        let (status, record) = self.post(actor, "/github_connections", body).await;
        assert_eq!(status, StatusCode::CREATED, "{record}");
        record["id"].as_str().unwrap().to_owned()
    }

    async fn token_connection(&self, actor: &Actor) -> String {
        self.connection(
            actor,
            json!({"name":"work","kind":"token","account_login":"octo","token":TOKEN}),
        )
        .await
    }

    async fn events(&self, id: ThreadId) -> broadcast::Receiver<Arc<ThreadEvent>> {
        self.hub
            .load(ALICE, id, &EncryptionKey::from_header_value(KEY_A).unwrap())
            .await
            .unwrap()
            .events
            .subscribe()
    }

    fn workspace(&self, id: ThreadId) -> std::path::PathBuf {
        self.dir
            .path()
            .join("workspaces")
            .join(ALICE)
            .join(id.to_string())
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

fn short_id(id: ThreadId) -> String {
    id.to_string()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .rev()
        .take(8)
        .collect::<String>()
        .chars()
        .rev()
        .collect()
}

fn assert_error(result: &(StatusCode, Value), status: StatusCode, error: &str) {
    assert_eq!(result.0, status, "{}", result.1);
    assert_eq!(result.1["error"], error, "{}", result.1);
}

#[tokio::test]
async fn attach_push_and_open_a_pull_request() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "non_private").await;
    let connection = setup.token_connection(&alice).await;
    let mut events = setup.events(id).await;

    let (status, attached) = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":connection,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    let branch = attached["repository"]["branch"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(branch.starts_with("agent/"), "{attached}");
    assert_eq!(attached["repository"]["base_branch"], "main");
    assert_eq!(attached["repository"]["private"], true);
    let workspace = setup.workspace(id);
    assert_eq!(
        std::fs::read_to_string(workspace.join("README.md")).unwrap(),
        "hello\n"
    );
    match &events.recv().await.unwrap().body {
        EventBody::RepositoryAttached { repository } => {
            assert_eq!(
                (repository.owner.as_str(), repository.name.as_str()),
                ("octo", "repo")
            );
            assert_eq!(repository.branch, branch);
        }
        other => panic!("expected repository_attached, got {other:?}"),
    }

    assert_eq!(attached["repository"]["trusted"], false);
    let (status, trusted) = setup
        .post(&alice, &format!("{path}/repository/trust"), json!({"trusted":true}))
        .await;
    assert_eq!(status, StatusCode::OK, "{trusted}");
    assert_eq!(trusted["repository"]["trusted"], true);
    match &events.recv().await.unwrap().body {
        EventBody::RepositoryAttached { repository } => assert!(repository.trusted),
        other => panic!("expected repository_attached, got {other:?}"),
    }

    let again = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":connection,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_error(&again, StatusCode::CONFLICT, "repository_already_attached");

    std::fs::write(workspace.join("CHANGE.md"), "agent work\n").unwrap();
    git(&workspace, &["add", "CHANGE.md"]);
    git(&workspace, &["commit", "-q", "-m", "agent change"]);
    let head = git(&workspace, &["rev-parse", "HEAD"]);

    let (status, pushed) = setup.post(&alice, &format!("{path}/push"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    assert_eq!(pushed["branch"], branch);
    let bare = setup.dir.path().join("remotes/octo/repo.git");
    assert_eq!(
        git(&bare, &["rev-parse", &format!("refs/heads/{branch}")]),
        head
    );

    let (status, created) = setup
        .post(
            &alice,
            &format!("{path}/pull_request"),
            json!({"title":"Agent change","body":"Made by the agent","draft":true}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(
        created,
        json!({"number":7,"url":"https://github.com/octo/repo/pull/7"})
    );
    let requests = setup.github.requests.lock().unwrap().clone();
    let (_, _, bearer, body) = requests
        .iter()
        .find(|(method, url, _, _)| method == "POST" && url.ends_with("/repos/octo/repo/pulls"))
        .expect("pull request created");
    assert_eq!(bearer, TOKEN);
    assert_eq!(
        body,
        &json!({"title":"Agent change","body":"Made by the agent","head":branch,"base":"main","draft":true})
    );
    match &events.recv().await.unwrap().body {
        EventBody::PullRequestCreated {
            number, head, base, ..
        } => {
            assert_eq!(
                (*number, head.as_str(), base.as_str()),
                (7, branch.as_str(), "main")
            );
        }
        other => panic!("expected pull_request_created, got {other:?}"),
    }
}

#[tokio::test]
async fn repository_status_reports_branch_divergence_and_changes() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, id) = setup.thread(&alice, "non_private").await;
    let connection = setup.token_connection(&alice).await;

    let (status, empty) = setup.get(&alice, &format!("{path}/repository")).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty, json!({"repository":null,"status":null}));

    let (status, attached) = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":connection,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    let (status, clean) = setup.get(&alice, &format!("{path}/repository")).await;
    assert_eq!(status, StatusCode::OK, "{clean}");
    assert_eq!(clean["repository"], attached["repository"]);
    assert_eq!(
        clean["status"],
        json!({"branch":"main","ahead":0,"behind":0,"changed":0})
    );

    let workspace = setup.workspace(id);
    std::fs::write(workspace.join("CHANGE.md"), "agent work\n").unwrap();
    git(&workspace, &["add", "CHANGE.md"]);
    git(&workspace, &["commit", "-q", "-m", "agent change"]);
    std::fs::write(workspace.join("README.md"), "edited\n").unwrap();
    std::fs::write(workspace.join("NEW.md"), "new\n").unwrap();
    let (status, dirty) = setup.get(&alice, &format!("{path}/repository")).await;
    assert_eq!(status, StatusCode::OK, "{dirty}");
    assert_eq!(
        dirty["status"],
        json!({"branch":"main","ahead":1,"behind":0,"changed":2})
    );
}

#[tokio::test]
async fn workspace_threads_share_clone_and_isolate_worktrees() {
    let _guard = serial();
    let setup = Setup::new(true);
    let alice = setup.actor();
    let token = setup.token_connection(&alice).await;
    let workspace_id = setup.create_workspace(&alice, "non_private").await;

    let (status, unknown) = setup
        .post(
            &alice,
            "/threads",
            json!({
                "runtime":"claude", "privacy":"non_private", "custody":"attended",
                "title":"Unknown workspace", "settings":{"model":"sonnet"},
                "workspace_id":uuid::Uuid::new_v4()
            }),
        )
        .await;
    assert_error(& (status, unknown), StatusCode::NOT_FOUND, "workspace_not_found");

    let private_workspace = setup.create_workspace(&alice, "private").await;
    let (status, mismatch) = setup
        .post(
            &alice,
            "/threads",
            json!({
                "runtime":"claude", "privacy":"non_private", "custody":"attended",
                "title":"Privacy mismatch", "settings":{"model":"sonnet"},
                "workspace_id":private_workspace
            }),
        )
        .await;
    assert_error(&(status, mismatch), StatusCode::FORBIDDEN, "privacy_denied");

    let (path_a, id_a) = setup
        .thread_in_workspace(&alice, "non_private", Some(workspace_id))
        .await;
    let (path_b, id_b) = setup
        .thread_in_workspace(&alice, "non_private", Some(workspace_id))
        .await;
    let (status_a, attached_a) = setup
        .post(
            &alice,
            &format!("{path_a}/repository"),
            json!({"connection_id":token,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_eq!(status_a, StatusCode::CREATED, "{attached_a}");
    let (status_b, attached_b) = setup
        .post(
            &alice,
            &format!("{path_b}/repository"),
            json!({"connection_id":token,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_eq!(status_b, StatusCode::CREATED, "{attached_b}");

    let shared = setup
        .dir
        .path()
        .join("workspaces")
        .join(ALICE)
        .join("workspaces")
        .join(workspace_id.to_string())
        .join("repos/octo__repo");
    let worktree_a = setup
        .dir
        .path()
        .join("workspaces")
        .join(ALICE)
        .join("workspaces")
        .join(workspace_id.to_string())
        .join("worktrees/octo__repo")
        .join(short_id(id_a));
    let worktree_b = setup
        .dir
        .path()
        .join("workspaces")
        .join(ALICE)
        .join("workspaces")
        .join(workspace_id.to_string())
        .join("worktrees/octo__repo")
        .join(short_id(id_b));
    assert!(shared.join(".git").is_dir());
    assert!(worktree_a.join(".git").exists());
    assert!(worktree_b.join(".git").exists());
    assert_ne!(worktree_a, worktree_b);
    let branch_a = git(&worktree_a, &["branch", "--show-current"]);
    let branch_b = git(&worktree_b, &["branch", "--show-current"]);
    assert_ne!(branch_a, branch_b);
    assert_eq!(branch_a, attached_a["repository"]["branch"]);
    assert_eq!(branch_b, attached_b["repository"]["branch"]);

    std::fs::write(worktree_a.join("CHANGE.md"), "thread A\n").unwrap();
    git(&worktree_a, &["add", "CHANGE.md"]);
    git(&worktree_a, &["commit", "-q", "-m", "thread A"]);
    assert!(!worktree_b.join("CHANGE.md").exists());
    let (status, pushed) = setup.post(&alice, &format!("{path_a}/push"), json!({})).await;
    assert_eq!(status, StatusCode::OK, "{pushed}");
    assert_eq!(
        git(&shared, &["rev-parse", &format!("refs/heads/{branch_a}")]),
        git(&worktree_a, &["rev-parse", "HEAD"])
    );
    assert!(!worktree_b.join("CHANGE.md").exists());

    let (status, status_b) = setup.get(&alice, &format!("{path_b}/repository")).await;
    assert_eq!(status, StatusCode::OK, "{status_b}");
    assert_eq!(status_b["status"]["branch"], branch_b);
    assert_eq!(status_b["status"]["ahead"], 0);
    assert_eq!(status_b["status"]["changed"], 0);
}

#[tokio::test]
async fn repository_routes_check_runner_attachment_credentials_and_privacy() {
    let _guard = serial();
    let without_runner = Setup::new(false);
    let alice = without_runner.actor();
    let (path, _) = without_runner.thread(&alice, "non_private").await;
    let connection = without_runner.token_connection(&alice).await;
    let result = without_runner
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":connection,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_error(&result, StatusCode::FORBIDDEN, "agent_runner_unavailable");

    let setup = Setup::new(true);
    let alice = setup.actor();
    let (path, _) = setup.thread(&alice, "non_private").await;
    let result = setup.post(&alice, &format!("{path}/push"), json!({})).await;
    assert_error(&result, StatusCode::CONFLICT, "repository_not_attached");

    let token = setup.token_connection(&alice).await;
    let result = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":token,"owner":"../etc","name":"repo"}),
        )
        .await;
    assert_error(&result, StatusCode::BAD_REQUEST, "invalid_repository");
    let result = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":token,"owner":"octo","name":"missing"}),
        )
        .await;
    assert_error(&result, StatusCode::NOT_FOUND, "repository_not_found");

    let installation = setup
        .connection(
            &alice,
            json!({"name":"app","kind":"app","account_login":"octo","installation_id":42}),
        )
        .await;
    let result = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":installation,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_error(&result, StatusCode::CONFLICT, "github_app_not_configured");

    let (private_path, _) = setup.thread(&alice, "private").await;
    let (status, attached) = setup
        .post(
            &alice,
            &format!("{private_path}/repository"),
            json!({"connection_id":token,"owner":"octo","name":"public"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    let result = setup
        .post(&alice, &format!("{private_path}/push"), json!({}))
        .await;
    assert_error(&result, StatusCode::FORBIDDEN, "privacy_denied");
    let result = setup
        .post(
            &alice,
            &format!("{private_path}/pull_request"),
            json!({"title":"Leak"}),
        )
        .await;
    assert_error(&result, StatusCode::FORBIDDEN, "privacy_denied");
}

#[tokio::test]
async fn native_git_push_can_target_remote_branch_but_rejects_default_branch() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("git_push", json!({"remote_branch":"agent/custom"})),
        message("pushed"),
        tool_call("git_push", json!({"remote_branch":"main"})),
        message("rejected"),
    ])
    .await;
    let setup = Setup::with_model(port);
    let alice = setup.actor();
    let (status, created) = setup
        .post(
            &alice,
            "/threads",
            json!({
                "runtime":"native", "privacy":"private", "custody":"attended",
                "title":"Repo", "settings":{"model":"local"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id: ThreadId = serde_json::from_value(created["thread"]["id"].clone()).unwrap();
    let path = format!("/threads/{id}");
    let connection = setup.token_connection(&alice).await;
    let (status, attached) = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":connection,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    let workspace = setup.workspace(id);
    std::fs::write(workspace.join("CHANGE.md"), "agent work\n").unwrap();
    git(&workspace, &["add", "CHANGE.md"]);
    git(&workspace, &["commit", "-q", "-m", "agent change"]);
    let head = git(&workspace, &["rev-parse", "HEAD"]);
    let bare = setup.dir.path().join("remotes/octo/repo.git");
    let main_before = git(&bare, &["rev-parse", "refs/heads/main"]);
    let mut events = setup.events(id).await;

    for (input, expected_approval) in [
        ("publish custom branch", Some("agent/custom")),
        ("reject default branch", None),
    ] {
        let (status, body) = setup
            .post(
                &alice,
                &format!("{path}/turns"),
                json!({
                    "input":[{"type":"text","text":input}],
                    "settings":{"model":"local","permission_profile":"auto"}
                }),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let mut approvals = Vec::new();
        timeout(Duration::from_secs(30), async {
            loop {
                let event = events.recv().await.unwrap();
                match &event.body {
                    EventBody::ApprovalRequested { request } => {
                        approvals.push(serde_json::to_value(&request.kind).unwrap());
                        let (status, body) = setup
                            .post(
                                &alice,
                                &format!("{path}/approvals/{}", request.id),
                                json!({"decision":"approved"}),
                            )
                            .await;
                        assert_eq!(status, StatusCode::OK, "{body}");
                    }
                    EventBody::TurnCompleted { .. } => break,
                    _ => {}
                }
            }
        })
        .await
        .expect("turn completes");
        match expected_approval {
            Some(branch) => {
                assert_eq!(approvals.len(), 1, "{approvals:?}");
                assert_eq!(approvals[0]["args"]["remote_branch"], branch);
                assert_eq!(
                    git(&bare, &["rev-parse", "refs/heads/agent/custom"]),
                    head
                );
            }
            None => {
                assert_eq!(approvals.len(), 1, "{approvals:?}");
                assert_eq!(approvals[0]["args"]["remote_branch"], "main");
                assert_eq!(git(&bare, &["rev-parse", "refs/heads/main"]), main_before);
            }
        }
    }

    let tool_outputs: Vec<String> = requests
        .lock()
        .unwrap()
        .iter()
        .flat_map(|request| request["messages"].as_array().unwrap().iter())
        .filter(|message| message["role"] == "tool")
        .map(|message| message["content"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(tool_outputs.last().unwrap(), "git_push failed: {\"error\":\"pushing to the default branch is not allowed; open a pull request instead\"}");
    assert!(tool_outputs.iter().any(|output| output == "pushed to agent/custom"));
}

#[tokio::test]
async fn native_turns_push_and_open_pull_requests_through_approved_tools() {
    let _guard = serial();
    let (port, requests) = model_server(vec![
        tool_call("git_push", json!({})),
        tool_call(
            "create_pull_request",
            json!({"title":"Agent change","body":"Made by the agent"}),
        ),
        message("opened"),
    ])
    .await;
    let setup = Setup::with_model(port);
    let alice = setup.actor();
    let (status, created) = setup
        .post(
            &alice,
            "/threads",
            json!({
                "runtime":"native", "privacy":"private", "custody":"attended",
                "title":"Repo", "settings":{"model":"local"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id: ThreadId = serde_json::from_value(created["thread"]["id"].clone()).unwrap();
    let path = format!("/threads/{id}");
    let connection = setup.token_connection(&alice).await;
    let (status, attached) = setup
        .post(
            &alice,
            &format!("{path}/repository"),
            json!({"connection_id":connection,"owner":"octo","name":"repo"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    let branch = attached["repository"]["branch"].as_str().unwrap().to_owned();
    let workspace = setup.workspace(id);
    std::fs::write(workspace.join("CHANGE.md"), "agent work\n").unwrap();
    git(&workspace, &["add", "CHANGE.md"]);
    git(&workspace, &["commit", "-q", "-m", "agent change"]);
    let head = git(&workspace, &["rev-parse", "HEAD"]);

    let mut events = setup.events(id).await;
    let (status, body) = setup
        .post(
            &alice,
            &format!("{path}/turns"),
            json!({
                "input":[{"type":"text","text":"publish"}],
                "settings":{"model":"local","permission_profile":"auto"}
            }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let mut asked = Vec::new();
    timeout(Duration::from_secs(30), async {
        loop {
            let event = events.recv().await.unwrap();
            match &event.body {
                EventBody::ApprovalRequested { request } => {
                    asked.push(serde_json::to_value(&request.kind).unwrap());
                    let (status, body) = setup
                        .post(
                            &alice,
                            &format!("{path}/approvals/{}", request.id),
                            json!({"decision":"approved"}),
                        )
                        .await;
                    assert_eq!(status, StatusCode::OK, "{body}");
                }
                EventBody::TurnCompleted { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("turn completes");

    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(asked[0]["tool"], "git_push", "{asked:?}");
    assert_eq!(asked[1]["tool"], "create_pull_request", "{asked:?}");
    let bare = setup.dir.path().join("remotes/octo/repo.git");
    assert_eq!(
        git(&bare, &["rev-parse", &format!("refs/heads/{branch}")]),
        head
    );
    let github = setup.github.requests.lock().unwrap().clone();
    let (_, _, bearer, body) = github
        .iter()
        .find(|(method, url, _, _)| method == "POST" && url.ends_with("/repos/octo/repo/pulls"))
        .expect("pull request created");
    assert_eq!(bearer, TOKEN);
    assert_eq!(body["head"], branch);
    let outputs: Vec<String> = requests
        .lock()
        .unwrap()
        .last()
        .unwrap()["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| message["role"] == "tool")
        .map(|message| message["content"].as_str().unwrap_or_default().to_owned())
        .collect();
    assert_eq!(
        outputs,
        vec![
            format!("pushed to {branch}"),
            "opened pull request #7: https://github.com/octo/repo/pull/7".to_owned(),
        ]
    );
}
