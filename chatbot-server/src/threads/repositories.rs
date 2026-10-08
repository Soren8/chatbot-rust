//! GitHub repositories attached to a thread: clone into the thread workspace,
//! push the thread's branch and open a pull request. Tokens are minted per
//! operation and never stored.

use std::sync::Arc;

use agent_runner_client::ClientError;
use agent_runner_protocol::GitOpKind;
use axum::{
    body::Body,
    http::{Request, Response, StatusCode},
    Json,
};
use chatbot_agent::{
    approval::ApprovalGate,
    model::{ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    requests::ApprovalBroker,
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult},
};
use chatbot_core::{
    agent_log::{LogError, ThreadId, ThreadIndex},
    agent_thread::{ApprovalKind, EventBody, EventOrigin, ThreadRepository},
    config::PrivacyLevel,
    github::{checked_response, mint_installation_token, GitPermission, GithubError},
    github_connections::GithubCredential,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::{
    hub::{LoadedThread, ThreadHub},
    routes::{
        authorized, context as read_context, hub, json_response, map_log, mutation_context, parse, short_id, thread_dir,
        worktree_dir,
    },
};
use crate::{
    github_connections::map_connection,
    http_error::{api_error, api_error_json, HttpError},
    runners::RunnerRegistry,
    services::AppServices,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachInput {
    connection_id: uuid::Uuid,
    owner: String,
    name: String,
    branch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustInput {
    trusted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PushInput {
    #[serde(default)]
    force: bool,
    remote_branch: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PullRequestInput {
    title: String,
    body: Option<String>,
    base: Option<String>,
    #[serde(default)]
    draft: bool,
}

/// Request state shared by the three routes.
struct Context {
    services: AppServices,
    hub: Arc<ThreadHub>,
    user: String,
    key: chatbot_core::enc_key::EncryptionKey,
    id: ThreadId,
    index: ThreadIndex,
    loaded: Arc<LoadedThread>,
    registry: Arc<RunnerRegistry>,
    workspace_id: Option<uuid::Uuid>,
    repository: Option<ThreadRepository>,
}

async fn context(parts: &axum::http::request::Parts) -> Result<Context, HttpError> {
    let services = AppServices::from_extensions(&parts.extensions);
    let data = if parts.method == axum::http::Method::GET {
        read_context(
            &services,
            &parts.headers,
            crate::request_context::extract_cookie(&parts.headers).as_deref(),
        )?
    } else {
        mutation_context(&services, &parts.headers)?
    };
    let verified = authorized(&services, &data)?;
    crate::github_connections::authorized(&services, &data)?;
    let id = parts
        .uri
        .path()
        .strip_prefix("/threads/")
        .and_then(|rest| rest.split('/').next())
        .and_then(|raw| serde_json::from_value(json!(raw)).ok())
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "thread_not_found"))?;
    context_for(
        services,
        verified.username().to_owned(),
        verified.key().clone(),
        id,
    )
    .await
}

/// The repository context of an authorized user's thread.
async fn context_for(
    services: AppServices,
    user: String,
    key: chatbot_core::enc_key::EncryptionKey,
    id: ThreadId,
) -> Result<Context, HttpError> {
    let hub = hub(&services)?;
    let loaded = hub.load(&user, id, &key).await.map_err(map_log)?;
    let index = {
        let log = hub.log();
        let user = user.clone();
        tokio::task::spawn_blocking(move || log.get_thread(&user, id)?.ok_or(LogError::NotFound))
            .await
            .map_err(|_| storage_error())?
            .map_err(map_log)?
    };
    let registry = services
        .runner_registry()
        .cloned()
        .filter(|registry| registry.allows(&user))
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_runner_unavailable"))?;
    let repository = {
        let log = hub.log();
        let loaded = loaded.clone();
        tokio::task::spawn_blocking(move || {
            let mut repository = None;
            let mut workspace_id = None;
            for record in log.read(&loaded.owner, loaded.id, &loaded.run_key, 0, usize::MAX)? {
                let event = chatbot_core::agent_thread::decode(loaded.id, &record)
                    .map_err(|_| LogError::Corrupt)?;
                match event.body {
                    EventBody::WorkspaceAttached { workspace_id: next } => workspace_id = Some(next),
                    EventBody::RepositoryAttached { repository: next } => repository = Some(next),
                    _ => {}
                }
            }
            Ok((workspace_id, repository))
        })
        .await
        .map_err(|_| storage_error())?
        .map_err(map_log)?
    };
    Ok(Context {
        services,
        hub,
        user,
        key,
        id,
        index,
        loaded,
        registry,
        workspace_id: repository.0,
        repository: repository.1,
    })
}

impl Context {
    /// The repository recorded on the thread, if any.
    async fn repository(&self) -> Result<Option<ThreadRepository>, HttpError> {
        Ok(self.repository.clone())
    }

    fn workspace(&self) -> std::path::PathBuf {
        thread_dir(
            &self.registry,
            &self.user,
            self.id,
            self.workspace_id,
            self.repository.as_ref(),
        )
    }

    async fn attached(&self) -> Result<ThreadRepository, HttpError> {
        self.repository()
            .await?
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "repository_not_attached"))
    }

    /// A token scoped to one repository and the permission the operation needs.
    async fn token(
        &self,
        connection_id: uuid::Uuid,
        name: &str,
        permission: GitPermission,
    ) -> Result<Zeroizing<String>, HttpError> {
        let connections = self
            .services
            .github_connections()
            .cloned()
            .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "github_connections_forbidden"))?;
        let (_, credential) = connections
            .credential(&self.user, &self.key, connection_id)
            .map_err(map_connection)?;
        let installation = match credential {
            GithubCredential::Token(token) => return Ok(token),
            GithubCredential::Installation(installation) => installation,
        };
        let app = self
            .services
            .github_app()
            .cloned()
            .ok_or_else(|| api_error(StatusCode::CONFLICT, "github_app_not_configured"))?;
        let http = self.services.github_http();
        let api_base = self.services.github_api_base().to_owned();
        let repositories = vec![name.to_owned()];
        tokio::task::spawn_blocking(move || {
            mint_installation_token(
                http.as_ref(),
                &api_base,
                &app,
                installation,
                &repositories,
                permission,
                now_secs(),
            )
        })
        .await
        .map_err(|_| github_unavailable())?
        .map(|minted| minted.token)
        .map_err(map_github)
    }

    async fn github(
        &self,
        method: &'static str,
        path: String,
        token: Zeroizing<String>,
        body: Option<Value>,
    ) -> Result<Value, HttpError> {
        let http = self.services.github_http();
        let url = format!(
            "{}{path}",
            self.services.github_api_base().trim_end_matches('/')
        );
        tokio::task::spawn_blocking(move || {
            let (status, value) = http.request(method, &url, &token, body.as_ref())?;
            checked_response(status, value)
        })
        .await
        .map_err(|_| github_unavailable())?
        .map_err(map_github)
    }

    async fn git(&self, op: GitOpKind, token: &str) -> Result<(), HttpError> {
        let client = self
            .registry
            .client()
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
        client.git_op(op, token).await.map_err(map_runner)
    }

    async fn emit(&self, body: EventBody) -> Result<(), HttpError> {
        self.loaded
            .emit(self.hub.log(), None, EventOrigin::Control, body, now_ms())
            .await
            .map(|_| ())
            .map_err(map_log)
    }

    /// Pushing to a public repository publishes thread content.
    fn check_publication(&self, repository: &ThreadRepository) -> Result<(), HttpError> {
        if !repository.private && self.index.privacy == PrivacyLevel::Private {
            return Err(api_error(StatusCode::FORBIDDEN, "privacy_denied"));
        }
        Ok(())
    }
}

/// `POST /threads/{id}/repository`: clones a GitHub repository into the
/// thread workspace, which becomes the working directory of harness turns.
pub async fn attach(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let context = context(&parts).await?;
    let input: AttachInput = parse(body).await?;
    if !valid_segment(&input.owner) || !valid_segment(&input.name) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_repository"));
    }
    if context.repository().await?.is_some() {
        return Err(api_error(
            StatusCode::CONFLICT,
            "repository_already_attached",
        ));
    }
    let workspace = context.workspace();
    let shared_repo = context.workspace_id.map(|workspace_id| {
        context
            .registry
            .workspace_dir(&context.user, workspace_id)
            .join("repos")
            .join(format!("{}__{}", input.owner, input.name))
    });
    if shared_repo.is_none()
        && std::fs::read_dir(&workspace).is_ok_and(|mut entries| entries.next().is_some())
    {
        return Err(api_error(StatusCode::CONFLICT, "workspace_not_empty"));
    }
    let repo_target = shared_repo.as_ref().unwrap_or(&workspace);
    if let Some(parent) = repo_target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
    }
    let token = context
        .token(input.connection_id, &input.name, GitPermission::Read)
        .await?;
    let remote = context
        .github(
            "GET",
            format!("/repos/{}/{}", input.owner, input.name),
            token.clone(),
            None,
        )
        .await?;
    let default_branch = remote
        .get("default_branch")
        .and_then(Value::as_str)
        .ok_or_else(github_unavailable)?;
    let base_branch = input.branch.unwrap_or_else(|| default_branch.to_owned());
    let repo_target = repo_target.to_path_buf();
    let remote_url = format!(
        "{}/{}/{}.git",
        context.services.github_git_base().trim_end_matches('/'),
        input.owner,
        input.name
    );
    let token_string = token.as_str();
    if let (Some(shared_repo), Some(workspace_id)) = (&shared_repo, context.workspace_id) {
        if repo_target.exists() {
            context
                .git(
                    GitOpKind::Fetch {
                        repo: repo_target.to_string_lossy().into_owned(),
                    },
                    token_string,
                )
                .await?;
        } else {
            context
                .git(
                    GitOpKind::Clone {
                        url: remote_url,
                        dest: repo_target.to_string_lossy().into_owned(),
                        branch: Some(base_branch.clone()),
                        filter: "blob:none".into(),
                    },
                    token_string,
                )
                .await?;
        }
        let worktree = worktree_dir(
            &context.registry,
            &context.user,
            context.id,
            workspace_id,
            &input.owner,
            &input.name,
        );
        if let Some(parent) = worktree.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
        }
        context
            .git(
                GitOpKind::Worktree {
                    repo: shared_repo.to_string_lossy().into_owned(),
                    dest: worktree.to_string_lossy().into_owned(),
                    branch: format!("agent/{}", short_id(context.id)),
                    base: format!("origin/{base_branch}"),
                },
                "",
            )
            .await?;
    } else {
        context
            .git(
                GitOpKind::Clone {
                    url: remote_url,
                    dest: repo_target.to_string_lossy().into_owned(),
                    branch: Some(base_branch.clone()),
                    filter: "blob:none".into(),
                },
                token_string,
            )
            .await?;
    }
    let repository = ThreadRepository {
        connection_id: input.connection_id,
        owner: input.owner,
        name: input.name,
        base_branch,
        branch: format!("agent/{}", short_id(context.id)),
        private: remote
            .get("private")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        trusted: false,
    };
    context
        .emit(EventBody::RepositoryAttached {
            repository: repository.clone(),
        })
        .await?;
    json_response(StatusCode::CREATED, json!({"repository":repository}))
}

/// `POST /threads/{id}/repository/trust`: marks the attached repository
/// trusted or untrusted (agent-loop.md §11.3).
pub async fn trust(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let context = context(&parts).await?;
    let input: TrustInput = parse(body).await?;
    let mut repository = context.attached().await?;
    if repository.trusted != input.trusted {
        repository.trusted = input.trusted;
        context
            .emit(EventBody::RepositoryAttached {
                repository: repository.clone(),
            })
            .await?;
    }
    json_response(StatusCode::OK, json!({"repository":repository}))
}

/// `GET /threads/{id}/repository`: the attached repository and the
/// workspace's git status against the base branch.
pub async fn status(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, _) = request.into_parts();
    let context = context(&parts).await?;
    let Some(repository) = context.repository().await? else {
        return json_response(StatusCode::OK, json!({"repository":null,"status":null}));
    };
    let client = context
        .registry
        .client()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
    let workspace = context.workspace();
    let (branch, ahead, behind, changed) = client
        .git_status(
            workspace.to_string_lossy(),
            Some(format!("origin/{}", repository.base_branch)),
        )
        .await
        .map_err(map_runner)?;
    json_response(
        StatusCode::OK,
        json!({
            "repository": repository,
            "status": {"branch":branch,"ahead":ahead,"behind":behind,"changed":changed},
        }),
    )
}

/// `POST /threads/{id}/push`: pushes the workspace HEAD to the thread's
/// branch.
pub async fn push(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let context = context(&parts).await?;
    let input: PushInput = parse(body).await?;
    let branch = context.push(input.force, input.remote_branch).await?;
    json_response(StatusCode::OK, json!({"branch":branch}))
}

/// `POST /threads/{id}/pull_request`: opens a pull request from the thread's
/// branch, which must already be pushed.
pub async fn pull_request(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let context = context(&parts).await?;
    let input: PullRequestInput = parse(body).await?;
    let (number, url) = context.open_pull_request(input).await?;
    json_response(StatusCode::CREATED, json!({"number":number,"url":url}))
}

impl Context {
    /// Pushes the workspace HEAD to the thread's branch.
    async fn push(&self, force: bool, remote_branch: Option<String>) -> Result<String, HttpError> {
        let repository = self.attached().await?;
        self.check_publication(&repository)?;
        let branch = remote_branch.unwrap_or_else(|| repository.branch.clone());
        if !valid_branch_name(&branch) {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid remote branch name"));
        }
        let token = self
            .token(
                repository.connection_id,
                &repository.name,
                GitPermission::Write,
            )
            .await?;
        let remote = self
            .github(
                "GET",
                format!("/repos/{}/{}", repository.owner, repository.name),
                token.clone(),
                None,
            )
            .await?;
        let default_branch = remote
            .get("default_branch")
            .and_then(Value::as_str)
            .ok_or_else(github_unavailable)?;
        if branch == default_branch {
            return Err(api_error(
                StatusCode::FORBIDDEN,
                "pushing to the default branch is not allowed; open a pull request instead",
            ));
        }
        let workspace = self.workspace();
        self.git(
            GitOpKind::Push {
                worktree: workspace.to_string_lossy().into_owned(),
                remote_branch: branch.clone(),
                force,
            },
            &token,
        )
        .await?;
        Ok(branch)
    }

    /// Opens a pull request from the thread's branch.
    async fn open_pull_request(
        &self,
        input: PullRequestInput,
    ) -> Result<(u64, String), HttpError> {
        if input.title.trim().is_empty() {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid_thread_input"));
        }
        let repository = self.attached().await?;
        self.check_publication(&repository)?;
        let token = self
            .token(
                repository.connection_id,
                &repository.name,
                GitPermission::PullRequest,
            )
            .await?;
        let base = input.base.unwrap_or_else(|| repository.base_branch.clone());
        let created = self
            .github(
                "POST",
                format!("/repos/{}/{}/pulls", repository.owner, repository.name),
                token,
                Some(json!({
                    "title": input.title,
                    "body": input.body.unwrap_or_default(),
                    "head": repository.branch,
                    "base": base,
                    "draft": input.draft,
                })),
            )
            .await?;
        let number = created
            .get("number")
            .and_then(Value::as_u64)
            .ok_or_else(github_unavailable)?;
        let url = created
            .get("html_url")
            .and_then(Value::as_str)
            .ok_or_else(github_unavailable)?
            .to_owned();
        self.emit(EventBody::PullRequestCreated {
            number,
            url: url.clone(),
            head: repository.branch,
            base,
        })
        .await?;
        Ok((number, url))
    }
}

fn valid_branch_name(branch: &str) -> bool {
    !branch.is_empty()
        && branch != "@"
        && !branch.starts_with('-')
        && !branch.ends_with('/')
        && !branch.ends_with('.')
        && !branch.contains(".lock")
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("@{")
        && !branch.bytes().any(|byte| {
            byte <= b' '
                || byte == 0x7f
                || matches!(byte, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        })
        && branch.split('/').all(|part| {
            !part.is_empty() && !part.starts_with('.') && !part.ends_with('.') && !part.ends_with(".lock")
        })
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 100
        && !segment.starts_with('.')
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn map_github(err: GithubError) -> HttpError {
    match err {
        GithubError::Unauthorized => api_error(StatusCode::FORBIDDEN, "github_unauthorized"),
        GithubError::NotFound => api_error(StatusCode::NOT_FOUND, "repository_not_found"),
        GithubError::InvalidRepository(_) => {
            api_error(StatusCode::BAD_REQUEST, "invalid_repository")
        }
        GithubError::Rejected(message) => api_error_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"github_rejected","message":message}),
        ),
        GithubError::Key(_)
        | GithubError::Http(_)
        | GithubError::Transport(_)
        | GithubError::Malformed => github_unavailable(),
    }
}

fn map_runner(err: ClientError) -> HttpError {
    match err {
        ClientError::Runner { message, .. } => api_error_json(
            StatusCode::BAD_GATEWAY,
            json!({"error":"git_failed","message":message}),
        ),
        _ => api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"),
    }
}

fn github_unavailable() -> HttpError {
    api_error(StatusCode::BAD_GATEWAY, "github_unavailable")
}

fn storage_error() -> HttpError {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "thread_storage_unavailable",
    )
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// What the `git_push` and `create_pull_request` tools need to act for the
/// thread's owner (workspaces-git.md §4.4).
#[derive(Clone)]
pub struct GitAccess {
    pub services: AppServices,
    pub user: String,
    pub key: chatbot_core::enc_key::EncryptionKey,
}

/// `git_push` and `create_pull_request`, each behind an approval.
pub fn git_tools(
    access: GitAccess,
    thread_id: ThreadId,
    cwd: String,
    sandbox: &'static str,
    broker: Arc<dyn ApprovalBroker>,
) -> Vec<Arc<dyn ToolHandler>> {
    [GitTool::Push, GitTool::PullRequest]
        .into_iter()
        .map(|kind| {
            let tool = Arc::new(GitToolHandler {
                kind,
                access: access.clone(),
                thread_id,
            });
            let default_branch = format!("agent/{}", short_id(thread_id));
            Arc::new(ApprovalGate::new(
                tool,
                broker.clone(),
                GIT_APPROVAL_TIMEOUT,
                move |call| {
                    let mut args = tool_arguments(call);
                    if matches!(kind, GitTool::Push) {
                        let args = args.as_object_mut().expect("tool arguments are an object");
                        args.entry("remote_branch")
                            .or_insert_with(|| json!(default_branch));
                    }
                    ApprovalKind::McpTool {
                        server: "github".into(),
                        tool: kind.name().into(),
                        args,
                    }
                },
                thread_id,
                sandbox,
                cwd.clone(),
            )) as Arc<dyn ToolHandler>
        })
        .collect()
}

const GIT_APPROVAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30 * 60);

#[derive(Clone, Copy)]
enum GitTool {
    Push,
    PullRequest,
}

impl GitTool {
    fn name(self) -> &'static str {
        match self {
            Self::Push => "git_push",
            Self::PullRequest => "create_pull_request",
        }
    }
}

struct GitToolHandler {
    kind: GitTool,
    access: GitAccess,
    thread_id: ThreadId,
}

impl ToolHandler for GitToolHandler {
    fn spec(&self) -> ToolSpec {
        let (description, parameters) = match self.kind {
            GitTool::Push => (
                "Push the workspace HEAD to the requested branch on GitHub; the repository's default branch is not allowed",
                json!({"type":"object","properties":{"remote_branch":{"type":"string","description":"Remote branch to push to; defaults to the thread's branch"},"force":{"type":"boolean"}},"additionalProperties":false}),
            ),
            GitTool::PullRequest => (
                "Open a GitHub pull request from the thread's branch",
                json!({"type":"object","required":["title"],"properties":{"title":{"type":"string"},"body":{"type":"string"},"base":{"type":"string"},"draft":{"type":"boolean"}},"additionalProperties":false}),
            ),
        };
        ToolSpec::Function {
            name: self.kind.name().into(),
            description: Some(description.into()),
            parameters,
            strict: false,
        }
    }

    fn parallel_safe(&self) -> bool {
        false
    }

    fn handle(
        &self,
        call: ToolInvocation,
        _sink: Arc<dyn EventSink>,
        _cancel: CancellationToken,
    ) -> ToolFuture {
        let kind = self.kind;
        let access = self.access.clone();
        let id = self.thread_id;
        Box::pin(async move {
            let arguments = tool_arguments(&call);
            let result = async {
                let context = context_for(access.services, access.user, access.key, id).await?;
                match kind {
                    GitTool::Push => {
                        let input: PushInput = serde_json::from_value(arguments)
                            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_thread_input"))?;
                        let branch = context.push(input.force, input.remote_branch).await?;
                        Ok(format!("pushed to {branch}"))
                    }
                    GitTool::PullRequest => {
                        let input: PullRequestInput = serde_json::from_value(arguments)
                            .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_thread_input"))?;
                        let (number, url) = context.open_pull_request(input).await?;
                        Ok(format!("opened pull request #{number}: {url}"))
                    }
                }
            }
            .await;
            match result {
                Ok(text) => ToolResult {
                    output: ToolOutputPayload::Text(text),
                    success: true,
                },
                Err((_, Json(error))) => ToolResult {
                    output: ToolOutputPayload::Text(format!("{} failed: {error}", kind.name())),
                    success: false,
                },
            }
        })
    }
}

fn tool_arguments(call: &ToolInvocation) -> Value {
    match &call.payload {
        ToolPayload::Function { arguments } if arguments.trim().is_empty() => json!({}),
        ToolPayload::Function { arguments } => serde_json::from_str(arguments).unwrap_or(Value::Null),
        ToolPayload::Custom { input } => json!({"input": input}),
    }
}
