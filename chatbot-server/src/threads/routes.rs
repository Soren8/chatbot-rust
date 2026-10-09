use axum::{
    body::{self, Body},
    http::{header, Request, Response, StatusCode, Uri},
};
use chatbot_core::{
    agent_log::{
        CustodyMode, LogError, NewThread, RuntimeKind, ThreadId, ThreadIndex, ThreadStatus,
    },
    agent_thread::{self, AmendScope, Answer, EventBody, EventOrigin, ReviewDecision, ThreadRepository, ThreadSettings, ThreadSummary},
    config::{destination_is_eligible, app_config, PrivacyLevel},
    enc_key::EncryptionKey,
    history::{SetId, SetVersion, ThreadRef},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{convert::Infallible, sync::Arc, time::Duration};
use tokio::time::{interval, MissedTickBehavior};

use crate::{
    agent_connections::authorize_agent,
    http_error::{api_error, api_error_json, HttpError},
    request_context::{extract_cookie, extract_csrf, DataRequestContext, VerifiedDataContext},
    services::AppServices,
    threads::harness::{HarnessTarget, TurnBackend},
    threads::snapshots::UndoOutcome,
};

const MAX_BODY: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    runtime: RuntimeKind,
    privacy: PrivacyLevel,
    custody: CustodyMode,
    settings: ThreadSettings,
    title: Option<String>,
    workspace_id: Option<uuid::Uuid>,
    connection_id: Option<uuid::Uuid>,
    conversation_id: Option<uuid::Uuid>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchInput {
    expected_version: u64,
    title: Option<String>,
    settings: Option<ThreadSettings>,
    status: Option<ThreadStatus>,
}

fn csrf(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
    cookie: Option<&str>,
) -> Result<(), HttpError> {
    if !services
        .identity()
        .validate_csrf_token(cookie, extract_csrf(headers))
        .map_err(|err| crate::http_error::map_session_err(err, "threads::csrf"))?
    {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "Invalid or missing CSRF token",
        ));
    }
    Ok(())
}

pub(super) fn context(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
    cookie: Option<&str>,
) -> Result<DataRequestContext, HttpError> {
    DataRequestContext::resolve(services.identity(), headers, cookie, "threads::session")
}

pub(super) fn mutation_context(
    services: &AppServices,
    headers: &axum::http::HeaderMap,
) -> Result<DataRequestContext, HttpError> {
    let cookie = extract_cookie(headers);
    csrf(services, headers, cookie.as_deref())?;
    context(services, headers, cookie.as_deref())
}

pub(super) fn authorized<'a>(
    services: &AppServices,
    data: &'a DataRequestContext,
) -> Result<VerifiedDataContext<'a>, HttpError> {
    authorize_agent(services, data, "agent_threads")
}

pub(super) async fn parse<T: for<'de> Deserialize<'de>>(body: Body) -> Result<T, HttpError> {
    let bytes = body::to_bytes(body, MAX_BODY)
        .await
        .map_err(|_| api_error(StatusCode::PAYLOAD_TOO_LARGE, "thread_body_too_large"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_thread_input"))
}

pub(crate) fn map_log(err: LogError) -> HttpError {
    match err {
        LogError::NotFound => api_error(StatusCode::NOT_FOUND, "thread_not_found"),
        LogError::KeyRejected => api_error(StatusCode::UNAUTHORIZED, "Invalid encryption key."),
        LogError::VersionConflict { current } => api_error_json(
            StatusCode::CONFLICT,
            json!({"error":"thread_version_conflict","current_version":current}),
        ),
        LogError::InvalidInput => api_error(StatusCode::BAD_REQUEST, "invalid_thread_input"),
        LogError::Storage(_) | LogError::Corrupt | LogError::Unsupported | LogError::UnsupportedSchema => {
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_storage_unavailable")
        },
    }
}

pub(super) fn hub(services: &AppServices) -> Result<Arc<crate::threads::hub::ThreadHub>, HttpError> {
    services
        .thread_hub()
        .cloned()
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_threads_forbidden"))
}

pub(super) fn json_response(status: StatusCode, value: Value) -> Result<Response<Body>, HttpError> {
    let bytes = serde_json::to_vec(&value)
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_response_failed"))?;
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_response_failed"))
}

fn summary(index: &ThreadIndex, settings: ThreadSettings) -> ThreadSummary {
    ThreadSummary {
        id: index.id,
        runtime: index.runtime,
        privacy: format!("{:?}", index.privacy).to_lowercase(),
        custody: index.custody,
        parent_thread_id: index.parent_thread_id,
        agent_path: index.agent_path.clone(),
        settings,
        status: index.status,
        created_at_ms: index.created_at_ms,
        updated_at_ms: index.updated_at_ms,
    }
}

fn view(
    log: &chatbot_core::agent_log::AgentLog,
    owner: &str,
    id: ThreadId,
    key: &EncryptionKey,
    master_key: Option<&EncryptionKey>,
) -> Result<Value, LogError> {
    let index = log.get_thread(owner, id)?.ok_or(LogError::NotFound)?;
    let run = if index.custody == CustodyMode::ServerManaged {
        log.unlock_server_managed(owner, id, master_key.ok_or(LogError::Unsupported)?)?
    } else {
        log.unlock(owner, id, key)?
    };
    let records = log.read(owner, id, &run, 0, usize::MAX)?;
    let title = log.title(owner, id, &run)?;
    let mut settings = None;
    for record in records {
        let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
        match event.body {
            EventBody::ThreadStarted { thread } => settings = Some(thread.settings),
            EventBody::ThreadSettingsChanged { settings: value } => settings = Some(value),
            _ => {}
        }
    }
    let settings = settings.unwrap_or(ThreadSettings {
        model: String::new(),
        reasoning_effort: None,
        collaboration_mode: None,
        permission_profile: None,
        model_profile: None,
    });
    Ok(json!({
        "thread": summary(&index, settings),
        "title": title,
        "version": index.version,
        "head_seq": index.head_seq,
    }))
}

async fn view_blocking(
    log: Arc<chatbot_core::agent_log::AgentLog>,
    owner: String,
    id: ThreadId,
    key: EncryptionKey,
    master_key: Option<EncryptionKey>,
) -> Result<Value, HttpError> {
    tokio::task::spawn_blocking(move || view(&log, &owner, id, &key, master_key.as_ref()))
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "thread_storage_unavailable",
            )
        })?
        .map_err(map_log)
}

pub(super) async fn thread_cwd(
    hub: &super::hub::ThreadHub,
    registry: &crate::runners::RunnerRegistry,
    owner: &str,
    id: ThreadId,
    key: &EncryptionKey,
) -> Result<std::path::PathBuf, HttpError> {
    Ok(thread_location(hub, registry, owner, id, key).await?.0)
}

/// The thread's working directory and whether it is trusted: an attached
/// repository is trusted only once the user marks it so; scratch and
/// per-thread directories are the user's own.
pub(super) async fn thread_location(
    hub: &super::hub::ThreadHub,
    registry: &crate::runners::RunnerRegistry,
    owner: &str,
    id: ThreadId,
    key: &EncryptionKey,
) -> Result<(std::path::PathBuf, bool, bool), HttpError> {
    let log = hub.log();
    let path_owner = owner.to_owned();
    let loaded = hub.load(owner, id, key).await.map_err(map_log)?;
    let run_key = loaded.run_key.clone();
    let event_owner = path_owner.clone();
    let (workspace_id, repository) = tokio::task::spawn_blocking(move || {
        let mut workspace_id = None;
        let mut repository = None;
        for record in log.read(&event_owner, id, &run_key, 0, usize::MAX)? {
            let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
            match event.body {
                EventBody::WorkspaceAttached { workspace_id: next } => workspace_id = Some(next),
                EventBody::RepositoryAttached { repository: next } => repository = Some(next),
                _ => {}
            }
        }
        Ok::<_, LogError>((workspace_id, repository))
    })
    .await
    .map_err(|err| api_error(StatusCode::INTERNAL_SERVER_ERROR, format!("thread_storage_unavailable: {err}")))?
    .map_err(map_log)?;
    let trusted = repository.as_ref().is_none_or(|repository| repository.trusted);
    Ok((
        thread_dir(registry, &path_owner, id, workspace_id, repository.as_ref()),
        trusted,
        repository.is_some(),
    ))
}

/// Per-thread working directory: the repository worktree or scratch dir of an
/// attached workspace, else the legacy per-thread workspace.
pub(super) fn thread_dir(
    registry: &crate::runners::RunnerRegistry,
    owner: &str,
    id: ThreadId,
    workspace_id: Option<uuid::Uuid>,
    repository: Option<&ThreadRepository>,
) -> std::path::PathBuf {
    match (workspace_id, repository) {
        (Some(workspace_id), Some(repository)) => {
            worktree_dir(registry, owner, id, workspace_id, &repository.owner, &repository.name)
        }
        (Some(workspace_id), None) => registry.workspace_dir(owner, workspace_id).join("scratch"),
        (None, _) => registry.workspace(owner, id),
    }
}

pub(super) fn worktree_dir(
    registry: &crate::runners::RunnerRegistry,
    owner: &str,
    id: ThreadId,
    workspace_id: uuid::Uuid,
    repo_owner: &str,
    repo_name: &str,
) -> std::path::PathBuf {
    registry
        .workspace_dir(owner, workspace_id)
        .join("worktrees")
        .join(format!("{repo_owner}__{repo_name}"))
        .join(short_id(id))
}

/// Last eight alphanumerics of the id: the random tail of a UUIDv7.
pub(super) fn short_id(id: ThreadId) -> String {
    let chars: Vec<char> = id.to_string().chars().filter(char::is_ascii_alphanumeric).collect();
    chars[chars.len().saturating_sub(8)..].iter().collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserInputAnswer {
    answers: Vec<Answer>,
}

pub async fn decide_approval(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let body: ApprovalDecisionRequest = parse(body).await?;
    let decision = ReviewDecision::try_from(body.decision)?;
    let thread_id = parse_id(&parts.uri)?;
    let request_id = parse_request_id(&parts.uri)?;
    let loaded = hub
        .load(verified.username(), thread_id, verified.key())
        .await
        .map_err(map_log)?;
    match loaded.requests.decide(request_id, decision.clone()).map_err(map_log)? {
        true => {
            if let ReviewDecision::ApprovedExecpolicyAmendment { prefix } = decision {
                if !prefix.is_empty() {
                    if let Some(rules) = services.agent_rules() {
                        let user = verified.username().to_owned();
                        let key = verified.key().clone();
                        let store = rules.clone();
                        let existing = tokio::task::spawn_blocking(move || store.get(&user, &key))
                            .await
                            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "agent_rules_storage_unavailable"))?
                            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "agent_rules_storage_unavailable"))?;
                        let justification = format!("Approved amendment: thread={thread_id}, request={request_id}, timestamp_ms={}", now_ms());
                        let rule = format!("prefix_rule(pattern={}, decision=\"allow\", justification={})", serde_json::to_string(&prefix).unwrap_or_else(|_| "[]".into()), serde_json::to_string(&justification).unwrap_or_else(|_| "\"Approved exec amendment\"".into()));
                        let updated = if existing.trim().is_empty() {
                            format!("{rule}\n")
                        } else {
                            format!("{}\n{rule}\n", existing.trim_end())
                        };
                        let store = rules.clone();
                        let user = verified.username().to_owned();
                        let key = verified.key().clone();
                        tokio::task::spawn_blocking(move || store.put(&user, &key, &updated))
                            .await
                            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "agent_rules_storage_unavailable"))?
                            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "agent_rules_storage_unavailable"))?;
                    }
                }
            }
            json_response(StatusCode::OK, json!({"accepted":true}))
        }
        false => Err(api_error_json(StatusCode::CONFLICT, json!({"error":"approval_stale"}))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDecisionRequest {
    decision: ApprovalDecision,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ApprovalDecision {
    Simple(ApprovalSimple),
    Structured(ApprovalDecisionBody),
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ApprovalSimple {
    Approved,
    ApprovedForSession,
    Abort,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDecisionBody {
    approved_amendment: Option<ExecAmendment>,
    network_amendment: Option<NetworkAmendment>,
    denied: Option<DeniedDecision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecAmendment { prefix: Vec<String> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkAmendment { host: String, scope: String }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeniedDecision {
    reason: Option<String>,
}

impl TryFrom<ApprovalDecision> for ReviewDecision {
    type Error = HttpError;

    fn try_from(value: ApprovalDecision) -> Result<Self, HttpError> {
        let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid_decision");
        match value {
            ApprovalDecision::Simple(value) => Ok(match value {
                ApprovalSimple::Approved => Self::Approved,
                ApprovalSimple::ApprovedForSession => Self::ApprovedForSession,
                ApprovalSimple::Abort => Self::Abort,
            }),
            ApprovalDecision::Structured(body) => match (
                body.approved_amendment,
                body.network_amendment,
                body.denied,
            ) {
                (Some(value), None, None) => Ok(Self::ApprovedExecpolicyAmendment {
                    prefix: value.prefix,
                }),
                (None, Some(value), None) => {
                    let scope = match value.scope.as_str() {
                        "session" => AmendScope::Session,
                        "always" => AmendScope::Always,
                        _ => return Err(invalid()),
                    };
                    Ok(Self::NetworkPolicyAmendment {
                        host: value.host,
                        scope,
                    })
                }
                (None, None, Some(value)) => Ok(Self::Denied {
                    reason: value.reason,
                }),
                _ => Err(invalid()),
            },
        }
    }
}

pub async fn answer_user_input(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let answer: UserInputAnswer = parse(body).await?;
    let thread_id = parse_id(&parts.uri)?;
    let request_id = parse_request_id(&parts.uri)?;
    let loaded = hub
        .load(verified.username(), thread_id, verified.key())
        .await
        .map_err(map_log)?;
    match loaded.requests.answer(request_id, answer.answers).map_err(map_log)? {
        true => json_response(StatusCode::OK, json!({"accepted":true})),
        false => Err(api_error(StatusCode::NOT_FOUND, "request_not_found")),
    }
}

pub async fn pending_requests(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let verified = authorized(&services, &data)?;
    let hub = hub(&services)?;
    let requests = hub.log().pending(verified.username()).map_err(map_log)?;
    json_response(StatusCode::OK, json!({"requests":requests}))
}

pub async fn create(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: CreateInput = parse(body).await?;
    if let Some(connection_id) = input.connection_id {
        if input.runtime != RuntimeKind::Opencode || input.privacy != PrivacyLevel::NonPrivate || input.workspace_id.is_some() {
            return Err(api_error(StatusCode::BAD_REQUEST, "invalid_remote_opencode_thread"));
        }
        if !app_config().external_connections.enabled {
            return Err(api_error(StatusCode::FORBIDDEN, "agent_connections_forbidden"));
        }
        let connections = services.connections().ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_connections_forbidden"))?;
        connections.credentials(verified.username(), verified.key(), connection_id).map_err(crate::agent_connections::map_connection)?;
    }
    if let Some(workspace_id) = input.workspace_id {
        let workspaces = services
            .workspaces()
            .cloned()
            .ok_or_else(|| api_error(StatusCode::SERVICE_UNAVAILABLE, "workspaces_unavailable"))?;
        let workspace = workspaces
            .get(verified.username(), verified.key(), workspace_id)
            .map_err(crate::workspaces::map_workspace)?;
        if workspace.privacy != input.privacy {
            return Err(api_error(StatusCode::FORBIDDEN, "privacy_denied"));
        }
    }
    let conversation_id = input.conversation_id.map(SetId::from_uuid);
    if let Some(set_id) = conversation_id {
        services
            .chat()
            .history()
            .and_then(|history| history.ensure_owned(verified.username(), set_id, verified.key()))
            .map_err(|err| match err {
                chatbot_core::history::HistoryError::Forbidden | chatbot_core::history::HistoryError::NotFound => {
                    api_error(StatusCode::NOT_FOUND, "set_not_found")
                }
                _ => api_error(StatusCode::INTERNAL_SERVER_ERROR, "set_storage_unavailable"),
            })?;
    }
    let workspace_id = input.workspace_id;
    let connection_id = input.connection_id;
    let owner = verified.username().to_owned();
    let key = verified.key().clone();
    let log = hub.log();
    let now = now_ms();
    let master_key = hub.server_master_key();
    let (index, _run_key) = tokio::task::spawn_blocking(move || {
        log.create_thread_with_master_key(
            NewThread {
                owner: owner.clone(),
                conversation_id: conversation_id.map(|id| id.as_uuid()),
                runtime: input.runtime,
                privacy: input.privacy,
                custody: input.custody,
                parent_thread_id: None,
                agent_path: None,
            },
            &key,
            master_key.as_ref(),
            now,
        )
    })
    .await
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "thread_storage_unavailable",
        )
    })?
    .map_err(map_log)?;
    let id = index.id;
    if let Some(set_id) = conversation_id {
        let history = services
            .chat()
            .history()
            .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "set_storage_unavailable"))?;
        let mut snapshot = history
            .load(verified.username(), set_id, verified.key())
            .map_err(|_| api_error(StatusCode::NOT_FOUND, "set_not_found"))?;
        let mut result = Err(chatbot_core::history::HistoryError::Conflict {
            current_version: snapshot.version,
        });
        for _ in 0..3 {
            result = history.append_thread_ref(
                verified.username(),
                set_id,
                snapshot.version,
                ThreadRef {
                    thread_id: *id.as_uuid(),
                    after_pair_index: snapshot.history.len(),
                },
                verified.key(),
            );
            match &result {
                Err(chatbot_core::history::HistoryError::Conflict { .. }) => {
                    snapshot = history
                        .load(verified.username(), set_id, verified.key())
                        .map_err(|_| api_error(StatusCode::NOT_FOUND, "set_not_found"))?;
                }
                _ => break,
            }
        }
        result.map_err(|err| match err {
            chatbot_core::history::HistoryError::Conflict { .. } => {
                api_error(StatusCode::CONFLICT, "set_version_conflict")
            }
            _ => api_error(StatusCode::INTERNAL_SERVER_ERROR, "set_storage_unavailable"),
        })?;
    }
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    loaded
        .emit(
            hub.log(),
            None,
            EventOrigin::Control,
            EventBody::ThreadStarted {
                thread: summary(&index, input.settings),
            },
            now,
        )
        .await
        .map_err(map_log)?;
    if let Some(connection_id) = connection_id {
        loaded.emit(hub.log(), None, EventOrigin::Control, EventBody::AgentConnectionAttached { connection_id }, now).await.map_err(map_log)?;
    }
    if let Some(workspace_id) = workspace_id {
        loaded
            .emit(
                hub.log(),
                None,
                EventOrigin::Control,
                EventBody::WorkspaceAttached { workspace_id },
                now,
            )
            .await
            .map_err(map_log)?;
    }
    if let Some(title) = input.title {
        let log = hub.log();
        let owner = verified.username().to_owned();
        let run = loaded.run_key.clone();
        tokio::task::spawn_blocking(move || log.set_title(&owner, id, &run, &title))
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "thread_storage_unavailable",
                )
            })?
            .map_err(map_log)?;
    }
    let result = view_blocking(
        hub.log(),
        verified.username().to_owned(),
        id,
        verified.key().clone(),
        hub.server_master_key(),
    )
    .await?;
    json_response(StatusCode::CREATED, result)
}

pub async fn list(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let verified = authorized(&services, &data)?;
    let hub = hub(&services)?;
    let owner = verified.username().to_owned();
    let log = hub.log();
    let indexes = tokio::task::spawn_blocking(move || log.list_threads(&owner))
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "thread_storage_unavailable",
            )
        })?
        .map_err(map_log)?;
    let mut threads = Vec::with_capacity(indexes.len());
    for index in indexes {
        threads.push(
            view_blocking(
                hub.log(),
                verified.username().to_owned(),
                index.id,
                verified.key().clone(),
                hub.server_master_key(),
            )
            .await?,
        );
    }
    json_response(StatusCode::OK, json!(threads))
}

pub async fn get(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let verified = authorized(&services, &data)?;
    let id = parse_id(&request.uri())?;
    let hub = hub(&services)?;
    let result = view_blocking(
        hub.log(),
        verified.username().to_owned(),
        id,
        verified.key().clone(),
        hub.server_master_key(),
    )
    .await?;
    json_response(StatusCode::OK, result)
}

pub async fn patch(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: PatchInput = parse(body).await?;
    let id = parse_id(&parts.uri)?;
    if let Some(settings) = &input.settings {
        let loaded = hub
            .load(verified.username(), id, verified.key())
            .await
            .map_err(map_log)?;
        let (_, privacy) =
            thread_settings(hub.log(), verified.username().to_owned(), loaded, id).await?;
        if let Some(config) = services
            .generation_deps()
            .get_provider_config(Some(&settings.model))
        {
            if !chatbot_core::config::destination_is_eligible(privacy, config.privacy_level) {
                return Err(api_error(StatusCode::FORBIDDEN, "privacy_denied"));
            }
        }
    }
    let owner = verified.username().to_owned();
    let log = hub.log();
    let expected = input.expected_version;
    let status = input.status;
    let now = now_ms();
    tokio::task::spawn_blocking(move || {
        log.update_thread(&owner, id, expected, now, |row| {
            if let Some(status) = status {
                row.status = status;
            }
        })
    })
    .await
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "thread_storage_unavailable",
        )
    })?
    .map_err(map_log)?;
    if let Some(title) = input.title {
        let loaded = hub
            .load(verified.username(), id, verified.key())
            .await
            .map_err(map_log)?;
        let log = hub.log();
        let owner = verified.username().to_owned();
        let run = loaded.run_key.clone();
        tokio::task::spawn_blocking(move || log.set_title(&owner, id, &run, &title))
            .await
            .map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "thread_storage_unavailable",
                )
            })?
            .map_err(map_log)?;
    }
    if let Some(settings) = input.settings {
        hub.load(verified.username(), id, verified.key())
            .await
            .map_err(map_log)?
            .emit(
                hub.log(),
                None,
                EventOrigin::Control,
                EventBody::ThreadSettingsChanged { settings },
                now,
            )
            .await
            .map_err(map_log)?;
    }
    let result = view_blocking(
        hub.log(),
        verified.username().to_owned(),
        id,
        verified.key().clone(),
        hub.server_master_key(),
    )
    .await?;
    json_response(StatusCode::OK, result)
}

pub async fn delete(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let data = mutation_context(&services, request.headers())?;
    let verified = authorized(&services, &data)?;
    let id = parse_id(request.uri())?;
    let hub = hub(&services)?;
    let owner = verified.username().to_owned();
    let log = hub.log();
    let removed = tokio::task::spawn_blocking(move || log.delete_thread(&owner, id))
        .await
        .map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "thread_storage_unavailable",
            )
        })?
        .map_err(map_log)?;
    if !removed {
        return Err(api_error(StatusCode::NOT_FOUND, "thread_not_found"));
    }
    hub.unload(id);
    Ok(Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::empty())
        .unwrap())
}

pub async fn events(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let cookie = extract_cookie(request.headers());
    let data = context(&services, request.headers(), cookie.as_deref())?;
    let verified = authorized(&services, &data)?;
    let id = parse_id(request.uri())?;
    let hub = hub(&services)?;
    let after = request
        .headers()
        .get("Last-Event-ID")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| {
            request.uri().query().and_then(|q| {
                q.split('&')
                    .find_map(|p| p.strip_prefix("after_seq=")?.parse().ok())
            })
        })
        .unwrap_or(0);
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    if loaded.take_resume_pending().await {
        match resume_backend(&services, &hub, verified.username(), verified.key(), &loaded, id).await {
            Ok(backend) => match loaded.actor(hub.log()).await {
                Ok(actor) => {
                    let input = vec![agent_thread::UserInput::Text {
                        text: "The previous turn was interrupted by a server restart. Continue the task from where it stopped.".into(),
                    }];
                    if actor.start_or_queue(input, backend, false).await.is_none() {
                        loaded.restore_resume_pending().await;
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, thread = %id, "starting restart continuation actor failed");
                    loaded.restore_resume_pending().await;
                }
            },
            Err(error) => {
                tracing::warn!(?error, thread = %id, "preparing restart continuation failed");
                loaded.restore_resume_pending().await;
            }
        }
    }
    let mut receiver = loaded.events.subscribe();
    let owner = verified.username().to_owned();
    let log = hub.log();
    let (_index, run_key, replay) = tokio::task::spawn_blocking(move || {
        let index = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
        let run_key = loaded.run_key.clone();
        let records = log.read(&owner, id, &run_key, after, usize::MAX)?;
        Ok::<_, LogError>((index, run_key, records))
    })
    .await
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "thread_storage_unavailable",
        )
    })?
    .map_err(map_log)?;
    let mut initial = Vec::with_capacity(replay.len());
    let mut next = after;
    for record in replay {
        let event = agent_thread::decode(id, &record).map_err(|_| {
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "thread_storage_unavailable",
            )
        })?;
        next = next.max(event.seq);
        if event.body.is_client_visible() {
            initial.push(serde_json::to_string(&event).map_err(|_| {
                api_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "thread_storage_unavailable",
                )
            })?);
        }
    }
    let log = hub.log();
    let owner = verified.username().to_owned();
    let run_key = run_key.clone();
    let stream = async_stream::stream! {
        for line in initial.drain(..) {
            yield Ok::<_, Infallible>(format!("{line}\n"));
        }
        let mut heartbeat = interval(Duration::from_secs(5));
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                event = receiver.recv() => match event {
                    Ok(event) if event.seq > next => {
                        next = event.seq;
                        if event.body.is_client_visible() {
                            if let Ok(line) = serde_json::to_string(&*event) {
                                yield Ok(format!("{line}\n"));
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let log = log.clone();
                        let owner = owner.clone();
                        let run_key = run_key.clone();
                        let records = tokio::task::spawn_blocking(move || {
                            log.read(&owner, id, &run_key, next, usize::MAX)
                        }).await;
                        let Ok(Ok(records)) = records else { break };
                        for record in records {
                            let Ok(event) = agent_thread::decode(id, &record) else { break };
                            if event.seq > next {
                                next = event.seq;
                                if event.body.is_client_visible() {
                                    if let Ok(line) = serde_json::to_string(&event) {
                                        yield Ok(format!("{line}\n"));
                                    }
                                }
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                _ = heartbeat.tick() => yield Ok("{\"type\":\"heartbeat\"}\n".to_owned()),
            }
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-ndjson")
        .header(header::CACHE_CONTROL, "no-store")
        .header("X-Accel-Buffering", "no")
        .body(Body::from_stream(stream))
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_stream_failed"))
}

fn parse_id(uri: &Uri) -> Result<ThreadId, HttpError> {
    let raw = uri
        .path()
        .split('/')
        .collect::<Vec<_>>()
        .windows(2)
        .find_map(|parts| (parts[0] == "threads").then_some(parts[1]))
        .unwrap_or("");
    serde_json::from_str::<ThreadId>(&format!("\"{raw}\""))
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_thread_id"))
}

fn parse_request_id(uri: &Uri) -> Result<chatbot_core::agent_log::RequestId, HttpError> {
    let raw = uri.path().rsplit('/').next().unwrap_or("");
    serde_json::from_str::<chatbot_core::agent_log::RequestId>(&format!("\"{raw}\""))
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request_id"))
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

async fn resume_backend(
    services: &AppServices,
    hub: &Arc<super::hub::ThreadHub>,
    owner: &str,
    key: &EncryptionKey,
    loaded: &Arc<super::hub::LoadedThread>,
    id: ThreadId,
) -> Result<TurnBackend, HttpError> {
    let (settings, privacy) = thread_settings(hub.log(), owner.to_owned(), loaded.clone(), id).await?;
    turn_backend(services, hub, owner, key, loaded, id, settings, privacy, true).await
}

pub(crate) async fn turn_backend(
    services: &AppServices,
    hub: &Arc<super::hub::ThreadHub>,
    owner: &str,
    key: &EncryptionKey,
    loaded: &Arc<super::hub::LoadedThread>,
    id: ThreadId,
    settings: ThreadSettings,
    privacy: PrivacyLevel,
    enable_search: bool,
) -> Result<TurnBackend, HttpError> {
    let user_settings = if let Some(store) = services.agent_settings().cloned() {
        let user = owner.to_owned();
        let key = key.clone();
        match tokio::task::spawn_blocking(move || store.get(&user, &key)).await {
            Ok(Ok(settings)) => settings,
            Ok(Err(error)) => {
                tracing::warn!(%error, "loading user agent settings failed");
                chatbot_core::agent_settings::UserAgentSettings::default()
            }
            Err(error) => {
                tracing::warn!(%error, "loading user agent settings task failed");
                chatbot_core::agent_settings::UserAgentSettings::default()
            }
        }
    } else {
        chatbot_core::agent_settings::UserAgentSettings::default()
    };
    let mut settings = settings;
    if let Some(profile_name) = settings.model_profile.as_deref() {
        let profile = user_settings.model_profiles.get(profile_name).ok_or_else(|| {
            api_error(StatusCode::BAD_REQUEST, "unknown_model_profile")
        })?;
        settings.model = profile.model.clone();
        settings.reasoning_effort = profile.effort.clone();
    }
    let profile_name = settings.permission_profile.as_deref()
        .or(user_settings.default_permission_profile.as_deref());
    let requested_profile = match profile_name {
        None => None,
        value => Some(super::runner_tools::PermissionProfile::parse(value).ok_or_else(|| {
            api_error(StatusCode::BAD_REQUEST, "unsupported_permission_profile")
        })?),
    };
    let user_rules = if let Some(store) = services.agent_rules().cloned() {
        let user = owner.to_owned();
        let key = key.clone();
        match tokio::task::spawn_blocking(move || store.get(&user, &key)).await {
            Ok(Ok(text)) => text,
            Ok(Err(error)) => {
                tracing::warn!(%error, "loading user agent rules failed");
                String::new()
            }
            Err(error) => {
                tracing::warn!(%error, "loading user agent rules task failed");
                String::new()
            }
        }
    } else {
        String::new()
    };
    match thread_runtime(hub, owner, id, key).await? {
        (RuntimeKind::Opencode, Some(connection_id)) => {
            if privacy != PrivacyLevel::NonPrivate {
                return Err(api_error(StatusCode::FORBIDDEN, "privacy_denied"));
            }
            let connections = services
                .connections()
                .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_connections_forbidden"))?;
            let (_, credentials) = connections
                .credentials(owner, key, connection_id)
                .map_err(crate::agent_connections::map_connection)?;
            let remote = Arc::new(crate::opencode_remote::RemoteOpenCode::new(
                app_config().external_connections.clone(),
                owner,
                credentials.base_url.clone(),
                credentials.username.clone(),
                credentials.password.clone(),
            ));
            Ok(TurnBackend::RemoteOpenCode { connection_id, remote })
        }
        (RuntimeKind::Native, _) => {
            let provider_config = services
                .generation_deps()
                .get_provider_config(Some(&settings.model))
                .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "provider_not_found"))?;
            let provider = super::provider::resolve(provider_config, &settings, privacy).map_err(|code| {
                api_error(if code == "privacy_denied" { StatusCode::FORBIDDEN } else { StatusCode::BAD_REQUEST }, code)
            })?;
            let workspace = if let Some(registry) = services.runner_registry().cloned().filter(|registry| registry.allows(owner)) {
                let (cwd, trusted, attached) = thread_location(hub, &registry, owner, id, key).await?;
                let profile = requested_profile.unwrap_or(if trusted {
                    super::runner_tools::PermissionProfile::Auto
                } else {
                    super::runner_tools::PermissionProfile::ReadOnly
                });
                tokio::fs::create_dir_all(&cwd).await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
                let client = registry.client().await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
                let mut effective_profile = profile;
                let mut disabled_tools = user_settings.disabled_tools.clone();
                let mut policy = super::runner_tools::effective_policy_with_user(&[], false, &user_rules);
                let mut hooks = Vec::new();
                if trusted {
                    match client.read_context_files(cwd.to_string_lossy(), 32 * 1024).await {
                        Ok((_, _, _, config, rules)) => {
                            if let Some(config) = config {
                                if let Some(repo_config) = super::runner_tools::parse_repo_config(&config) {
                                    if let Some(repo_profile) = repo_config.profile {
                                        effective_profile = super::runner_tools::stricter_profile(profile, repo_profile);
                                    }
                                    disabled_tools.extend(repo_config.disabled_tools);
                                    disabled_tools.sort();
                                    disabled_tools.dedup();
                                    hooks = repo_config.hooks;
                                }
                            }
                            policy = super::runner_tools::effective_policy_with_user(&rules, true, &user_rules);
                        }
                        Err(error) => tracing::warn!(%error, "reading repository agent config failed"),
                    }
                }
                Some(super::runner_tools::RunnerWorkspace {
                    client, cwd, thread_id: id, profile: effective_profile, trusted, disabled_tools, policy, hooks,
                    grants: loaded.grants.clone(),
                    git: attached.then(|| super::repositories::GitAccess {
                        services: services.clone(), user: owner.to_owned(), key: key.clone(),
                    }),
                })
            } else { None };
            let memories = if let Some(store) = services.agent_memories().cloned() {
                let user = owner.to_owned();
                let key = key.clone();
                match tokio::task::spawn_blocking(move || store.get(&user, &key)).await {
                    Ok(Ok(text)) => text,
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "loading user agent memories failed");
                        String::new()
                    }
                    Err(error) => {
                        tracing::warn!(%error, "loading user agent memories task failed");
                        String::new()
                    }
                }
            } else {
                String::new()
            };
            let search_backend = if enable_search && destination_is_eligible(privacy, PrivacyLevel::NonPrivate) {
                services.generation_deps().brave_client().map(|client| {
                    Arc::new(crate::agent_search::BraveSearchBackend::new(client))
                        as Arc<dyn chatbot_agent::builtin::SearchBackend>
                })
            } else {
                None
            };
            Ok(TurnBackend::Native(
                provider.clone(),
                workspace.clone(),
                Some(memories),
                Some(super::subagents::CollabContext {
                    hub: hub.clone(),
                    owner: owner.to_owned(),
                    parent: id,
                    key: key.clone(),
                    provider,
                    workspace,
                }),
                search_backend,
            ))
        }
        (runtime, _) => {
            let harness = HarnessTarget::harness_name(runtime).ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "unsupported_runtime"))?;
            if !destination_is_eligible(privacy, PrivacyLevel::NonPrivate) {
                return Err(api_error(StatusCode::FORBIDDEN, "privacy_denied"));
            }
            let registry = services.runner_registry().cloned().filter(|registry| registry.allows(owner))
                .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_runner_unavailable"))?;
            let cwd = thread_cwd(hub, &registry, owner, id, key).await?;
            tokio::fs::create_dir_all(&cwd).await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
            let client = registry.client().await.map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
            Ok(TurnBackend::Harness(HarnessTarget {
                client, harness, cwd,
                model: Some(settings.model).filter(|model| !model.is_empty()),
            }))
        }
    }
}

async fn thread_settings(
    log: Arc<chatbot_core::agent_log::AgentLog>,
    owner: String,
    loaded: Arc<super::hub::LoadedThread>,
    id: ThreadId,
) -> Result<(ThreadSettings, PrivacyLevel), HttpError> {
    let run_key = loaded.run_key.clone();
    tokio::task::spawn_blocking(move || {
        let index = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
        let records = log.read(&owner, id, &run_key, 0, usize::MAX)?;
        let mut settings = ThreadSettings {
            model: String::new(),
            reasoning_effort: None,
            collaboration_mode: None,
            permission_profile: None,
            model_profile: None,
        };
        for record in records {
            let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
            match event.body {
                EventBody::ThreadStarted { thread } => settings = thread.settings,
                EventBody::ThreadSettingsChanged { settings: next } => settings = next,
                _ => {}
            }
        }
        Ok::<_, LogError>((settings, index.privacy))
    })
    .await
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "thread_storage_unavailable",
        )
    })?
    .map_err(map_log)
}

async fn thread_runtime(
    hub: &super::hub::ThreadHub,
    owner: &str,
    id: ThreadId,
    key: &EncryptionKey,
) -> Result<(RuntimeKind, Option<uuid::Uuid>), HttpError> {
    let log = hub.log();
    let owner = owner.to_owned();
    let key = key.clone();
    tokio::task::spawn_blocking(move || {
        let index = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
        let run_key = log.unlock(&owner, id, &key)?;
        let mut connection_id = None;
        for record in log.read(&owner, id, &run_key, 0, usize::MAX)? {
            if let EventBody::AgentConnectionAttached { connection_id: attached } = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?.body {
                connection_id = Some(attached);
            }
        }
        Ok::<_, LogError>((index.runtime, connection_id))
    })
    .await
    .map_err(|_| {
        api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "thread_storage_unavailable",
        )
    })?
    .map_err(map_log)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TurnInput {
    input: Vec<chatbot_core::agent_thread::UserInput>,
    mode: Option<String>,
    settings: Option<ThreadSettings>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SteerInput {
    input: Vec<chatbot_core::agent_thread::UserInput>,
}

pub async fn start_turn(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: TurnInput = parse(body).await?;
    if input
        .mode
        .as_deref()
        .is_some_and(|mode| !matches!(mode, "StartOrQueue" | "StartOrSteer"))
    {
        return Err(api_error(StatusCode::BAD_REQUEST, "unsupported_mode"));
    }
    let steer_if_active = input.mode.as_deref() == Some("StartOrSteer");
    let id = parse_id(&parts.uri)?;
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    let (mut settings, privacy) = thread_settings(
        hub.log(),
        verified.username().to_owned(),
        loaded.clone(),
        id,
    )
    .await?;
    let requested_settings = input.settings;
    if let Some(next) = requested_settings.clone() {
        settings = next;
    }
    let backend = turn_backend(
        &services,
        &hub,
        verified.username(),
        verified.key(),
        &loaded,
        id,
        settings,
        privacy,
        true,
    )
    .await?;
    if let Some(settings) = requested_settings {
        loaded
            .emit(
                hub.log(),
                None,
                EventOrigin::Control,
                EventBody::ThreadSettingsChanged { settings },
                now_ms(),
            )
            .await
            .map_err(map_log)?;
    }
    let actor = loaded.actor(hub.log()).await.map_err(map_log)?;
    let mut turn_input = input.input;
    if loaded.take_resume_pending().await {
        turn_input.insert(0, agent_thread::UserInput::Text {
            text: "The previous turn was interrupted by a server restart. Continue the task from where it stopped.".into(),
        });
    }
    let Some((turn_id, queued)) = actor
        .start_or_queue(turn_input, backend, steer_if_active)
        .await
    else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "thread_actor_unavailable",
        ));
    };
    json_response(
        StatusCode::ACCEPTED,
        json!({"turn_id":turn_id,"queued":queued}),
    )
}

pub(crate) fn authorize_chat_agent<'a>(
    services: &AppServices,
    data: &'a DataRequestContext,
) -> Result<VerifiedDataContext<'a>, HttpError> {
    authorized(services, data)
}

#[derive(Deserialize)]
struct ReviewInput {
    target: super::review::ReviewTarget,
}

/// Starts a review turn (agent-loop.md §1) on a native thread with a runner
/// workspace.
pub async fn review(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: ReviewInput = parse(body).await?;
    let id = parse_id(&parts.uri)?;
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    if thread_runtime(&hub, verified.username(), id, verified.key()).await? != (RuntimeKind::Native, None) {
        return Err(api_error(StatusCode::BAD_REQUEST, "unsupported_runtime"));
    }
    let (settings, privacy) = thread_settings(
        hub.log(),
        verified.username().to_owned(),
        loaded.clone(),
        id,
    )
    .await?;
    let provider_config = services
        .generation_deps()
        .get_provider_config(Some(&settings.model))
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "provider_not_found"))?;
    let provider = super::provider::resolve(provider_config, &settings, privacy).map_err(|code| {
        api_error(
            if code == "privacy_denied" {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            },
            code,
        )
    })?;
    let registry = services
        .runner_registry()
        .cloned()
        .filter(|registry| registry.allows(verified.username()))
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_runner_unavailable"))?;
    let (cwd, trusted, _) = thread_location(&hub, &registry, verified.username(), id, verified.key()).await?;
    let client = registry
        .client()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
    let workspace = super::runner_tools::RunnerWorkspace {
        client,
        cwd,
        thread_id: id,
        profile: super::runner_tools::PermissionProfile::Review,
        trusted,
        disabled_tools: Vec::new(),
        policy: super::runner_tools::effective_policy(&[], false),
        hooks: Vec::new(),
        grants: loaded.grants.clone(),
        git: None,
    };
    let text = super::review::prompt(&input.target);
    let actor = loaded.actor(hub.log()).await.map_err(map_log)?;
    let Some((turn_id, queued)) = actor
        .start_or_queue(
            vec![chatbot_core::agent_thread::UserInput::Text { text }],
            TurnBackend::Review(provider, workspace),
            false,
        )
        .await
    else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "thread_actor_unavailable",
        ));
    };
    json_response(
        StatusCode::ACCEPTED,
        json!({"turn_id":turn_id,"queued":queued}),
    )
}

pub async fn steer_turn(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: SteerInput = parse(body).await?;
    let id = parse_id(&parts.uri)?;
    let turn_id = parse_turn_id(&parts.uri)?;
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    let actor = loaded.actor(hub.log()).await.map_err(map_log)?;
    if actor.steer(turn_id, input.input).await {
        json_response(StatusCode::ACCEPTED, json!({"accepted":true}))
    } else {
        Err(api_error(StatusCode::CONFLICT, "turn_not_active"))
    }
}

pub async fn interrupt_turn(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, _body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let id = parse_id(&parts.uri)?;
    let turn_id = parse_turn_id(&parts.uri)?;
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    let actor = loaded.actor(hub.log()).await.map_err(map_log)?;
    let accepted = actor.interrupt(turn_id).await;
    if accepted {
        loaded.requests.cancel_turn(turn_id);
    }
    json_response(StatusCode::ACCEPTED, json!({"accepted":accepted}))
}

#[derive(Deserialize)]
struct UndoInput {
    expected_paths: Option<Vec<String>>,
}

/// `POST /threads/{id}/turns/{turn_id}/undo` (workspaces-git.md §5.2).
pub async fn undo_turn(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: UndoInput = parse(body).await?;
    let id = parse_id(&parts.uri)?;
    let turn_id = parse_turn_id(&parts.uri)?;
    let registry = services
        .runner_registry()
        .cloned()
        .filter(|registry| registry.allows(verified.username()))
        .ok_or_else(|| api_error(StatusCode::FORBIDDEN, "agent_runner_unavailable"))?;
    let (cwd, trusted, _) = thread_location(&hub, &registry, verified.username(), id, verified.key()).await?;
    let client = registry
        .client()
        .await
        .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    let actor = loaded.actor(hub.log()).await.map_err(map_log)?;
    let workspace = super::runner_tools::RunnerWorkspace {
        client,
        cwd,
        thread_id: id,
        profile: super::runner_tools::PermissionProfile::Auto,
        trusted,
        disabled_tools: Vec::new(),
        policy: super::runner_tools::effective_policy(&[], false),
        hooks: Vec::new(),
        grants: loaded.grants.clone(),
        git: None,
    };
    match actor.undo(turn_id, workspace, input.expected_paths).await {
        UndoOutcome::Busy => Err(api_error(StatusCode::CONFLICT, "thread_busy")),
        UndoOutcome::Unavailable => Err(api_error(StatusCode::CONFLICT, "snapshot_unavailable")),
        UndoOutcome::ConfirmationRequired(paths) => Err(api_error_json(
            StatusCode::CONFLICT,
            json!({"error":"confirmation_required","paths":paths}),
        )),
        UndoOutcome::Restored {
            restored,
            deleted,
            skipped,
        } => json_response(
            StatusCode::OK,
            json!({"restored":restored,"deleted":deleted,"skipped":skipped}),
        ),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForkInput {
    at_turn: chatbot_core::agent_log::TurnId,
}

/// What a fork copies from its source: the state just before `at_turn` started.
struct ForkPoint {
    index: ThreadIndex,
    settings: ThreadSettings,
    history: Vec<agent_thread::HistoryRecord>,
    workspace_id: Option<uuid::Uuid>,
    repository: Option<ThreadRepository>,
}

/// `POST /threads/{id}/fork`: a new thread with the model history before
/// `at_turn`, and a new worktree from that turn's start snapshot.
pub async fn fork(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let (parts, body) = request.into_parts();
    let services = AppServices::from_extensions(&parts.extensions);
    let hub = hub(&services)?;
    let data = mutation_context(&services, &parts.headers)?;
    let verified = authorized(&services, &data)?;
    let input: ForkInput = parse(body).await?;
    let id = parse_id(&parts.uri)?;
    let source = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    let log = hub.log();
    let owner = verified.username().to_owned();
    let run_key = source.run_key.clone();
    let at_turn = input.at_turn;
    let point = tokio::task::spawn_blocking(move || {
        let index = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
        let mut point = ForkPoint {
            index,
            settings: ThreadSettings {
                model: String::new(),
                reasoning_effort: None,
                collaboration_mode: None,
                permission_profile: None,
                model_profile: None,
            },
            history: Vec::new(),
            workspace_id: None,
            repository: None,
        };
        for record in log.read(&owner, id, &run_key, 0, usize::MAX)? {
            let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
            match event.body {
                EventBody::TurnStarted { turn } if turn.id == at_turn => return Ok(point),
                EventBody::ThreadStarted { thread } => point.settings = thread.settings,
                EventBody::ThreadSettingsChanged { settings } => point.settings = settings,
                EventBody::WorkspaceAttached { workspace_id } => {
                    point.workspace_id = Some(workspace_id)
                }
                EventBody::RepositoryAttached { repository } => {
                    point.repository = Some(repository)
                }
                EventBody::HistoryAppend { items } => point.history.extend(items),
                EventBody::HistoryReplace { items, .. } => point.history = items,
                _ => {}
            }
        }
        Err(LogError::NotFound)
    })
    .await
    .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_storage_unavailable"))?
    .map_err(map_log)?;

    let log = hub.log();
    let owner = verified.username().to_owned();
    let key = verified.key().clone();
    let new_thread = NewThread {
        owner: owner.clone(),
        conversation_id: None,
        runtime: point.index.runtime,
        privacy: point.index.privacy,
        custody: point.index.custody,
        parent_thread_id: None,
        agent_path: None,
    };
    let now = now_ms();
    let master_key = hub.server_master_key();
    let (index, _run_key) =
        tokio::task::spawn_blocking(move || {
            log.create_thread_with_master_key(new_thread, &key, master_key.as_ref(), now)
        })
            .await
            .map_err(|_| {
                api_error(StatusCode::INTERNAL_SERVER_ERROR, "thread_storage_unavailable")
            })?
            .map_err(map_log)?;
    let fork_id = index.id;
    let repository = point.repository.clone().map(|repository| ThreadRepository {
        branch: format!("agent/{}", short_id(fork_id)),
        ..repository
    });
    let mut events = vec![EventBody::ThreadStarted {
        thread: summary(&index, point.settings),
    }];
    if let Some(workspace_id) = point.workspace_id {
        events.push(EventBody::WorkspaceAttached { workspace_id });
    }
    if !point.history.is_empty() {
        events.push(EventBody::HistoryAppend {
            items: point.history,
        });
    }
    if let Some(registry) = services
        .runner_registry()
        .filter(|registry| registry.allows(verified.username()))
    {
        let source_dir = thread_dir(
            registry,
            verified.username(),
            id,
            point.workspace_id,
            point.repository.as_ref(),
        );
        let fork_dir = thread_dir(
            registry,
            verified.username(),
            fork_id,
            point.workspace_id,
            repository.as_ref(),
        );
        let forked = fork_dir != source_dir
            && fork_workspace(
                registry,
                &source_dir,
                &fork_dir,
                &format!("agent/{}", short_id(fork_id)),
                &super::snapshots::snapshot_ref(id, at_turn),
            )
            .await;
        if forked {
            if let Some(repository) = repository {
                events.push(EventBody::RepositoryAttached { repository });
            }
        }
    }
    let loaded = hub
        .load(verified.username(), fork_id, verified.key())
        .await
        .map_err(map_log)?;
    loaded
        .emit_many(hub.log(), None, EventOrigin::Control, events, now)
        .await
        .map_err(map_log)?;
    let result = view_blocking(
        hub.log(),
        verified.username().to_owned(),
        fork_id,
        verified.key().clone(),
        hub.server_master_key(),
    )
    .await?;
    json_response(StatusCode::CREATED, result)
}

/// Adds a worktree at `fork_dir` on a new branch from the snapshot's parent
/// commit and restores the snapshot's content into it. `false` when the
/// source has no such snapshot or the runner refuses.
async fn fork_workspace(
    registry: &crate::runners::RunnerRegistry,
    source_dir: &std::path::Path,
    fork_dir: &std::path::Path,
    branch: &str,
    snapshot: &str,
) -> bool {
    let Ok(client) = registry.client().await else {
        return false;
    };
    let worktree = client
        .git_op(
            agent_runner_protocol::GitOpKind::Worktree {
                repo: source_dir.to_string_lossy().into_owned(),
                dest: fork_dir.to_string_lossy().into_owned(),
                branch: branch.to_owned(),
                base: format!("{snapshot}^"),
            },
            "",
        )
        .await;
    if let Err(error) = worktree {
        tracing::info!(%error, "fork has no workspace snapshot to branch from");
        return false;
    }
    match client
        .restore(fork_dir.to_string_lossy().into_owned(), snapshot, Vec::new())
        .await
    {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(%error, "restoring the fork snapshot failed");
            false
        }
    }
}

pub async fn compact_thread(request: Request<Body>) -> Result<Response<Body>, HttpError> {
    let services = AppServices::from_extensions(request.extensions());
    let hub = hub(&services)?;
    let data = mutation_context(&services, request.headers())?;
    let verified = authorized(&services, &data)?;
    let id = parse_id(request.uri())?;
    if thread_runtime(&hub, verified.username(), id, verified.key()).await? != (RuntimeKind::Native, None) {
        return Err(api_error(StatusCode::BAD_REQUEST, "unsupported_runtime"));
    }
    let loaded = hub
        .load(verified.username(), id, verified.key())
        .await
        .map_err(map_log)?;
    let (settings, privacy) = thread_settings(
        hub.log(),
        verified.username().to_owned(),
        loaded.clone(),
        id,
    )
    .await?;
    let provider_config = services
        .generation_deps()
        .get_provider_config(Some(&settings.model))
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, "provider_not_found"))?;
    let provider =
        super::provider::resolve(provider_config, &settings, privacy).map_err(|code| {
            api_error(
                if code == "privacy_denied" {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                },
                code,
            )
        })?;
    let workspace = if let Some(registry) = services
        .runner_registry()
        .cloned()
        .filter(|registry| registry.allows(verified.username()))
    {
        let (cwd, trusted, _) = thread_location(&hub, &registry, verified.username(), id, verified.key()).await?;
        let client = registry
            .client()
            .await
            .map_err(|_| api_error(StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
        let hooks = if trusted {
            match client.read_context_files(cwd.to_string_lossy(), 32 * 1024).await {
                Ok((_, _, _, Some(config), _)) => super::runner_tools::parse_repo_config(&config)
                    .map(|config| config.hooks)
                    .unwrap_or_default(),
                Ok(_) => Vec::new(),
                Err(error) => {
                    tracing::warn!(%error, "reading repository hook config failed");
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };
        Some(super::runner_tools::RunnerWorkspace {
            client,
            cwd,
            thread_id: id,
            profile: super::runner_tools::PermissionProfile::Auto,
            trusted,
            disabled_tools: Vec::new(),
            policy: super::runner_tools::effective_policy(&[], trusted),
            hooks,
            grants: loaded.grants.clone(),
            git: None,
        })
    } else {
        None
    };
    let actor = loaded.actor(hub.log()).await.map_err(map_log)?;
    if actor.compact(provider, workspace).await {
        json_response(StatusCode::ACCEPTED, json!({"accepted":true}))
    } else {
        Err(api_error(StatusCode::CONFLICT, "thread_busy"))
    }
}

fn parse_turn_id(uri: &Uri) -> Result<chatbot_core::agent_log::TurnId, HttpError> {
    let raw = uri
        .path()
        .split('/')
        .collect::<Vec<_>>()
        .windows(2)
        .find_map(|parts| (parts[0] == "turns").then_some(parts[1]))
        .unwrap_or("");
    let raw = if raw == "steer" || raw == "interrupt" {
        ""
    } else {
        raw
    };
    serde_json::from_str::<chatbot_core::agent_log::TurnId>(&format!("\"{raw}\""))
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_turn_id"))
}
