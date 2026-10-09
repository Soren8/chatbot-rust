use std::sync::Arc;

use chatbot_core::{
    agent_log::{LogError, ThreadId},
    agent_thread::{self, EventBody, EventOrigin, ThreadSettings},
    config::PrivacyLevel,
    enc_key::EncryptionKey,
};

use crate::{
    http_error::{api_error, HttpError},
    services::AppServices,
    threads::{harness::TurnBackend, hub::{LoadedThread, ThreadHub}},
};

pub(super) async fn native_backend(
    services: &AppServices,
    hub: &Arc<ThreadHub>,
    owner: &str,
    key: Option<&EncryptionKey>,
    id: ThreadId,
    loaded: &Arc<LoadedThread>,
    settings: &ThreadSettings,
    privacy: PrivacyLevel,
) -> Result<TurnBackend, HttpError> {
    let provider_config = services
        .generation_deps()
        .get_provider_config(Some(&settings.model))
        .ok_or_else(|| api_error(axum::http::StatusCode::BAD_REQUEST, "provider_not_found"))?;
    let provider = super::provider::resolve(provider_config, settings, privacy).map_err(|code| {
        api_error(
            if code == "privacy_denied" { axum::http::StatusCode::FORBIDDEN } else { axum::http::StatusCode::BAD_REQUEST },
            code,
        )
    })?;
    let user_rules = if let Some(store) = services.agent_rules().cloned() {
        let user = owner.to_owned();
        let key = key.cloned();
        match tokio::task::spawn_blocking(move || key.map_or(Ok(String::new()), |key| store.get(&user, &key))).await {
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
    let memories = if let Some(store) = services.agent_memories().cloned() {
        let user = owner.to_owned();
        let key = key.cloned();
        match tokio::task::spawn_blocking(move || key.map_or(Ok(String::new()), |key| store.get(&user, &key))).await {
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
    let requested_profile = settings.permission_profile.as_deref().map(|value| {
        super::runner_tools::PermissionProfile::parse(Some(value))
    });
    if requested_profile.as_ref().is_some_and(Option::is_none) {
        return Err(api_error(axum::http::StatusCode::BAD_REQUEST, "unsupported_permission_profile"));
    }
    let workspace = if let Some(registry) = services
        .runner_registry()
        .cloned()
        .filter(|registry| registry.allows(owner))
    {
        let (cwd, trusted, attached) = if let Some(key) = key {
            super::routes::thread_location(hub, &registry, owner, id, key).await?
        } else {
            let log = hub.log();
            let run_key = loaded.run_key.clone();
            let log_owner = owner.to_owned();
            let (workspace_id, repository) = tokio::task::spawn_blocking(move || {
                let mut workspace_id = None;
                let mut repository = None;
                for record in log.read(&log_owner, id, &run_key, 0, usize::MAX)? {
                    let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
                    match event.body {
                        EventBody::WorkspaceAttached { workspace_id: next } => workspace_id = Some(next),
                        EventBody::RepositoryAttached { repository: next } => repository = Some(next),
                        _ => {}
                    }
                }
                Ok::<_, LogError>((workspace_id, repository))
            }).await.map_err(|error| api_error(axum::http::StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?
              .map_err(|_| api_error(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "thread_storage_unavailable"))?;
            let trusted = repository.as_ref().is_none_or(|repository| repository.trusted);
            (
                super::routes::thread_dir(&registry, &owner, id, workspace_id, repository.as_ref()),
                trusted,
                repository.is_some(),
            )
        };
        let profile = requested_profile.flatten().unwrap_or(if trusted {
            super::runner_tools::PermissionProfile::Auto
        } else {
            super::runner_tools::PermissionProfile::ReadOnly
        });
        tokio::fs::create_dir_all(&cwd).await.map_err(|_| api_error(axum::http::StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
        let client = registry.client().await.map_err(|_| api_error(axum::http::StatusCode::SERVICE_UNAVAILABLE, "runner_unavailable"))?;
        let mut effective_profile = profile;
        let mut disabled_tools = Vec::new();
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
                            disabled_tools = repo_config.disabled_tools;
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
            git: if attached {
                key.map(|key| super::repositories::GitAccess {
                    services: services.clone(), user: owner.to_owned(), key: key.clone(),
                })
            } else { None },
        })
    } else { None };
    let collab = key.map(|key| super::subagents::CollabContext {
        hub: hub.clone(), owner: owner.to_owned(), parent: id, key: key.clone(), provider: provider.clone(), workspace: workspace.clone(),
    });
    let search_backend = if chatbot_core::config::destination_is_eligible(privacy, PrivacyLevel::NonPrivate) {
        services.generation_deps().brave_client().map(|client| {
            Arc::new(crate::agent_search::BraveSearchBackend::new(client))
                as Arc<dyn chatbot_agent::builtin::SearchBackend>
        })
    } else {
        None
    };
    Ok(TurnBackend::Native(
        provider, workspace, Some(memories), collab, search_backend,
    ))
}

pub(super) async fn settings_for(
    hub: &ThreadHub,
    loaded: &Arc<LoadedThread>,
) -> Result<(ThreadSettings, PrivacyLevel), LogError> {
    let log = hub.log();
    let owner = loaded.owner.clone();
    let id = loaded.id;
    let run_key = loaded.run_key.clone();
    tokio::task::spawn_blocking(move || {
        let index = log.get_thread(&owner, id)?.ok_or(LogError::NotFound)?;
        let mut settings = ThreadSettings { model: String::new(), reasoning_effort: None, collaboration_mode: None, permission_profile: None, model_profile: None };
        for record in log.read(&owner, id, &run_key, 0, usize::MAX)? {
            let event = agent_thread::decode(id, &record).map_err(|_| LogError::Corrupt)?;
            match event.body {
                EventBody::ThreadStarted { thread } => settings = thread.settings,
                EventBody::ThreadSettingsChanged { settings: next } => settings = next,
                _ => {}
            }
        }
        Ok((settings, index.privacy))
    }).await.map_err(|error| LogError::Storage(error.to_string()))?
}

pub(super) async fn continue_turn(
    hub: &Arc<ThreadHub>,
    loaded: &Arc<LoadedThread>,
    backend: TurnBackend,
) -> Result<(), LogError> {
    let actor = loaded.actor(hub.log()).await?;
    let input = vec![agent_thread::UserInput::Text {
        text: "The previous turn was interrupted by a server restart. Continue the task from where it stopped.".into(),
    }];
    if actor.start_or_queue(input, backend, false).await.is_none() {
        tracing::warn!(thread = %loaded.id, "startup continuation could not be queued");
    }
    Ok(())
}
