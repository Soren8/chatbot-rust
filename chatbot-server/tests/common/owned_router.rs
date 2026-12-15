use std::{collections::HashMap, path::PathBuf, sync::Arc};

use axum::Router;
use chatbot_core::{
    account_service::AccountService,
    config::{PrivacyLevel, ProviderConfig, SearchProvidersConfig, TtsAccess},
    config_source::{ConfigSource, DestinationPolicy},
    session::{ChatService, ChatSessionStore},
    session_identity::HttpSessionStore,
};
use chatbot_server::{
    build_router_with_services,
    generation_deps::GenerationDeps,
    identity::RequestIdentity,
    policy::{RatePolicy, TtsPolicy, TtsSynthesis},
    services::AppServices,
};

/// Router whose every dimension (identity, chat/history, accounts, config,
/// rate budgets, generation, TTS) is owned and rooted in a temporary
/// directory, so requests touch no process-global store, config or `.env`.
/// The provider is the private `default` model with scripted fake chunks;
/// nothing listens on its or the voice endpoints.
pub struct OwnedRouter {
    pub root: tempfile::TempDir,
    pub app: Router,
    pub services: AppServices,
    pub identity: RequestIdentity,
    pub chat: ChatService,
    pub accounts: AccountService,
}

pub fn owned_provider() -> ProviderConfig {
    ProviderConfig {
        privacy_level: PrivacyLevel::Private,
        provider_name: "default".into(),
        provider_type: "openai".into(),
        tier: None,
        model_name: "fake".into(),
        context_size: Some(32768),
        base_url: "http://127.0.0.1:9/v1".into(),
        api_key: None,
        allowed_providers: Vec::new(),
        request_timeout: Some(5.0),
        rate_limit_retries: Some(0),
        rate_limit_max_wait_secs: None,
        search: false,
        xai_search: false,
        xai_zdr: false,
    }
}

/// [`owned_router_with`] with the given static root and no generation
/// customisation.
pub fn owned_router(static_root: PathBuf) -> OwnedRouter {
    owned_router_with(static_root, |generation| generation, |services| services)
}

/// Owned router; `generation` adjusts the fake generation deps (chunks,
/// delays) and `services` the composed services before the router is built.
pub fn owned_router_with(
    static_root: PathBuf,
    generation: impl FnOnce(GenerationDeps) -> GenerationDeps,
    services: impl FnOnce(AppServices) -> AppServices,
) -> OwnedRouter {
    let root = tempfile::tempdir().expect("owned router root");
    let provider = owned_provider();
    let config = ConfigSource::new(true, 3600, "system".into(), "http://127.0.0.1:9".into())
        .with_destination_policy(DestinationPolicy::from_providers(
            &[provider.clone()],
            &SearchProvidersConfig::default(),
            PrivacyLevel::Private,
            PrivacyLevel::Private,
        ));
    let identity = RequestIdentity::with_store_and_config(
        Arc::new(HttpSessionStore::new(3600)),
        config.clone(),
    );
    let accounts = AccountService::with_root_and_secret(root.path().to_owned(), "owned_router_secret");
    let chat = ChatService::with_storage_and_accounts(
        Arc::new(ChatSessionStore::new(3600, "system".into())),
        root.path().to_owned(),
        accounts.clone(),
    );
    let generation = generation(
        GenerationDeps::new(
            HashMap::from([("default".into(), provider)]),
            "default".into(),
            false,
            false,
            None,
        )
        .with_fake_chunks(vec!["fake reply".into()]),
    );
    let composed = services(
        AppServices::with_owned_stores(identity.clone())
            .with_chat_service(chat.clone())
            .with_account_service(accounts.clone())
            .with_config_source(config)
            .with_rate_policy(RatePolicy::new(0, 0))
            .with_generation_deps(generation)
            .with_tts_policy(TtsPolicy::new(
                TtsAccess::Anyone,
                "opus".into(),
                TtsSynthesis {
                    base_url: "http://127.0.0.1:9".into(),
                    api_key: None,
                    model: "kokoro".into(),
                    voice: None,
                    sample_rate: 24_000,
                    allowed_providers: Vec::new(),
                },
            )),
    );
    let app = build_router_with_services(static_root, composed.clone());
    OwnedRouter { root, app, services: composed, identity, chat, accounts }
}
