//! Narrow application services context (MOD-003 resource composition).
//!
//! One owned [`AppServices`] bundles the per-router resources that must stay
//! isolated together: the HTTP identity store, the TTS pending-token store,
//! the rate-limit counters, the chat service (session RAM mirror plus
//! durable history plus account-key/tier gates), the generation
//! dependencies (provider lookup plus thought defaults plus Brave client
//! plus home listing plus fake stream/search inputs), the policy handles
//! (rate budgets plus TTS access/codec/synthesis) and the request config
//! (CSRF, session timeout, default prompt, voice endpoint).
//! Production builds one at startup and clones it into every request via an
//! Axum `Extension` layer; the same identity value is also installed as the
//! legacy `RequestIdentity` extension so existing handlers keep working from
//! a single source.
//!
//! Compatibility: [`AppServices::global`] and [`AppServices::with_identity`]
//! and [`AppServices::with_owned_stores`] resolve the chat and account
//! dimensions to the existing process-global [`ChatService::global`] and
//! [`AccountService::global`] (lazy first-use timing untouched), the
//! generation dimension to [`GenerationDeps::global`], both policy
//! dimensions to live-global handles and the request config to the
//! live-global handle. Use
//! [`AppServices::with_chat_service`] to back a router with an explicit chat
//! service, [`AppServices::with_account_service`] for explicit accounts,
//! [`AppServices::with_generation_deps`] for explicit generation,
//! [`AppServices::with_rate_policy`] for explicit rate budgets,
//! [`AppServices::with_tts_policy`] for explicit TTS policy and
//! [`AppServices::with_config_source`] for explicit request config.
//!
//! Config-free state only, except the deliberate production root capture in
//! `run()`: token admission, rate windows, session mirrors, durable history
//! handles, and account roots/secrets live here. Live `app_config()` policy
//! stays process-global for compatibility contexts; owned routers resolve
//! CSRF, cookie secure/max-age, home rendering, STT proxying and deep-health
//! probing plus provider fake inputs through their explicit handles.

use std::sync::{Arc, Mutex};

use axum::http::Extensions;

use crate::threads::hub::ThreadHub;
use crate::runners::RunnerRegistry;
use chatbot_core::account_service::AccountService;
use chatbot_core::agent_connections::ConnectionService;
use chatbot_core::config_source::ConfigSource;
use chatbot_core::github_connections::GithubConnectionService;
use chatbot_core::workspaces::WorkspaceService;
use chatbot_core::rate_limit::{self, RateLimitExceeded, RateLimiter};
use chatbot_core::session::ChatService;

use crate::generation_deps::{summaries_from_live, GenerationDeps, ProviderSummary};
use crate::identity::RequestIdentity;
use crate::policy::{RatePolicy, TtsPolicy};
use crate::set_privacy_coordinator::SetPrivacyCoordinator;
use crate::tts::store::PendingTtsStore;

/// Coherent home-render inputs for one request: default prompt plus thought
/// defaults plus filtered model listing. Resolved through
/// [`AppServices::home_settings`] with a single live capture at most.
#[derive(Clone, Debug)]
pub struct HomeSettings {
    pub default_prompt: String,
    pub save_thoughts: bool,
    pub send_thoughts: bool,
    pub models: Vec<ProviderSummary>,
}

/// Owned router resources: one identity plus one pending-token store plus one
/// rate-limit counter set plus one chat service plus one account service plus
/// one generation handle plus one rate policy plus one TTS policy plus one
/// request config.
/// Cloned into every request; the inner stores stay shared via `Arc`.
#[derive(Clone)]
pub struct AppServices {
    identity: RequestIdentity,
    pending_tts: Option<Arc<PendingTtsStore>>,
    limiter: Option<Arc<Mutex<RateLimiter>>>,
    chat: ChatService,
    accounts: AccountService,
    connections: Option<ConnectionService>,
    agent_rules: Option<chatbot_core::agent_rules::AgentRulesService>,
    agent_memories: Option<chatbot_core::agent_memories::AgentMemoriesService>,
    agent_push: Option<chatbot_core::agent_push::AgentPushService>,
    push_sender: Arc<dyn crate::agent_push::PushSender>,
    agent_settings: Option<chatbot_core::agent_settings::AgentSettingsService>,
    github_connections: Option<GithubConnectionService>,
    workspaces: Option<WorkspaceService>,
    github_http: Option<Arc<dyn chatbot_core::github::GithubHttp + Send + Sync>>,
    github_api_base: String,
    github_git_base: String,
    github_app: Option<chatbot_core::github::GithubAppConfig>,
    thread_hub: Option<Arc<ThreadHub>>,
    runner_registry: Option<Arc<RunnerRegistry>>,
    connection_operations: Option<Arc<crate::agent_connections::ConnectionOperations>>,
    generation: GenerationDeps,
    rate_policy: RatePolicy,
    tts_policy: TtsPolicy,
    config: ConfigSource,
    set_privacy: SetPrivacyCoordinator,
    stt_receipts: Arc<crate::idempotency::SttReceipts>,
    thread_receipts: Arc<crate::threads::idempotency::ThreadReceipts>,
    generations: Arc<crate::generations::GenerationRegistry>,
}

impl AppServices {
    /// Compatibility context: the global identity plus the existing global
    /// TTS, limiter, chat, account, generation, and policy handles, with
    /// their lazy first-use timing untouched.
    pub fn global() -> Self {
        Self {
            identity: RequestIdentity::global(),
            pending_tts: None,
            limiter: None,
            chat: ChatService::global(),
            accounts: AccountService::global(),
            connections: None,
            agent_rules: None,
            agent_memories: None,
            agent_push: None,
            push_sender: Arc::new(crate::agent_push::NoopPushSender),
            agent_settings: None,
            github_connections: None,
            workspaces: None,
            github_http: None,
            github_api_base: "https://api.github.com".into(),
            github_git_base: "https://github.com".into(),
            github_app: None,
            thread_hub: None,
            runner_registry: None,
            connection_operations: None,
            generation: GenerationDeps::global(),
            rate_policy: RatePolicy::global(),
            tts_policy: TtsPolicy::global(),
            config: ConfigSource::global(),
            set_privacy: SetPrivacyCoordinator::default(),
            stt_receipts: Arc::new(crate::idempotency::SttReceipts::default()),
            thread_receipts: Arc::default(),
            generations: Arc::new(crate::generations::GenerationRegistry::default()),
        }
    }

    /// Compatibility context for an owned identity: TTS tokens, rate-limit
    /// counters, chat, accounts, generation, and both policies stay
    /// process-global. Prefer [`AppServices::with_owned_stores`] plus
    /// [`AppServices::with_chat_service`] and
    /// [`AppServices::with_account_service`] for fully independent routers.
    /// The request config is adopted from the identity so CSRF stays a single
    /// source.
    pub fn with_identity(identity: RequestIdentity) -> Self {
        let config = identity.config_source();
        Self {
            identity,
            pending_tts: None,
            limiter: None,
            chat: ChatService::global(),
            accounts: AccountService::global(),
            connections: None,
            agent_rules: None,
            agent_memories: None,
            agent_push: None,
            push_sender: Arc::new(crate::agent_push::NoopPushSender),
            agent_settings: None,
            github_connections: None,
            workspaces: None,
            github_http: None,
            github_api_base: "https://api.github.com".into(),
            github_git_base: "https://github.com".into(),
            github_app: None,
            thread_hub: None,
            runner_registry: None,
            connection_operations: None,
            generation: GenerationDeps::global(),
            rate_policy: RatePolicy::global(),
            tts_policy: TtsPolicy::global(),
            config,
            set_privacy: SetPrivacyCoordinator::default(),
            stt_receipts: Arc::new(crate::idempotency::SttReceipts::default()),
            thread_receipts: Arc::default(),
            generations: Arc::new(crate::generations::GenerationRegistry::default()),
        }
    }

    /// Fully owned context: `pending_tts` and `limiter` back this router
    /// only. Tokens admitted here are unknown elsewhere; counters are
    /// independent. Chat and accounts stay process-global for compatibility;
    /// use [`AppServices::with_chat_service`] and
    /// [`AppServices::with_account_service`] for explicit services.
    /// Crate-internal: external callers use
    /// [`AppServices::with_owned_stores`] so the narrow public surface never
    /// names the store types.
    fn new(
        identity: RequestIdentity,
        pending_tts: Arc<PendingTtsStore>,
        limiter: Arc<Mutex<RateLimiter>>,
    ) -> Self {
        let config = identity.config_source();
        Self {
            identity,
            pending_tts: Some(pending_tts),
            limiter: Some(limiter),
            chat: ChatService::global(),
            accounts: AccountService::global(),
            connections: None,
            agent_rules: None,
            agent_memories: None,
            agent_push: None,
            push_sender: Arc::new(crate::agent_push::NoopPushSender),
            agent_settings: None,
            github_connections: None,
            workspaces: None,
            github_http: None,
            github_api_base: "https://api.github.com".into(),
            github_git_base: "https://github.com".into(),
            github_app: None,
            thread_hub: None,
            runner_registry: None,
            connection_operations: None,
            generation: GenerationDeps::global(),
            rate_policy: RatePolicy::global(),
            tts_policy: TtsPolicy::global(),
            config,
            set_privacy: SetPrivacyCoordinator::default(),
            stt_receipts: Arc::new(crate::idempotency::SttReceipts::default()),
            thread_receipts: Arc::default(),
            generations: Arc::new(crate::generations::GenerationRegistry::default()),
        }
    }

    /// Fully owned context with fresh stores for `identity`.
    pub fn with_owned_stores(identity: RequestIdentity) -> Self {
        Self::new(
            identity,
            Arc::new(PendingTtsStore::new()),
            Arc::new(Mutex::new(RateLimiter::new())),
        )
    }

    /// Back this router with an explicit chat service (owned session mirror
    /// plus durable history plus account-key/tier gates). Consumes and
    /// returns `Self` so existing constructors keep their global-chat
    /// defaults while owned production and isolation tests opt in. The
    /// account dimension is unchanged; use
    /// [`AppServices::with_account_service`] to scope account HTTP as well.
    pub fn with_chat_service(mut self, chat: ChatService) -> Self {
        self.chat = chat;
        self
    }

    /// Back this router with an explicit account service (owned user and
    /// remember stores). Consumes and returns `Self` so existing constructors
    /// keep their global-account defaults while owned production and
    /// isolation tests opt in.
    pub fn with_account_service(mut self, accounts: AccountService) -> Self {
        self.accounts = accounts;
        self
    }

    /// Back this router with an explicit thread hub.
    pub fn with_thread_hub(mut self, thread_hub: Arc<ThreadHub>) -> Self {
        if let Some(store) = &self.agent_push {
            thread_hub.configure_push(store.clone(), self.push_sender.clone());
        }
        self.thread_hub = Some(thread_hub);
        self
    }

    pub(crate) fn thread_hub(&self) -> Option<&Arc<ThreadHub>> {
        self.thread_hub.as_ref()
    }

    pub fn with_runner_registry(mut self, registry: Arc<RunnerRegistry>) -> Self {
        self.runner_registry = Some(registry);
        self
    }

    pub fn runner_registry(&self) -> Option<&Arc<RunnerRegistry>> {
        self.runner_registry.as_ref()
    }

    /// Back this router with an owned connection store; compatibility contexts
    /// have no connection store until explicitly configured.
    pub fn with_connection_service(mut self, connections: ConnectionService) -> Self {
        self.connections = Some(connections);
        self.connection_operations = Some(Arc::new(
            crate::agent_connections::ConnectionOperations::default(),
        ));
        self
    }

    pub(crate) fn connection_operations(
        &self,
    ) -> Option<&crate::agent_connections::ConnectionOperations> {
        self.connection_operations.as_deref()
    }

    pub fn with_connection_receipt_clock(
        mut self,
        clock: Arc<dyn chatbot_core::operation_receipt::ReceiptClock>,
    ) -> Self {
        if let Some(operations) = self.connection_operations.as_mut() {
            Arc::get_mut(operations)
                .expect("configure before cloning services")
                .clock = clock;
        }
        self
    }

    pub(crate) fn connections(&self) -> Option<&ConnectionService> {
        self.connections.as_ref()
    }

    pub fn with_push_sender(mut self, sender: Arc<dyn crate::agent_push::PushSender>) -> Self {
        self.push_sender = sender.clone();
        if let (Some(hub), Some(store)) = (&self.thread_hub, &self.agent_push) {
            hub.configure_push(store.clone(), sender);
        }
        self
    }

    pub(crate) fn push_sender(&self) -> Arc<dyn crate::agent_push::PushSender> {
        self.push_sender.clone()
    }

    pub fn with_agent_push_service(mut self, push: chatbot_core::agent_push::AgentPushService) -> Self {
        if let Some(hub) = &self.thread_hub {
            hub.configure_push(push.clone(), self.push_sender.clone());
        }
        self.agent_push = Some(push);
        self
    }

    pub(crate) fn agent_push(&self) -> Option<&chatbot_core::agent_push::AgentPushService> {
        self.agent_push.as_ref()
    }

    pub fn with_agent_rules_service(mut self, rules: chatbot_core::agent_rules::AgentRulesService) -> Self {
        self.agent_rules = Some(rules);
        self
    }

    pub(crate) fn agent_rules(&self) -> Option<&chatbot_core::agent_rules::AgentRulesService> {
        self.agent_rules.as_ref()
    }

    pub fn with_agent_memories_service(mut self, memories: chatbot_core::agent_memories::AgentMemoriesService) -> Self {
        self.agent_memories = Some(memories);
        self
    }

    pub(crate) fn agent_memories(&self) -> Option<&chatbot_core::agent_memories::AgentMemoriesService> {
        self.agent_memories.as_ref()
    }

    pub fn with_agent_settings_service(mut self, settings: chatbot_core::agent_settings::AgentSettingsService) -> Self {
        self.agent_settings = Some(settings);
        self
    }

    pub(crate) fn agent_settings(&self) -> Option<&chatbot_core::agent_settings::AgentSettingsService> {
        self.agent_settings.as_ref()
    }

    pub fn with_github_connection_service(mut self, connections: GithubConnectionService) -> Self {
        self.github_connections = Some(connections);
        self
    }

    pub(crate) fn github_connections(&self) -> Option<&GithubConnectionService> {
        self.github_connections.as_ref()
    }

    pub fn with_workspace_service(mut self, workspaces: WorkspaceService) -> Self {
        self.workspaces = Some(workspaces);
        self
    }

    pub(crate) fn workspaces(&self) -> Option<&WorkspaceService> {
        self.workspaces.as_ref()
    }

    pub fn with_github_http(
        mut self,
        http: Option<Arc<dyn chatbot_core::github::GithubHttp + Send + Sync>>,
        api_base: String,
    ) -> Self {
        self.github_http = http;
        self.github_api_base = api_base;
        self
    }

    pub(crate) fn github_http(&self) -> Arc<dyn chatbot_core::github::GithubHttp + Send + Sync> {
        self.github_http
            .clone()
            .unwrap_or_else(|| Arc::new(chatbot_core::github::ReqwestGithubHttp::default()))
    }

    pub(crate) fn github_api_base(&self) -> &str {
        &self.github_api_base
    }

    /// Base URL that `{owner}/{name}.git` clone URLs are built on.
    pub fn with_github_git_base(mut self, git_base: String) -> Self {
        self.github_git_base = git_base;
        self
    }

    pub(crate) fn github_git_base(&self) -> &str {
        &self.github_git_base
    }

    pub fn with_github_app(mut self, app: Option<chatbot_core::github::GithubAppConfig>) -> Self {
        self.github_app = app;
        self
    }

    pub(crate) fn github_app(&self) -> Option<&chatbot_core::github::GithubAppConfig> {
        self.github_app.as_ref()
    }

    /// Back this router with explicit generation dependencies. Consumes and
    /// returns `Self` so existing constructors keep their global handle while
    /// owned routers opt in.
    pub fn with_generation_deps(mut self, generation: GenerationDeps) -> Self {
        self.generation = generation;
        self
    }

    /// Back this router with explicit rate budgets. Consumes and returns
    /// `Self` so existing constructors keep live-global budgets while owned
    /// routers opt in. Only the budgets are owned here; the counters stay in
    /// the owned/global limiter dimension.
    pub fn with_rate_policy(mut self, rate_policy: RatePolicy) -> Self {
        self.rate_policy = rate_policy;
        self
    }

    /// Back this router with an explicit TTS policy (access, codec,
    /// synthesis inputs, endpoints). Consumes and returns `Self` so existing
    /// constructors keep live-global policy while owned routers opt in.
    pub fn with_tts_policy(mut self, tts_policy: TtsPolicy) -> Self {
        self.tts_policy = tts_policy;
        self
    }

    /// Back this router with an explicit request config (CSRF, session
    /// timeout, default prompt, voice endpoint). Consumes and returns `Self`
    /// so existing constructors keep live-global config while owned routers
    /// opt in. The router identity is updated to the same config so CSRF
    /// validation stays a single source; an explicit CSRF override on the
    /// identity still wins.
    pub fn with_config_source(mut self, config: ConfigSource) -> Self {
        self.identity = self.identity.clone().with_config_source(config.clone());
        self.config = config;
        self
    }

    /// The single identity for this router; the same value is installed as
    /// the legacy `RequestIdentity` extension.
    pub fn identity(&self) -> &RequestIdentity {
        &self.identity
    }

    /// The single chat service for this router: prepare/finalize, durable
    /// history, session mirror, key/tier gates, and generation leases all
    /// resolve through this handle. Compatibility contexts return the global
    /// handle; owned routers return their explicit service.
    pub fn chat(&self) -> &ChatService {
        &self.chat
    }

    /// The single account service for this router: user and remember stores
    /// open through this handle. Compatibility contexts return the global
    /// handle; owned routers return their explicit service.
    pub fn accounts(&self) -> &AccountService {
        &self.accounts
    }

    /// The generation dependencies for this router. Compatibility contexts
    /// return the global handle, which reads live globals as needed; owned
    /// routers return their explicit handle.
    pub fn generation_deps(&self) -> GenerationDeps {
        self.generation.clone()
    }

    /// The rate budgets for this router. Compatibility contexts return the
    /// global handle, which reads live config on each call; owned routers
    /// return their explicit budgets.
    pub fn rate_policy(&self) -> RatePolicy {
        self.rate_policy.clone()
    }

    /// The TTS policy for this router. Compatibility contexts return the
    /// global handle, which resolves from live config on each call; owned
    /// routers return their explicit policy.
    pub fn tts_policy(&self) -> TtsPolicy {
        self.tts_policy.clone()
    }

    /// The request config for this router. Compatibility contexts return the
    /// global handle, which reads live config on each call; owned routers
    /// return their explicit values.
    pub fn config_source(&self) -> ConfigSource {
        self.config.clone()
    }

    pub(crate) fn stt_receipts(&self) -> Arc<crate::idempotency::SttReceipts> {
        self.stt_receipts.clone()
    }

    pub(crate) fn thread_receipts(&self) -> Arc<crate::threads::idempotency::ThreadReceipts> {
        self.thread_receipts.clone()
    }

    pub(crate) fn generations(&self) -> Arc<crate::generations::GenerationRegistry> {
        self.generations.clone()
    }

    pub fn with_generation_timing(mut self, timing: crate::generations::GenerationTiming) -> Self {
        Arc::get_mut(&mut self.generations)
            .expect("configure before cloning services")
            .timing = timing;
        self
    }

    pub(crate) fn set_privacy(&self) -> SetPrivacyCoordinator {
        self.set_privacy.clone()
    }

    pub fn with_set_privacy_coordinator(mut self, coordinator: SetPrivacyCoordinator) -> Self {
        self.set_privacy = coordinator;
        self
    }

    /// Coherent home-render settings for `user_tier`: default prompt plus
    /// thought defaults plus filtered models. Captures one live
    /// [`chatbot_core::config::AppConfig`] at most: fully owned routers read
    /// no global config, while any global dimension blends from that single
    /// capture instead of three separate reads. Matches the original one
    /// coherent capture for prompt/thoughts/models.
    pub fn home_settings(&self, user_tier: &str) -> HomeSettings {
        if self.generation.is_owned() && self.config.is_owned() {
            let (save_thoughts, send_thoughts) = self
                .generation
                .owned_thoughts_defaults()
                .expect("owned thoughts");
            let models = self
                .generation
                .owned_provider_summaries(user_tier)
                .expect("owned models");
            let default_prompt = self
                .config
                .owned_default_system_prompt()
                .expect("owned prompt");
            return HomeSettings {
                default_prompt,
                save_thoughts,
                send_thoughts,
                models,
            };
        }
        let live = chatbot_core::config::app_config();
        let (save_thoughts, send_thoughts) = self
            .generation
            .owned_thoughts_defaults()
            .unwrap_or((live.save_thoughts, live.send_thoughts));
        let models = self
            .generation
            .owned_provider_summaries(user_tier)
            .unwrap_or_else(|| summaries_from_live(&live, user_tier));
        let default_prompt = self
            .config
            .owned_default_system_prompt()
            .unwrap_or_else(|| live.default_system_prompt.clone());
        HomeSettings {
            default_prompt,
            save_thoughts,
            send_thoughts,
            models,
        }
    }

    /// Purge step for the background task, returning
    /// `(http_removed, chat_removed)`. Composes this router's HTTP store with
    /// this router's chat sessions, so a fully owned router never initializes
    /// or purges the unrelated global HTTP/chat stores. The remember store
    /// purges separately through [`AppServices::purge_remember_for_background`].
    pub fn purge_for_background(&self) -> (usize, usize) {
        let http_removed = self.identity.purge_http_for_background();
        let chat_removed = self.chat.purge_expired_chat_sessions();
        (http_removed, chat_removed)
    }

    /// History-cache purge step for the background task; never opens history.
    pub fn purge_history_cache_for_background(&self) -> usize {
        self.chat.purge_expired_history_cache()
    }

    /// Remember purge step for the background task. Opens this router's
    /// remember store per call, so a fully owned router never initializes the
    /// unrelated global remember store.
    pub fn purge_remember_for_background(&self) -> usize {
        self.accounts.purge_remember_expired()
    }

    /// Pending-token store for all three TTS endpoints. Owned when present,
    /// otherwise the existing process-global store. Crate-internal; the
    /// public surface stays narrow.
    pub(crate) fn pending_tts(&self) -> &PendingTtsStore {
        match &self.pending_tts {
            Some(store) => store.as_ref(),
            None => crate::tts::global_pending_store(),
        }
    }

    /// Rate-limit check against this router's counters, or the
    /// process-global limiter for compatibility contexts. Limits arrive from
    /// this router's [`AppServices::rate_policy`] at the middleware call
    /// site; only the counters are owned here.
    /// Crate-internal; handlers reach it through the middleware.
    pub(crate) fn check_rate_limit(
        &self,
        key: &str,
        per_user_limit: u32,
        global_limit: u32,
    ) -> Result<(), RateLimitExceeded> {
        match &self.limiter {
            Some(limiter) => limiter
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .check(key, per_user_limit, global_limit),
            None => rate_limit::check(key, per_user_limit, global_limit),
        }
    }

    /// Resolve the services installed by the router layer. Panics when the
    /// route was built without them — a construction bug, never a client
    /// error. All public constructors install them.
    pub fn from_extensions(extensions: &Extensions) -> Self {
        extensions.get::<AppServices>().cloned().expect(
            "app services extension missing; build the router with \
             build_router(), build_router_with_identity(), or \
             build_router_with_services()",
        )
    }
}
