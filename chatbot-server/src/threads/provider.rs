use chatbot_agent::{
    client::{HttpModelClient, ModelClient, ProviderEndpoint, WireApi},
    history::PromptCaps,
    model::WireOptions,
};
use chatbot_core::{
    agent_thread::ThreadSettings,
    config::{destination_is_eligible, PrivacyLevel, ProviderConfig},
};
use std::sync::Arc;

#[derive(Clone)]
pub struct ResolvedProvider {
    pub client: Arc<dyn ModelClient>,
    pub wire: WireOptions,
    pub caps: PromptCaps,
    pub context_window: Option<u64>,
    pub compaction_limit: Option<u64>,
    pub parallel_tool_calls: bool,
    pub max_output_tokens: Option<u32>,
    pub provider_name: String,
    pub reasoning_effort: Option<String>,
}

pub fn resolve(
    config: ProviderConfig,
    settings: &ThreadSettings,
    privacy: PrivacyLevel,
) -> Result<ResolvedProvider, &'static str> {
    if !destination_is_eligible(privacy, config.privacy_level) {
        return Err("privacy_denied");
    }
    let wire_api = match config.agent.wire_api.as_deref() {
        Some("responses") => WireApi::Responses,
        Some("chat_completions") => WireApi::ChatCompletions,
        Some("messages") => WireApi::Messages,
        Some(_) => return Err("unsupported_wire_api"),
        None => match config.provider_type.as_str() {
            "openai" => WireApi::ChatCompletions,
            "xai" => WireApi::Responses,
            "anthropic" => WireApi::Messages,
            _ => return Err("unsupported_provider"),
        },
    };
    let endpoint = ProviderEndpoint {
        wire_api,
        base_url: config.base_url.clone(),
        api_key: config.api_key.clone(),
        extra_headers: Vec::new(),
        stream_idle_timeout: std::time::Duration::from_secs(
            config.request_timeout.unwrap_or(300.0).max(1.0) as u64,
        ),
    };
    let context_window = config
        .agent
        .context_window
        .or(config.context_size.map(u64::from));
    let compaction_limit = chatbot_agent::history::compaction_limit(
        context_window,
        config.agent.auto_compact_token_limit,
    );
    Ok(ResolvedProvider {
        client: Arc::new(HttpModelClient::new(endpoint)),
        wire: WireOptions {
            model: config.model_name.clone(),
            supports_custom_tools: config.agent.supports_custom_tools,
            supports_reasoning_items: config.agent.supports_reasoning_items,
            tool_results_as_user_messages: wire_api == WireApi::Messages,
        },
        caps: PromptCaps {
            provider: config.provider_type.clone(),
            accepts_images: true,
            accepts_other_items: true,
            tool_output_token_cap: 20_000,
        },
        context_window,
        compaction_limit,
        parallel_tool_calls: config.agent.supports_parallel_tool_calls,
        max_output_tokens: config.agent.max_output_tokens,
        provider_name: config.provider_name,
        reasoning_effort: settings.reasoning_effort.clone(),
    })
}
