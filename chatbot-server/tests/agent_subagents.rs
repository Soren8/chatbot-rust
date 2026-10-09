use chatbot_core::agent_thread::ThreadSummary;

#[test]
fn thread_summary_includes_subagent_parent_metadata() {
    let summary: ThreadSummary = serde_json::from_value(serde_json::json!({
        "id": "00000000-0000-0000-0000-000000000000",
        "runtime": "native",
        "privacy": "private",
        "custody": "attended",
        "settings": {"model":"local", "reasoning_effort":null, "collaboration_mode":null, "permission_profile":null},
        "status": "idle",
        "created_at_ms": 1,
        "updated_at_ms": 1,
        "parent_thread_id": "00000000-0000-0000-0000-000000000001",
        "agent_path": "/root/research"
    })).unwrap();
    assert_eq!(summary.agent_path.as_deref(), Some("/root/research"));
}

#[test]
fn native_subagent_tool_set_exposes_lifecycle_tools() {
    use chatbot_agent::registry::ToolHandler;
    use chatbot_server::threads::subagents::{CollabContext, handlers};
    use chatbot_agent::{client::{HttpModelClient, ProviderEndpoint, WireApi}, history::PromptCaps, model::WireOptions};
    use chatbot_core::{
        agent_log::{AgentLog, CustodyMode, NewThread, RuntimeKind, ThreadId},
        config::PrivacyLevel,
        enc_key::EncryptionKey,
    };
    use chatbot_server::threads::{hub::ThreadHub, provider::ResolvedProvider};
    use serde_json::json;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(AgentLog::open(dir.path()).unwrap());
    let key = EncryptionKey::from_header_value("subagent-tools-test").unwrap();
    let (parent, _) = log.create_thread(NewThread {
        owner: "alice".into(), conversation_id: None, runtime: RuntimeKind::Native,
        privacy: PrivacyLevel::Private, custody: CustodyMode::Attended,
        parent_thread_id: None, agent_path: None,
    }, &key, 1).unwrap();
    let (other, _) = log.create_thread(NewThread {
        owner: "alice".into(), conversation_id: None, runtime: RuntimeKind::Native,
        privacy: PrivacyLevel::Private, custody: CustodyMode::Attended,
        parent_thread_id: None, agent_path: None,
    }, &key, 1).unwrap();
    let context = CollabContext {
        hub: Arc::new(ThreadHub::new(log)),
        owner: "alice".into(),
        parent: parent.id,
        key,
        provider: ResolvedProvider {
            client: Arc::new(HttpModelClient::new(ProviderEndpoint::new(WireApi::ChatCompletions, "http://localhost"))),
            wire: WireOptions { model: "test".into(), supports_custom_tools: false, supports_reasoning_items: false, tool_results_as_user_messages: false },
            caps: PromptCaps { provider: "openai".into(), accepts_images: false, accepts_other_items: false, tool_output_token_cap: 1000 },
            context_window: None, compaction_limit: None, parallel_tool_calls: false,
            max_output_tokens: None, provider_name: "test".into(), reasoning_effort: None,
        },
        workspace: None,
    };
    let names: Vec<_> = handlers(context)
        .iter()
        .map(|handler| match handler.spec() {
            chatbot_agent::model::ToolSpec::Function { name, .. } => name,
            chatbot_agent::model::ToolSpec::Custom { name, .. } => name,
        })
        .collect();
    assert_eq!(names, ["spawn_agent", "wait_agent", "list_agents", "close_agent"]);
}
