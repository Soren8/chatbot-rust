use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

use chatbot_agent::{
    client::{ModelClient, ModelError, ResponseStream, StreamFuture},
    history::{HistoryEntry, PromptCaps},
    model::{
        ContentItem, MessagePhase, Prompt, ResponseEvent, ResponseItem, Role, ToolOutputPayload,
        ToolSpec, WireOptions,
    },
    sink::{EventSink, SinkFuture},
    tools::{ToolFuture, ToolInvocation, ToolResult, ToolRouter},
    turn::{TurnConfig, TurnDeps},
};
use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{EventBody, TokenUsage, UserInput},
};
use futures_util::stream;
use tokio_util::sync::CancellationToken;

pub struct ScriptedClient {
    scripts: Mutex<VecDeque<Result<Vec<Result<ResponseEvent, ModelError>>, ModelError>>>,
    pub prompts: Mutex<Vec<Prompt>>,
}

impl ScriptedClient {
    pub fn new(scripts: Vec<Result<Vec<Result<ResponseEvent, ModelError>>, ModelError>>) -> Self {
        Self {
            scripts: Mutex::new(scripts.into()),
            prompts: Mutex::new(Vec::new()),
        }
    }
}

impl ModelClient for ScriptedClient {
    fn stream<'a>(&'a self, prompt: &'a Prompt, _: &'a WireOptions) -> StreamFuture<'a> {
        Box::pin(async move {
            self.prompts.lock().unwrap().push(prompt.clone());
            let script = self
                .scripts
                .lock()
                .unwrap()
                .pop_front()
                .expect("missing script")?;
            Ok(Box::pin(stream::iter(script)) as ResponseStream)
        })
    }
}

#[derive(Default)]
pub struct RecordingSink {
    pub events: Mutex<Vec<EventBody>>,
    pub records: Mutex<Vec<HistoryEntry>>,
}

impl EventSink for RecordingSink {
    fn emit<'a>(&'a self, _: TurnId, events: Vec<EventBody>) -> SinkFuture<'a> {
        Box::pin(async move {
            self.events.lock().unwrap().extend(events);
            Ok(())
        })
    }

    fn record<'a>(
        &'a self,
        _: TurnId,
        history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(async move {
            self.records.lock().unwrap().extend(history);
            self.events.lock().unwrap().extend(events);
            Ok(())
        })
    }

    fn replace<'a>(
        &'a self,
        _: TurnId,
        history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(async move {
            *self.records.lock().unwrap() = history;
            self.events.lock().unwrap().extend(events);
            Ok(())
        })
    }
}

pub struct FakeTools;
impl ToolRouter for FakeTools {
    fn specs(&self) -> Vec<ToolSpec> {
        Vec::new()
    }
    fn is_parallel_safe(&self, _: &str) -> bool {
        true
    }
    fn dispatch(
        &self,
        call: ToolInvocation,
        _: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        Box::pin(async move {
            if call.name == "slow" {
                tokio::select! {
                    _ = cancel.cancelled() => ToolResult { output: ToolOutputPayload::Text("aborted".into()), success: false },
                    _ = tokio::time::sleep(Duration::from_millis(50)) => ToolResult { output: ToolOutputPayload::Text("done".into()), success: true },
                }
            } else {
                ToolResult {
                    output: ToolOutputPayload::Text("done".into()),
                    success: true,
                }
            }
        })
    }
}

pub fn setup(
    scripts: Vec<Result<Vec<Result<ResponseEvent, ModelError>>, ModelError>>,
) -> (
    TurnConfig,
    TurnDeps,
    Arc<ScriptedClient>,
    Arc<RecordingSink>,
) {
    let client = Arc::new(ScriptedClient::new(scripts));
    let sink = Arc::new(RecordingSink::default());
    let config = TurnConfig {
        turn_id: TurnId::new(),
        ordinal: 1,
        model: "model".into(),
        instructions: "instructions".into(),
        wire: WireOptions {
            model: "model".into(),
            supports_custom_tools: true,
            supports_reasoning_items: true,
            tool_results_as_user_messages: false,
        },
        caps: PromptCaps {
            provider: "test".into(),
            accepts_images: true,
            accepts_other_items: true,
            tool_output_token_cap: 10_000,
        },
        parallel_tool_calls: true,
        reasoning_effort: None,
        prompt_cache_key: None,
        max_output_tokens: None,
        compaction_limit: None,
        max_stream_retries: 1,
        retry_base_delay: Duration::from_millis(1),
        retry_max_delay: Duration::from_millis(5),
        max_steps: 20,
        context: Vec::new(),
    };
    let deps = TurnDeps {
        client: client.clone(),
        tools: Arc::new(FakeTools),
        sink: sink.clone(),
        now_ms: Arc::new(|| 1_000),
        stop: None,
    };
    (config, deps, client, sink)
}

pub fn completed() -> ResponseEvent {
    ResponseEvent::Completed {
        response_id: None,
        usage: TokenUsage {
            input: 2,
            output: 3,
            ..TokenUsage::default()
        },
        end_turn: Some(true),
    }
}

pub fn message(text: &str) -> ResponseEvent {
    ResponseEvent::OutputItemDone(ResponseItem::Message {
        id: Some("m_0".into()),
        role: Role::Assistant,
        content: vec![ContentItem::OutputText(text.into())],
        phase: Some(MessagePhase::FinalAnswer),
    })
}

pub fn input() -> Vec<UserInput> {
    vec![UserInput::Text {
        text: "hello".into(),
    }]
}
