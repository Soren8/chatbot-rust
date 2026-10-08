use chatbot_core::agent_thread::TokenUsage;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseItem {
    Message {
        id: Option<String>,
        role: Role,
        content: Vec<ContentItem>,
        phase: Option<MessagePhase>,
    },
    Reasoning {
        id: String,
        summary: Vec<String>,
        content: Option<Vec<String>>,
        encrypted: Option<String>,
        provider_signature: Option<String>,
    },
    FunctionCall {
        id: Option<String>,
        call_id: CallId,
        name: String,
        namespace: Option<String>,
        arguments: String,
    },
    FunctionCallOutput {
        call_id: CallId,
        output: ToolOutputPayload,
    },
    CustomToolCall {
        id: Option<String>,
        call_id: CallId,
        name: String,
        input: String,
    },
    CustomToolCallOutput {
        call_id: CallId,
        output: ToolOutputPayload,
    },
    WebSearchCall {
        id: Option<String>,
        action: WebSearchAction,
    },
    Compaction {
        summary: String,
        replaced_through: Ordinal,
    },
    Other(Value),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    Developer,
    User,
    Assistant,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessagePhase {
    Commentary,
    FinalAnswer,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ContentItem {
    InputText(String),
    InputImage(ImageRef),
    OutputText(String),
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImageRef {
    pub url: String,
    pub detail: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum ToolOutputPayload {
    Text(String),
    Items(Vec<ContentItem>),
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CallId(pub String);
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WebSearchAction(pub Value);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Ordinal(pub u64);
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolSpec {
    Function {
        name: String,
        description: Option<String>,
        parameters: Value,
        strict: bool,
    },
    Custom {
        name: String,
        description: Option<String>,
        grammar: String,
    },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Prompt {
    pub instructions: String,
    pub input: Vec<ResponseItem>,
    pub tools: Vec<ToolSpec>,
    pub parallel_tool_calls: bool,
    pub reasoning_effort: Option<String>,
    pub prompt_cache_key: Option<String>,
    pub max_output_tokens: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireOptions {
    pub model: String,
    pub supports_custom_tools: bool,
    pub supports_reasoning_items: bool,
    pub tool_results_as_user_messages: bool,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseEvent {
    Created,
    OutputItemAdded(ResponseItem),
    OutputItemDone(ResponseItem),
    OutputTextDelta {
        item_id: String,
        delta: String,
    },
    ReasoningSummaryDelta {
        item_id: String,
        summary_index: u32,
        delta: String,
    },
    ReasoningContentDelta {
        item_id: String,
        content_index: u32,
        delta: String,
    },
    ToolCallInputDelta {
        item_id: String,
        call_id: CallId,
        delta: String,
    },
    RateLimits(RateLimitSnapshot),
    Completed {
        response_id: Option<String>,
        usage: TokenUsage,
        end_turn: Option<bool>,
    },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RateLimitSnapshot {
    pub primary_used_percent: Option<f64>,
    pub resets_at_s: Option<u64>,
}
