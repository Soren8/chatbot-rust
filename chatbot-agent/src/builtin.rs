use std::{
    collections::HashSet,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};

use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{
        EventBody, ItemId, ItemStatus, PlanStep, PlanStepStatus, SearchResultSummary, ThreadItem,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::{
    model::{ToolOutputPayload, ToolSpec},
    registry::ToolHandler,
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolPayload, ToolResult},
};

fn function_spec(name: &str, description: &str, parameters: Value) -> ToolSpec {
    ToolSpec::Function {
        name: name.into(),
        description: Some(description.into()),
        parameters,
        strict: false,
    }
}

pub struct UpdatePlanTool {
    started_turns: Arc<Mutex<HashSet<TurnId>>>,
}
impl UpdatePlanTool {
    pub fn new() -> Self {
        Self {
            started_turns: Arc::new(Mutex::new(HashSet::new())),
        }
    }
}
impl Default for UpdatePlanTool {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgs {
    explanation: Option<String>,
    plan: Vec<PlanArgsStep>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgsStep {
    step: String,
    status: PlanStepStatus,
}

impl ToolHandler for UpdatePlanTool {
    fn spec(&self) -> ToolSpec {
        function_spec(
            "update_plan",
            "Update the current task plan",
            json!({"type":"object","required":["plan"],"properties":{"explanation":{"type":"string"},"plan":{"type":"array","items":{"type":"object","required":["step","status"],"properties":{"step":{"type":"string"},"status":{"type":"string","enum":["pending","in_progress","completed"]}},"additionalProperties":false}}},"additionalProperties":false}),
        )
    }
    fn parallel_safe(&self) -> bool {
        false
    }
    fn handle(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        _: CancellationToken,
    ) -> ToolFuture {
        let started_turns = self.started_turns.clone();
        Box::pin(async move {
            let args = match &call.payload {
                ToolPayload::Function { arguments } => serde_json::from_str::<PlanArgs>(arguments),
                _ => return failure("update_plan requires function arguments"),
            };
            let args = match args {
                Ok(args) => args,
                Err(error) => return failure(format!("invalid update_plan arguments: {error}")),
            };
            if args
                .plan
                .iter()
                .filter(|step| step.status == PlanStepStatus::InProgress)
                .count()
                > 1
            {
                return failure("update_plan allows at most one in_progress step");
            }
            let existed = {
                let mut turns = started_turns.lock().expect("plan turn set poisoned");
                !turns.insert(call.turn_id)
            };
            let id = ItemId(format!("{}:plan", call.turn_id));
            let item = ThreadItem::Plan {
                id: id.clone(),
                explanation: args.explanation,
                steps: args
                    .plan
                    .into_iter()
                    .map(|s| PlanStep {
                        step: s.step,
                        status: s.status,
                    })
                    .collect(),
            };
            let event = if existed {
                EventBody::ItemUpdated { item }
            } else {
                EventBody::ItemStarted { item }
            };
            if let Err(error) = sink.emit(call.turn_id, vec![event]).await {
                return failure(error.to_string());
            }
            ToolResult {
                output: ToolOutputPayload::Text("Plan updated".into()),
                success: true,
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Freshness {
    Day,
    Week,
    Month,
    Year,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSearchQuery {
    pub query: String,
    pub count: Option<u8>,
    pub freshness: Option<Freshness>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResponse {
    pub text: String,
    pub results: Vec<SearchResultSummary>,
}

pub trait SearchBackend: Send + Sync {
    fn search(
        &self,
        query: WebSearchQuery,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<SearchResponse, String>> + Send>>;
}

pub struct WebSearchTool {
    backend: Arc<dyn SearchBackend>,
}
impl WebSearchTool {
    pub fn new(backend: Arc<dyn SearchBackend>) -> Self {
        Self { backend }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    query: String,
    count: Option<u8>,
    freshness: Option<Freshness>,
}

impl ToolHandler for WebSearchTool {
    fn spec(&self) -> ToolSpec {
        function_spec(
            "web_search",
            "Search the web",
            json!({"type":"object","required":["query"],"properties":{"query":{"type":"string"},"count":{"type":"integer","minimum":1,"maximum":10},"freshness":{"type":"string","enum":["day","week","month","year"]}},"additionalProperties":false}),
        )
    }
    fn parallel_safe(&self) -> bool {
        true
    }
    fn handle(
        &self,
        call: ToolInvocation,
        sink: Arc<dyn EventSink>,
        cancel: CancellationToken,
    ) -> ToolFuture {
        let backend = self.backend.clone();
        Box::pin(async move {
            let args = match &call.payload {
                ToolPayload::Function { arguments } => {
                    serde_json::from_str::<SearchArgs>(arguments)
                }
                _ => return failure("web_search requires function arguments"),
            };
            let args = match args {
                Ok(args)
                    if !args.query.trim().is_empty()
                        && args.count.is_none_or(|n| (1..=10).contains(&n)) =>
                {
                    args
                }
                Ok(_) => return failure("invalid web_search arguments"),
                Err(error) => return failure(format!("invalid web_search arguments: {error}")),
            };
            let id = ItemId(format!("{}:web_search:{}", call.turn_id, call.call_id.0));
            let started = ThreadItem::WebSearch {
                id: id.clone(),
                query: args.query.clone(),
                results: Vec::new(),
                status: ItemStatus::InProgress,
            };
            if let Err(error) = sink
                .emit(call.turn_id, vec![EventBody::ItemStarted { item: started }])
                .await
            {
                return failure(error.to_string());
            }
            let query = args.query.clone();
            let result = tokio::select! { _ = cancel.cancelled() => Err("web_search cancelled".to_string()), result = backend.search(WebSearchQuery { query: query.clone(), count: args.count, freshness: args.freshness }, cancel.clone()) => result };
            let (text, results, status) = match result {
                Ok(response) => (
                    cap_utf8(&response.text, 8_000),
                    response.results,
                    ItemStatus::Completed,
                ),
                Err(error) => (error, Vec::new(), ItemStatus::Failed),
            };
            let completed = ThreadItem::WebSearch {
                id,
                query,
                results,
                status,
            };
            let _ = sink
                .emit(
                    call.turn_id,
                    vec![EventBody::ItemCompleted { item: completed }],
                )
                .await;
            ToolResult {
                output: ToolOutputPayload::Text(text),
                success: status == ItemStatus::Completed,
            }
        })
    }
}

fn cap_utf8(text: &str, cap: usize) -> String {
    if text.len() <= cap {
        text.to_owned()
    } else {
        let mut end = cap;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].to_owned()
    }
}
fn failure(message: impl Into<String>) -> ToolResult {
    ToolResult {
        output: ToolOutputPayload::Text(message.into()),
        success: false,
    }
}
