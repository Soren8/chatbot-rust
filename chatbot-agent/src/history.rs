//! Per-thread model history (agent-loop.md §5).

use chatbot_core::agent_thread::TokenUsage;

use crate::model::ResponseItem;

/// What the next request's model can accept; drives `for_prompt` normalization.
#[derive(Debug, Clone, PartialEq)]
pub struct PromptCaps {
    /// Provider identity reasoning items must match to be replayed (e.g. "openai", "anthropic").
    pub provider: String,
    pub accepts_images: bool,
    pub accepts_other_items: bool,
    /// Per-item cap for tool outputs, in estimated tokens.
    pub tool_output_token_cap: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ContextManager {
    items: Vec<HistoryEntry>,
    last_usage: Option<TokenUsage>,
    items_at_last_usage: usize,
}

/// A history item plus the provider that produced it (reasoning items only replay to it).
#[derive(Debug, Clone, PartialEq)]
pub struct HistoryEntry {
    pub item: ResponseItem,
    pub provider: Option<String>,
}

impl ContextManager {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_items(items: Vec<HistoryEntry>) -> Self {
        Self {
            items,
            last_usage: None,
            items_at_last_usage: 0,
        }
    }
    pub fn record(&mut self, items: impl IntoIterator<Item = HistoryEntry>) {
        self.items.extend(items);
    }
    pub fn replace(&mut self, items: Vec<HistoryEntry>) {
        self.items = items;
        self.last_usage = None;
        self.items_at_last_usage = 0;
    }
    pub fn entries(&self) -> &[HistoryEntry] {
        &self.items
    }
    /// Normalized copy for the next request (§5.2); never written back.
    pub fn for_prompt(&self, caps: &PromptCaps) -> Vec<ResponseItem> {
        let mut items = Vec::new();
        for entry in &self.items {
            if matches!(entry.item, ResponseItem::Reasoning { .. })
                && entry.provider.as_deref() != Some(caps.provider.as_str())
            {
                continue;
            }
            if matches!(entry.item, ResponseItem::Other(_)) && !caps.accepts_other_items {
                continue;
            }
            let mut item = entry.item.clone();
            if !caps.accepts_images {
                replace_images(&mut item);
            }
            truncate_tool_output(&mut item, caps.tool_output_token_cap);
            items.push(item);
        }

        let mut normalized = Vec::new();
        let mut pending_calls: Vec<(crate::model::CallId, bool)> = Vec::new();
        for (index, item) in items.iter().enumerate() {
            match item {
                ResponseItem::FunctionCall { call_id, .. } => {
                    let has_output = items[index + 1..].iter().any(|later| {
                        matches!(later, ResponseItem::FunctionCallOutput { call_id: output_id, .. } if output_id == call_id)
                    });
                    pending_calls.push((call_id.clone(), false));
                    normalized.push(item.clone());
                    if !has_output {
                        normalized.push(ResponseItem::FunctionCallOutput {
                            call_id: call_id.clone(),
                            output: crate::model::ToolOutputPayload::Text("aborted".to_owned()),
                        });
                        pending_calls.pop();
                    }
                }
                ResponseItem::CustomToolCall { call_id, .. } => {
                    let has_output = items[index + 1..].iter().any(|later| {
                        matches!(later, ResponseItem::CustomToolCallOutput { call_id: output_id, .. } if output_id == call_id)
                    });
                    pending_calls.push((call_id.clone(), true));
                    normalized.push(item.clone());
                    if !has_output {
                        normalized.push(ResponseItem::CustomToolCallOutput {
                            call_id: call_id.clone(),
                            output: crate::model::ToolOutputPayload::Text("aborted".to_owned()),
                        });
                        pending_calls.pop();
                    }
                }
                ResponseItem::FunctionCallOutput { call_id, .. } => {
                    if let Some(position) = pending_calls
                        .iter()
                        .rposition(|(pending_id, custom)| pending_id == call_id && !custom)
                    {
                        pending_calls.remove(position);
                        normalized.push(item.clone());
                    }
                }
                ResponseItem::CustomToolCallOutput { call_id, .. } => {
                    if let Some(position) = pending_calls
                        .iter()
                        .rposition(|(pending_id, custom)| pending_id == call_id && *custom)
                    {
                        pending_calls.remove(position);
                        normalized.push(item.clone());
                    }
                }
                _ => normalized.push(item.clone()),
            }
        }
        normalized
    }
    /// Record the provider-reported usage of the request that saw all current items.
    pub fn set_last_usage(&mut self, usage: TokenUsage) {
        self.last_usage = Some(usage);
        self.items_at_last_usage = self.items.len();
    }
    /// Reported input+output of the last request plus 4-bytes-per-token estimates since (§5.3).
    pub fn estimated_tokens(&self) -> u64 {
        let base = self
            .last_usage
            .as_ref()
            .map_or(0, |usage| usage.input + usage.output);
        let item_start = if self.last_usage.is_some() {
            self.items_at_last_usage.min(self.items.len())
        } else {
            0
        };
        base + estimate_items(&self.items[item_start..])
    }
}

/// `min(auto_compact_token_limit, context_window * 9 / 10)`.
pub fn compaction_limit(
    context_window: Option<u64>,
    auto_compact_token_limit: Option<u64>,
) -> Option<u64> {
    match (context_window, auto_compact_token_limit) {
        (Some(window), Some(limit)) => Some(limit.min(((window as u128 * 9) / 10) as u64)),
        (Some(window), None) => Some(((window as u128 * 9) / 10) as u64),
        (None, Some(limit)) => Some(limit),
        (None, None) => None,
    }
}

fn estimate_items(items: &[HistoryEntry]) -> u64 {
    items.iter().map(|entry| estimate_item(&entry.item)).sum()
}

fn estimate_item(item: &ResponseItem) -> u64 {
    serde_json::to_string(item)
        .map(|serialized| serialized.len().div_ceil(4) as u64)
        .unwrap_or(0)
}

pub fn estimate_item_tokens(item: &ResponseItem) -> u64 {
    estimate_item(item)
}

fn replace_images(item: &mut ResponseItem) {
    match item {
        ResponseItem::Message { content, .. } => replace_content_images(content),
        ResponseItem::FunctionCallOutput { output, .. }
        | ResponseItem::CustomToolCallOutput { output, .. } => {
            if let crate::model::ToolOutputPayload::Items(content) = output {
                replace_content_images(content);
            }
        }
        _ => {}
    }
}

fn replace_content_images(content: &mut [crate::model::ContentItem]) {
    for item in content {
        if matches!(item, crate::model::ContentItem::InputImage(_)) {
            *item = crate::model::ContentItem::InputText("[image omitted]".to_owned());
        }
    }
}

fn truncate_tool_output(item: &mut ResponseItem, cap: usize) {
    let output = match item {
        ResponseItem::FunctionCallOutput { output, .. }
        | ResponseItem::CustomToolCallOutput { output, .. } => output,
        _ => return,
    };
    let text = match output {
        crate::model::ToolOutputPayload::Text(text) => text.clone(),
        crate::model::ToolOutputPayload::Items(items) => items
            .iter()
            .filter_map(|item| match item {
                crate::model::ContentItem::InputText(text)
                | crate::model::ContentItem::OutputText(text) => Some(text.as_str()),
                crate::model::ContentItem::InputImage(_) => None,
            })
            .collect::<String>(),
    };
    if text.len().div_ceil(4) <= cap {
        return;
    }
    *output = crate::model::ToolOutputPayload::Text(truncate_text(&text, cap));
}

fn truncate_text(text: &str, cap: usize) -> String {
    let keep_bytes = cap.saturating_mul(2);
    let head_end = char_boundary_at_or_before(text, keep_bytes);
    let tail_start = char_boundary_at_or_after(text, text.len().saturating_sub(keep_bytes));
    let omitted_tokens = text[head_end..tail_start].len().div_ceil(4);
    format!(
        "{}\n…[{} tokens omitted]…\n{}",
        &text[..head_end],
        omitted_tokens,
        &text[tail_start..]
    )
}

fn char_boundary_at_or_before(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn char_boundary_at_or_after(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index += 1;
    }
    index
}
