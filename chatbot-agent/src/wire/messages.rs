use super::{sse::SseEvent, WireError};
use crate::model::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub fn build_request(prompt: &Prompt, opts: &WireOptions) -> Result<Value, WireError> {
    let mut system = vec![json!({"type": "text", "text": prompt.instructions})];
    let mut messages = Vec::new();

    for item in &prompt.input {
        if let ResponseItem::Message {
            role: Role::System | Role::Developer,
            content,
            ..
        } = item
        {
            for content in content {
                if let Some(text) = message_text(content) {
                    system.push(json!({"type": "text", "text": text}));
                }
            }
            continue;
        }
        append_item(&mut messages, item);
    }

    if let Some(last) = system.last_mut() {
        last["cache_control"] = json!({"type": "ephemeral"});
    }
    cache_before_latest_user(&mut messages);

    let mut tools: Vec<Value> = prompt.tools.iter().map(tool_spec).collect();
    if let Some(last) = tools.last_mut() {
        last["cache_control"] = json!({"type": "ephemeral"});
    }

    let budget = prompt
        .reasoning_effort
        .as_deref()
        .map(thinking_budget)
        .unwrap_or(0);
    let mut max_tokens = u64::from(prompt.max_output_tokens.unwrap_or(8192));
    if budget > 0 && max_tokens <= budget {
        max_tokens = budget + 4096;
    }

    let mut request = json!({
        "model": opts.model,
        "stream": true,
        "max_tokens": max_tokens,
        "system": system,
        "messages": messages,
    });
    if !tools.is_empty() {
        request["tools"] = json!(tools);
        request["tool_choice"] = json!({
            "type": "auto",
            "disable_parallel_tool_use": !prompt.parallel_tool_calls,
        });
    }
    if budget > 0 {
        request["thinking"] = json!({"type": "enabled", "budget_tokens": budget});
    }
    Ok(request)
}

fn message_text(content: &ContentItem) -> Option<&str> {
    match content {
        ContentItem::InputText(text) | ContentItem::OutputText(text) => Some(text),
        ContentItem::InputImage(_) => None,
    }
}

fn append_item(messages: &mut Vec<Value>, item: &ResponseItem) {
    match item {
        ResponseItem::Message { role, content, .. } => {
            let role = match role {
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::System | Role::Developer => return,
            };
            let blocks: Vec<Value> = content.iter().map(content_block).collect();
            append_blocks(messages, role, blocks);
        }
        ResponseItem::FunctionCall {
            call_id,
            name,
            arguments,
            ..
        } => {
            let input = serde_json::from_str::<Value>(arguments)
                .ok()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({}));
            append_blocks(
                messages,
                "assistant",
                vec![json!({"type": "tool_use", "id": call_id.0, "name": name, "input": input})],
            );
        }
        ResponseItem::CustomToolCall {
            call_id,
            name,
            input,
            ..
        } => append_blocks(
            messages,
            "assistant",
            vec![
                json!({"type": "tool_use", "id": call_id.0, "name": name, "input": {"input": input}}),
            ],
        ),
        ResponseItem::FunctionCallOutput { call_id, output }
        | ResponseItem::CustomToolCallOutput { call_id, output } => append_blocks(
            messages,
            "user",
            vec![
                json!({"type": "tool_result", "tool_use_id": call_id.0, "content": output_blocks(output)}),
            ],
        ),
        ResponseItem::Reasoning {
            summary,
            content,
            encrypted,
            provider_signature,
            ..
        } => {
            let block = if let Some(signature) = provider_signature {
                Some(json!({
                    "type": "thinking",
                    "thinking": content.as_ref().map(|parts| parts.join(""))
                        .unwrap_or_else(|| summary.join("")),
                    "signature": signature,
                }))
            } else {
                encrypted
                    .as_ref()
                    .map(|data| json!({"type": "redacted_thinking", "data": data}))
            };
            if let Some(block) = block {
                append_blocks(messages, "assistant", vec![block]);
            }
        }
        ResponseItem::Compaction { summary, .. } => append_blocks(
            messages,
            "user",
            vec![json!({"type": "text", "text": summary})],
        ),
        ResponseItem::WebSearchCall { .. } | ResponseItem::Other(_) => {}
    }
}

fn append_blocks(messages: &mut Vec<Value>, role: &str, blocks: Vec<Value>) {
    if let Some(last) = messages
        .last_mut()
        .filter(|message| message["role"] == role)
    {
        if let Some(content) = last["content"].as_array_mut() {
            content.extend(blocks);
            order_thinking_first(content);
            return;
        }
    }
    let mut blocks = blocks;
    order_thinking_first(&mut blocks);
    messages.push(json!({"role": role, "content": blocks}));
}

fn order_thinking_first(blocks: &mut [Value]) {
    blocks.sort_by_key(|block| {
        if matches!(
            block["type"].as_str(),
            Some("thinking" | "redacted_thinking")
        ) {
            0
        } else {
            1
        }
    });
}

fn content_block(content: &ContentItem) -> Value {
    match content {
        ContentItem::InputText(text) | ContentItem::OutputText(text) => {
            json!({"type": "text", "text": text})
        }
        ContentItem::InputImage(image) => image_block(&image.url),
    }
}

fn image_block(url: &str) -> Value {
    if let Some(data_url) = url.strip_prefix("data:") {
        if let Some((metadata, data)) = data_url.split_once(",") {
            let media_type = metadata
                .strip_suffix(";base64")
                .and_then(|value| value.strip_prefix("image/"))
                .map(|subtype| format!("image/{subtype}"));
            if let Some(media_type) = media_type {
                return json!({
                    "type": "image",
                    "source": {"type": "base64", "media_type": media_type, "data": data},
                });
            }
        }
    }
    json!({"type": "image", "source": {"type": "url", "url": url}})
}

fn output_blocks(output: &ToolOutputPayload) -> Value {
    match output {
        ToolOutputPayload::Text(text) => json!(text),
        ToolOutputPayload::Items(items) => Value::Array(items.iter().map(content_block).collect()),
    }
}

fn tool_spec(tool: &ToolSpec) -> Value {
    match tool {
        ToolSpec::Function {
            name,
            description,
            parameters,
            ..
        } => {
            let mut value = json!({"name": name, "input_schema": parameters});
            if let Some(description) = description {
                value["description"] = json!(description);
            }
            value
        }
        ToolSpec::Custom {
            name, description, ..
        } => {
            let mut value = json!({
                "name": name,
                "input_schema": {
                    "type": "object",
                    "properties": {"input": {"type": "string"}},
                    "required": ["input"],
                },
            });
            if let Some(description) = description {
                value["description"] = json!(description);
            }
            value
        }
    }
}

fn cache_before_latest_user(messages: &mut [Value]) {
    let latest_user = messages.iter().rposition(|message| {
        message["role"] == "user"
            && message["content"]
                .as_array()
                .is_some_and(|blocks| blocks.iter().any(|block| block["type"] != "tool_result"))
    });
    let Some(latest_user) = latest_user else {
        return;
    };
    let user_block = messages[latest_user]["content"]
        .as_array()
        .and_then(|blocks| {
            blocks
                .iter()
                .rposition(|block| block["type"] != "tool_result")
        });
    if let Some(user_block) = user_block.filter(|index| *index > 0) {
        if let Some(block) = messages[latest_user]["content"][user_block - 1].as_object_mut() {
            block.insert("cache_control".into(), json!({"type": "ephemeral"}));
        }
        return;
    }
    let Some(previous) = messages[..latest_user].last_mut() else {
        return;
    };
    if let Some(last_block) = previous["content"]
        .as_array_mut()
        .and_then(|blocks| blocks.last_mut())
    {
        last_block["cache_control"] = json!({"type": "ephemeral"});
    }
}

fn thinking_budget(effort: &str) -> u64 {
    match effort {
        "low" => 2048,
        "medium" => 8192,
        "high" => 24576,
        _ => 8192,
    }
}

#[derive(Debug)]
enum ContentBlock {
    Text {
        text: String,
    },
    Thinking {
        id: String,
        text: String,
        signature: Option<String>,
    },
    RedactedThinking {
        data: String,
    },
    ToolUse {
        id: String,
        name: String,
        partial_json: String,
    },
}

#[derive(Default)]
pub struct StreamDecoder {
    completed: bool,
    id: Option<String>,
    usage: chatbot_core::agent_thread::TokenUsage,
    stop: Option<String>,
    blocks: BTreeMap<u64, ContentBlock>,
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_event(&mut self, ev: &SseEvent) -> Result<Vec<ResponseEvent>, WireError> {
        if ev.event.as_deref() == Some("ping") {
            return Ok(Vec::new());
        }
        let value: Value = serde_json::from_str(&ev.data)?;
        let kind = ev
            .event
            .as_deref()
            .or_else(|| value["type"].as_str())
            .unwrap_or("");
        let mut output = Vec::new();
        match kind {
            "error" => {
                return Err(WireError::Provider {
                    status_or_type: value["error"]["type"]
                        .as_str()
                        .unwrap_or("error")
                        .to_owned(),
                    message: value["error"]["message"]
                        .as_str()
                        .unwrap_or("provider error")
                        .to_owned(),
                });
            }
            "message_start" => {
                self.id = value["message"]["id"].as_str().map(str::to_owned);
                let usage = &value["message"]["usage"];
                self.usage.input = usage["input_tokens"].as_u64().unwrap_or(0);
                self.usage.cached_input = usage["cache_read_input_tokens"].as_u64().unwrap_or(0);
                self.usage.cache_write_input =
                    usage["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                self.usage.output = usage["output_tokens"].as_u64().unwrap_or(0);
                output.push(ResponseEvent::Created);
            }
            "content_block_start" => self.content_block_start(&value, &mut output),
            "content_block_delta" => self.content_block_delta(&value, &mut output),
            "content_block_stop" => self.content_block_stop(&value, &mut output),
            "message_delta" => {
                if let Some(tokens) = value["usage"]["output_tokens"].as_u64() {
                    self.usage.output = tokens;
                }
                self.stop = value["delta"]["stop_reason"].as_str().map(str::to_owned);
            }
            "message_stop" => {
                if !self.completed {
                    self.completed = true;
                    output.push(ResponseEvent::Completed {
                        response_id: self.id.clone(),
                        usage: self.usage.clone(),
                        end_turn: Some(self.stop.as_deref() == Some("end_turn")),
                    });
                }
            }
            _ => {}
        }
        Ok(output)
    }

    fn content_block_start(&mut self, value: &Value, output: &mut Vec<ResponseEvent>) {
        let Some(index) = value["index"].as_u64() else {
            return;
        };
        let block = &value["content_block"];
        let msg_id = self.id.clone().unwrap_or_default();
        let stored = match block["type"].as_str().unwrap_or("") {
            "text" => {
                output.push(ResponseEvent::OutputItemAdded(ResponseItem::Message {
                    id: None,
                    role: Role::Assistant,
                    content: Vec::new(),
                    phase: None,
                }));
                ContentBlock::Text {
                    text: String::new(),
                }
            }
            "thinking" => {
                let id = format!("{msg_id}_{index}");
                output.push(ResponseEvent::OutputItemAdded(ResponseItem::Reasoning {
                    id: id.clone(),
                    summary: Vec::new(),
                    content: Some(Vec::new()),
                    encrypted: None,
                    provider_signature: None,
                }));
                ContentBlock::Thinking {
                    id,
                    text: String::new(),
                    signature: None,
                }
            }
            "redacted_thinking" => ContentBlock::RedactedThinking {
                data: block["data"].as_str().unwrap_or("").to_owned(),
            },
            "tool_use" => {
                let id = block["id"].as_str().unwrap_or("").to_owned();
                let name = block["name"].as_str().unwrap_or("").to_owned();
                output.push(ResponseEvent::OutputItemAdded(ResponseItem::FunctionCall {
                    id: None,
                    call_id: CallId(id.clone()),
                    name: name.clone(),
                    namespace: None,
                    arguments: String::new(),
                }));
                ContentBlock::ToolUse {
                    id,
                    name,
                    partial_json: String::new(),
                }
            }
            _ => return,
        };
        self.blocks.insert(index, stored);
    }

    fn content_block_delta(&mut self, value: &Value, output: &mut Vec<ResponseEvent>) {
        let Some(index) = value["index"].as_u64() else {
            return;
        };
        let delta = &value["delta"];
        let Some(block) = self.blocks.get_mut(&index) else {
            return;
        };
        let msg_id = self.id.clone().unwrap_or_default();
        match (block, delta["type"].as_str().unwrap_or("")) {
            (ContentBlock::Text { text }, "text_delta") => {
                let fragment = delta["text"].as_str().unwrap_or("").to_owned();
                text.push_str(&fragment);
                output.push(ResponseEvent::OutputTextDelta {
                    item_id: format!("{msg_id}_{index}"),
                    delta: fragment,
                });
            }
            (ContentBlock::Thinking { id, text, .. }, "thinking_delta") => {
                let fragment = delta["thinking"].as_str().unwrap_or("").to_owned();
                text.push_str(&fragment);
                output.push(ResponseEvent::ReasoningContentDelta {
                    item_id: id.clone(),
                    content_index: 0,
                    delta: fragment,
                });
            }
            (ContentBlock::Thinking { signature, .. }, "signature_delta") => {
                signature
                    .get_or_insert_with(String::new)
                    .push_str(delta["signature"].as_str().unwrap_or(""));
            }
            (
                ContentBlock::ToolUse {
                    id, partial_json, ..
                },
                "input_json_delta",
            ) => {
                let fragment = delta["partial_json"].as_str().unwrap_or("").to_owned();
                partial_json.push_str(&fragment);
                output.push(ResponseEvent::ToolCallInputDelta {
                    item_id: format!("{msg_id}_{index}"),
                    call_id: CallId(id.clone()),
                    delta: fragment,
                });
            }
            _ => {}
        }
    }

    fn content_block_stop(&mut self, value: &Value, output: &mut Vec<ResponseEvent>) {
        let Some(index) = value["index"].as_u64() else {
            return;
        };
        let Some(block) = self.blocks.remove(&index) else {
            return;
        };
        let item = match block {
            ContentBlock::Text { text } => ResponseItem::Message {
                id: None,
                role: Role::Assistant,
                content: vec![ContentItem::OutputText(text)],
                phase: None,
            },
            ContentBlock::Thinking {
                id,
                text,
                signature,
            } => ResponseItem::Reasoning {
                id,
                summary: Vec::new(),
                content: Some(vec![text]),
                encrypted: None,
                provider_signature: signature,
            },
            ContentBlock::RedactedThinking { data } => ResponseItem::Reasoning {
                id: format!("{}_{}", self.id.clone().unwrap_or_default(), index),
                summary: Vec::new(),
                content: None,
                encrypted: Some(data),
                provider_signature: None,
            },
            ContentBlock::ToolUse {
                id,
                name,
                partial_json,
            } => ResponseItem::FunctionCall {
                id: None,
                call_id: CallId(id),
                name,
                namespace: None,
                arguments: if partial_json.is_empty() {
                    "{}".to_owned()
                } else {
                    partial_json
                },
            },
        };
        output.push(ResponseEvent::OutputItemDone(item));
    }
}
