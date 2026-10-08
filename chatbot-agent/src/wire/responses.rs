use super::{sse::SseEvent, WireError};
use crate::model::*;
use serde_json::{json, Value};
use std::collections::HashMap;

pub fn build_request(prompt: &Prompt, opts: &WireOptions) -> Result<Value, WireError> {
    let mut body = json!({
        "model": opts.model,
        "instructions": prompt.instructions,
        "input": prompt.input.iter().filter_map(|item| serialize_item(item, opts)).collect::<Vec<_>>(),
        "tools": serialize_tools(&prompt.tools, opts),
        "tool_choice": "auto",
        "parallel_tool_calls": prompt.parallel_tool_calls,
        "store": false,
        "stream": true,
    });

    if let Some(key) = &prompt.prompt_cache_key {
        body["prompt_cache_key"] = json!(key);
    }
    if let Some(max_output_tokens) = prompt.max_output_tokens {
        body["max_output_tokens"] = json!(max_output_tokens);
    }
    if let Some(effort) = &prompt.reasoning_effort {
        body["reasoning"] = json!({"effort": effort, "summary": "auto"});
    }
    if opts.supports_reasoning_items {
        body["include"] = json!(["reasoning.encrypted_content"]);
    }

    Ok(body)
}

fn serialize_item(item: &ResponseItem, opts: &WireOptions) -> Option<Value> {
    match item {
        ResponseItem::Message {
            id, role, content, ..
        } => {
            let parts = content
                .iter()
                .filter_map(|part| serialize_message_content(part, *role))
                .collect::<Vec<_>>();
            let mut value = json!({
                "type": "message",
                "role": role_name(*role),
                "content": parts,
            });
            add_optional_string(&mut value, "id", id.as_deref());
            Some(value)
        }
        ResponseItem::FunctionCall {
            id,
            call_id,
            name,
            arguments,
            ..
        } => {
            let mut value = json!({
                "type": "function_call",
                "call_id": call_id.0,
                "name": name,
                "arguments": arguments,
            });
            add_optional_string(&mut value, "id", id.as_deref());
            Some(value)
        }
        ResponseItem::FunctionCallOutput { call_id, output } => Some(json!({
            "type": "function_call_output",
            "call_id": call_id.0,
            "output": serialize_output(output),
        })),
        ResponseItem::CustomToolCall {
            id,
            call_id,
            name,
            input,
        } if opts.supports_custom_tools => {
            let mut value = json!({
                "type": "custom_tool_call",
                "call_id": call_id.0,
                "name": name,
                "input": input,
            });
            add_optional_string(&mut value, "id", id.as_deref());
            Some(value)
        }
        ResponseItem::CustomToolCall {
            id,
            call_id,
            name,
            input,
        } => {
            let arguments = json!({"input": input}).to_string();
            let mut value = json!({
                "type": "function_call",
                "call_id": call_id.0,
                "name": name,
                "arguments": arguments,
            });
            add_optional_string(&mut value, "id", id.as_deref());
            Some(value)
        }
        ResponseItem::CustomToolCallOutput { call_id, output } if opts.supports_custom_tools => {
            Some(json!({
                "type": "custom_tool_call_output",
                "call_id": call_id.0,
                "output": serialize_output(output),
            }))
        }
        ResponseItem::CustomToolCallOutput { call_id, output } if opts.supports_custom_tools => {
            Some(json!({
                "type": "custom_tool_call_output",
                "call_id": call_id.0,
                "output": serialize_output(output),
            }))
        }
        ResponseItem::CustomToolCallOutput { call_id, output } => Some(json!({
            "type": "function_call_output",
            "call_id": call_id.0,
            "output": serialize_output(output),
        })),
        ResponseItem::Reasoning {
            id,
            summary,
            content,
            encrypted,
            ..
        } if opts.supports_reasoning_items => {
            let mut value = json!({
                "type": "reasoning",
                "id": id,
                "summary": summary
                    .iter()
                    .map(|text| json!({"type": "summary_text", "text": text}))
                    .collect::<Vec<_>>(),
            });
            if let Some(content) = content {
                value["content"] = json!(content
                    .iter()
                    .map(|text| json!({"type": "reasoning_text", "text": text}))
                    .collect::<Vec<_>>());
            }
            if let Some(encrypted) = encrypted {
                value["encrypted_content"] = json!(encrypted);
            }
            Some(value)
        }
        ResponseItem::Compaction { summary, .. } => Some(json!({
            "type": "message",
            "role": "user",
            "content": [{"type": "input_text", "text": summary}],
        })),
        ResponseItem::WebSearchCall { id, action } => {
            let mut value = json!({
                "type": "web_search_call",
                "action": action.0,
                "status": "completed",
            });
            add_optional_string(&mut value, "id", id.as_deref());
            Some(value)
        }
        ResponseItem::Reasoning { .. } | ResponseItem::Other(_) => None,
    }
}

fn serialize_message_content(content: &ContentItem, role: Role) -> Option<Value> {
    match content {
        ContentItem::InputText(text) | ContentItem::OutputText(text) => {
            let part_type = if role == Role::Assistant {
                "output_text"
            } else {
                "input_text"
            };
            Some(json!({"type": part_type, "text": text}))
        }
        ContentItem::InputImage(image) => {
            let mut value = json!({"type": "input_image", "image_url": image.url});
            if let Some(detail) = &image.detail {
                value["detail"] = json!(detail);
            }
            Some(value)
        }
    }
}

fn serialize_output(output: &ToolOutputPayload) -> Value {
    match output {
        ToolOutputPayload::Text(text) => json!(text),
        ToolOutputPayload::Items(items) => json!(items
            .iter()
            .filter_map(|item| serialize_message_content(item, Role::User))
            .collect::<Vec<_>>()),
    }
}

fn serialize_tools(tools: &[ToolSpec], opts: &WireOptions) -> Value {
    Value::Array(
        tools
            .iter()
            .map(|tool| match tool {
                ToolSpec::Function {
                    name,
                    description,
                    parameters,
                    strict,
                } => {
                    let mut value = json!({
                        "type": "function",
                        "name": name,
                        "parameters": parameters,
                        "strict": strict,
                    });
                    add_optional_string(&mut value, "description", description.as_deref());
                    value
                }
                ToolSpec::Custom {
                    name,
                    description,
                    grammar,
                } if opts.supports_custom_tools => {
                    let mut value = json!({
                        "type": "custom",
                        "name": name,
                        "format": {
                            "type": "grammar",
                            "syntax": "lark",
                            "definition": grammar,
                        },
                    });
                    add_optional_string(&mut value, "description", description.as_deref());
                    value
                }
                ToolSpec::Custom {
                    name, description, ..
                } => {
                    let mut value = json!({
                        "type": "function",
                        "name": name,
                        "parameters": {
                            "type": "object",
                            "properties": {"input": {"type": "string"}},
                            "required": ["input"],
                            "additionalProperties": false,
                        },
                    });
                    add_optional_string(&mut value, "description", description.as_deref());
                    value
                }
            })
            .collect(),
    )
}

fn add_optional_string(value: &mut Value, key: &str, field: Option<&str>) {
    if let Some(field) = field {
        value[key] = json!(field);
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::System => "system",
        Role::Developer => "developer",
        Role::User => "user",
        Role::Assistant => "assistant",
    }
}

#[derive(Default)]
pub struct StreamDecoder {
    item_call_ids: HashMap<String, CallId>,
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_event(&mut self, event: &SseEvent) -> Result<Vec<ResponseEvent>, WireError> {
        let value: Value = serde_json::from_str(&event.data)?;
        let event_type = value["type"]
            .as_str()
            .or(event.event.as_deref())
            .unwrap_or("");
        let mut decoded = Vec::new();

        match event_type {
            "response.created" => decoded.push(ResponseEvent::Created),
            "response.output_item.added" | "response.output_item.done" => {
                if let Some(item) = parse_output_item(&value["item"]) {
                    if let Some(item_id) = value["item"]["id"].as_str() {
                        if let Some(call_id) = output_item_call_id(&value["item"]) {
                            self.item_call_ids
                                .insert(item_id.to_owned(), CallId(call_id.to_owned()));
                        }
                    }
                    if event_type == "response.output_item.added" {
                        decoded.push(ResponseEvent::OutputItemAdded(item));
                    } else {
                        decoded.push(ResponseEvent::OutputItemDone(item));
                    }
                }
            }
            "response.output_text.delta" => decoded.push(ResponseEvent::OutputTextDelta {
                item_id: string_field(&value, "item_id"),
                delta: string_field(&value, "delta"),
            }),
            "response.reasoning_summary_text.delta" => {
                decoded.push(ResponseEvent::ReasoningSummaryDelta {
                    item_id: string_field(&value, "item_id"),
                    summary_index: u32_field(&value, "summary_index"),
                    delta: string_field(&value, "delta"),
                });
            }
            "response.reasoning_text.delta" => {
                decoded.push(ResponseEvent::ReasoningContentDelta {
                    item_id: string_field(&value, "item_id"),
                    content_index: u32_field(&value, "content_index"),
                    delta: string_field(&value, "delta"),
                });
            }
            "response.function_call_arguments.delta" | "response.custom_tool_call_input.delta" => {
                let item_id = string_field(&value, "item_id");
                let call_id = self
                    .item_call_ids
                    .get(&item_id)
                    .cloned()
                    .or_else(|| value["call_id"].as_str().map(|id| CallId(id.to_owned())))
                    .unwrap_or_else(|| CallId(String::new()));
                decoded.push(ResponseEvent::ToolCallInputDelta {
                    item_id,
                    call_id,
                    delta: string_field(&value, "delta"),
                });
            }
            "response.completed" => {
                let usage = &value["response"]["usage"];
                decoded.push(ResponseEvent::Completed {
                    response_id: value["response"]["id"].as_str().map(str::to_owned),
                    usage: chatbot_core::agent_thread::TokenUsage {
                        input: u64_field(usage, "input_tokens"),
                        cached_input: u64_field(&usage["input_tokens_details"], "cached_tokens"),
                        cache_write_input: 0,
                        output: u64_field(usage, "output_tokens"),
                        reasoning_output: u64_field(
                            &usage["output_tokens_details"],
                            "reasoning_tokens",
                        ),
                    },
                    end_turn: None,
                });
            }
            "response.failed" => return Err(response_failed(&value)),
            "error" => return Err(provider_error(&value["error"], "error")),
            "response.incomplete" => {
                return Err(WireError::Provider {
                    status_or_type: "incomplete".to_owned(),
                    message: value["response"]["incomplete_details"]["reason"]
                        .as_str()
                        .unwrap_or("response incomplete")
                        .to_owned(),
                });
            }
            _ => {}
        }

        Ok(decoded)
    }
}

fn parse_output_item(value: &Value) -> Option<ResponseItem> {
    let item_type = value["type"].as_str()?;
    match item_type {
        "message" => {
            let role = parse_role(value["role"].as_str().unwrap_or("assistant"));
            let content = value["content"]
                .as_array()?
                .iter()
                .filter_map(parse_output_text)
                .collect();
            Some(ResponseItem::Message {
                id: optional_string(value, "id"),
                role,
                content,
                phase: parse_phase(value["phase"].as_str()),
            })
        }
        "reasoning" => Some(ResponseItem::Reasoning {
            id: string_field(value, "id"),
            summary: text_array(&value["summary"]),
            content: value.get("content").map(text_array),
            encrypted: optional_string(value, "encrypted_content"),
            provider_signature: None,
        }),
        "function_call" => Some(ResponseItem::FunctionCall {
            id: optional_string(value, "id"),
            call_id: CallId(string_field(value, "call_id")),
            name: string_field(value, "name"),
            namespace: None,
            arguments: string_field(value, "arguments"),
        }),
        "custom_tool_call" => Some(ResponseItem::CustomToolCall {
            id: optional_string(value, "id"),
            call_id: CallId(string_field(value, "call_id")),
            name: string_field(value, "name"),
            input: string_field(value, "input"),
        }),
        "web_search_call" => Some(ResponseItem::WebSearchCall {
            id: optional_string(value, "id"),
            action: WebSearchAction(value["action"].clone()),
        }),
        _ => Some(ResponseItem::Other(value.clone())),
    }
}

fn parse_output_text(value: &Value) -> Option<ContentItem> {
    (value["type"].as_str()? == "output_text")
        .then(|| ContentItem::OutputText(string_field(value, "text")))
}

fn parse_role(role: &str) -> Role {
    match role {
        "system" => Role::System,
        "developer" => Role::Developer,
        "user" => Role::User,
        _ => Role::Assistant,
    }
}

fn parse_phase(phase: Option<&str>) -> Option<MessagePhase> {
    match phase {
        Some("commentary") => Some(MessagePhase::Commentary),
        Some("final_answer") => Some(MessagePhase::FinalAnswer),
        _ => None,
    }
}

fn text_array(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|part| part["text"].as_str().map(str::to_owned))
        .collect()
}

fn output_item_call_id(value: &Value) -> Option<&str> {
    matches!(
        value["type"].as_str(),
        Some("function_call" | "custom_tool_call")
    )
    .then(|| value["call_id"].as_str())
    .flatten()
}

fn string_field(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap_or_default().to_owned()
}

fn optional_string(value: &Value, key: &str) -> Option<String> {
    value[key].as_str().map(str::to_owned)
}

fn u32_field(value: &Value, key: &str) -> u32 {
    value[key].as_u64().unwrap_or_default() as u32
}

fn u64_field(value: &Value, key: &str) -> u64 {
    value[key].as_u64().unwrap_or_default()
}

fn response_failed(value: &Value) -> WireError {
    provider_error(&value["response"]["error"], "failed")
}

fn provider_error(value: &Value, fallback: &str) -> WireError {
    WireError::Provider {
        status_or_type: value["code"].as_str().unwrap_or(fallback).to_owned(),
        message: value["message"]
            .as_str()
            .unwrap_or("provider error")
            .to_owned(),
    }
}
