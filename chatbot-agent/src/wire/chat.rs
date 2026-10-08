use super::{sse::SseEvent, WireError};
use crate::model::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

pub fn build_request(prompt: &Prompt, opts: &WireOptions) -> Result<Value, WireError> {
    let messages = build_messages(prompt, opts);
    let mut request = json!({
        "model": opts.model,
        "stream": true,
        "stream_options": {"include_usage": true},
        "messages": messages,
    });

    if !prompt.tools.is_empty() {
        request["tools"] = json!(build_tools(&prompt.tools));
        request["tool_choice"] = json!("auto");
        request["parallel_tool_calls"] = json!(prompt.parallel_tool_calls);
    }
    if let Some(max_tokens) = prompt.max_output_tokens {
        request["max_tokens"] = json!(max_tokens);
    }
    if let Some(reasoning_effort) = &prompt.reasoning_effort {
        request["reasoning_effort"] = json!(reasoning_effort);
    }

    Ok(request)
}

fn build_messages(prompt: &Prompt, opts: &WireOptions) -> Vec<Value> {
    let mut messages = Vec::new();
    if !prompt.instructions.is_empty() {
        messages.push(json!({"role":"system", "content":prompt.instructions}));
    }

    let mut call_names = BTreeMap::new();
    let mut index = 0;
    while index < prompt.input.len() {
        if let ResponseItem::Message {
            role: Role::Assistant,
            content,
            ..
        } = &prompt.input[index]
        {
            let text = text_content(content);
            if index + 1 < prompt.input.len() && is_tool_call(&prompt.input[index + 1]) {
                let (calls, next_index) = collect_calls(&prompt.input, index + 1, &mut call_names);
                messages.push(assistant_calls_message(text, calls, opts));
                index = next_index;
                continue;
            }
        }

        if is_tool_call(&prompt.input[index]) {
            let (calls, next_index) = collect_calls(&prompt.input, index, &mut call_names);
            messages.push(assistant_calls_message(String::new(), calls, opts));
            index = next_index;
            continue;
        }

        match &prompt.input[index] {
            ResponseItem::Message { role, content, .. } => {
                messages.push(json!({
                    "role": message_role(*role),
                    "content": serialize_content(content),
                }));
            }
            ResponseItem::FunctionCallOutput { call_id, output }
            | ResponseItem::CustomToolCallOutput { call_id, output } => {
                let output = output_text(output);
                if opts.tool_results_as_user_messages {
                    let name = call_names
                        .get(&call_id.0)
                        .map(String::as_str)
                        .unwrap_or("tool");
                    messages.push(json!({
                        "role":"user",
                        "content":format!("[tool result {} {}]\n{}", call_id.0, name, output),
                    }));
                } else {
                    messages.push(json!({
                        "role":"tool",
                        "tool_call_id":call_id.0,
                        "content":output,
                    }));
                }
            }
            ResponseItem::Compaction { summary, .. } => {
                messages.push(json!({"role":"user", "content":summary}));
            }
            ResponseItem::Reasoning { .. }
            | ResponseItem::WebSearchCall { .. }
            | ResponseItem::Other(_) => {}
            ResponseItem::FunctionCall { .. } | ResponseItem::CustomToolCall { .. } => {}
        }
        index += 1;
    }
    messages
}

fn message_role(role: Role) -> &'static str {
    match role {
        Role::System | Role::Developer => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
    }
}

fn text_content(content: &[ContentItem]) -> String {
    content
        .iter()
        .filter_map(|part| match part {
            ContentItem::InputText(text) | ContentItem::OutputText(text) => Some(text.as_str()),
            ContentItem::InputImage(_) => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn serialize_content(content: &[ContentItem]) -> Value {
    if content
        .iter()
        .all(|part| !matches!(part, ContentItem::InputImage(_)))
    {
        return json!(text_content(content));
    }

    let parts = content
        .iter()
        .map(|part| match part {
            ContentItem::InputText(text) | ContentItem::OutputText(text) => {
                json!({"type":"text", "text":text})
            }
            ContentItem::InputImage(image) => {
                let mut image_url = Map::new();
                image_url.insert("url".into(), json!(image.url));
                if let Some(detail) = &image.detail {
                    image_url.insert("detail".into(), json!(detail));
                }
                json!({"type":"image_url", "image_url":image_url})
            }
        })
        .collect::<Vec<_>>();
    json!(parts)
}

fn is_tool_call(item: &ResponseItem) -> bool {
    matches!(
        item,
        ResponseItem::FunctionCall { .. } | ResponseItem::CustomToolCall { .. }
    )
}

fn collect_calls(
    items: &[ResponseItem],
    mut index: usize,
    call_names: &mut BTreeMap<String, String>,
) -> (Vec<Value>, usize) {
    let mut calls = Vec::new();
    while let Some(item) = items.get(index) {
        let call = match item {
            ResponseItem::FunctionCall {
                call_id,
                name,
                arguments,
                ..
            } => Some((call_id, name, arguments.clone())),
            ResponseItem::CustomToolCall {
                call_id,
                name,
                input,
                ..
            } => Some((call_id, name, json!({"input":input}).to_string())),
            _ => None,
        };
        let Some((call_id, name, arguments)) = call else {
            break;
        };
        call_names.insert(call_id.0.clone(), name.clone());
        calls.push(json!({
            "id":call_id.0,
            "type":"function",
            "function":{"name":name, "arguments":arguments},
        }));
        index += 1;
    }
    (calls, index)
}

fn assistant_calls_message(text: String, calls: Vec<Value>, opts: &WireOptions) -> Value {
    if opts.tool_results_as_user_messages {
        let call_text = calls
            .iter()
            .map(|call| {
                format!(
                    "[tool call {} {}] {}",
                    call["id"].as_str().unwrap_or_default(),
                    call["function"]["name"].as_str().unwrap_or_default(),
                    call["function"]["arguments"].as_str().unwrap_or_default(),
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let content = [text, call_text]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        json!({"role":"assistant", "content":content})
    } else {
        let content = if text.is_empty() {
            Value::Null
        } else {
            json!(text)
        };
        json!({"role":"assistant", "content":content, "tool_calls":calls})
    }
}

fn output_text(output: &ToolOutputPayload) -> String {
    match output {
        ToolOutputPayload::Text(text) => text.clone(),
        ToolOutputPayload::Items(items) => items
            .iter()
            .map(|item| match item {
                ContentItem::InputText(text) | ContentItem::OutputText(text) => text.clone(),
                ContentItem::InputImage(_) => "[image omitted]".to_owned(),
            })
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn build_tools(tools: &[ToolSpec]) -> Vec<Value> {
    tools
        .iter()
        .map(|tool| match tool {
            ToolSpec::Function {
                name,
                description,
                parameters,
                strict,
            } => {
                let mut function = json!({
                    "name":name,
                    "parameters":parameters,
                    "strict":strict,
                });
                if let Some(description) = description {
                    function["description"] = json!(description);
                }
                json!({"type":"function", "function":function})
            }
            ToolSpec::Custom {
                name, description, ..
            } => {
                let mut function = json!({
                    "name":name,
                    "parameters":{
                        "type":"object",
                        "properties":{"input":{"type":"string"}},
                        "required":["input"],
                    },
                    "strict":false,
                });
                if let Some(description) = description {
                    function["description"] = json!(description);
                }
                json!({"type":"function", "function":function})
            }
        })
        .collect()
}

#[derive(Default)]
pub struct StreamDecoder {
    response_id: Option<String>,
    text: String,
    reasoning: String,
    calls: BTreeMap<u64, (String, String, String)>,
    usage: chatbot_core::agent_thread::TokenUsage,
    finish_reason: Option<String>,
    message_started: bool,
    finished: bool,
}

impl StreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_event(&mut self, event: &SseEvent) -> Result<Vec<ResponseEvent>, WireError> {
        if event.data == "[DONE]" {
            return Ok(self.finish());
        }
        let value: Value = serde_json::from_str(&event.data)?;
        if let Some(error) = value.get("error") {
            return Err(WireError::Provider {
                status_or_type: error["type"]
                    .as_str()
                    .or_else(|| error["code"].as_str())
                    .unwrap_or("error")
                    .to_owned(),
                message: error["message"]
                    .as_str()
                    .unwrap_or("provider error")
                    .to_owned(),
            });
        }
        if let Some(id) = value.get("id").and_then(Value::as_str) {
            self.response_id = Some(id.to_owned());
        }
        if let Some(usage) = value.get("usage").filter(|usage| !usage.is_null()) {
            self.usage = chatbot_core::agent_thread::TokenUsage {
                input: usage["prompt_tokens"].as_u64().unwrap_or(0),
                cached_input: usage["prompt_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .unwrap_or(0),
                output: usage["completion_tokens"].as_u64().unwrap_or(0),
                reasoning_output: usage["completion_tokens_details"]["reasoning_tokens"]
                    .as_u64()
                    .unwrap_or(0),
                ..Default::default()
            };
        }

        let mut events = Vec::new();
        if let Some(choice) = value["choices"]
            .as_array()
            .and_then(|choices| choices.first())
        {
            let delta = &choice["delta"];
            if let Some(content) = delta["content"].as_str() {
                if !self.message_started {
                    self.message_started = true;
                    events.push(ResponseEvent::OutputItemAdded(ResponseItem::Message {
                        id: Some("msg_0".into()),
                        role: Role::Assistant,
                        content: Vec::new(),
                        phase: None,
                    }));
                }
                self.text.push_str(content);
                events.push(ResponseEvent::OutputTextDelta {
                    item_id: "msg_0".into(),
                    delta: content.to_owned(),
                });
            }
            if let Some(reasoning) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
            {
                self.reasoning.push_str(reasoning);
                events.push(ResponseEvent::ReasoningContentDelta {
                    item_id: "rs_0".into(),
                    content_index: 0,
                    delta: reasoning.to_owned(),
                });
            }
            if let Some(tool_calls) = delta["tool_calls"].as_array() {
                for tool_call in tool_calls {
                    let index = tool_call["index"].as_u64().unwrap_or(0);
                    let call = self.calls.entry(index).or_default();
                    if let Some(id) = tool_call["id"].as_str() {
                        call.0 = id.to_owned();
                    }
                    if let Some(name) = tool_call["function"]["name"].as_str() {
                        call.1.push_str(name);
                    }
                    if let Some(arguments) = tool_call["function"]["arguments"].as_str() {
                        call.2.push_str(arguments);
                        events.push(ResponseEvent::ToolCallInputDelta {
                            item_id: format!("call_{index}"),
                            call_id: CallId(call.0.clone()),
                            delta: arguments.to_owned(),
                        });
                    }
                }
            }
            if let Some(finish_reason) = choice["finish_reason"].as_str() {
                self.finish_reason = Some(finish_reason.to_owned());
            }
        }
        Ok(events)
    }

    pub fn finish(&mut self) -> Vec<ResponseEvent> {
        if self.finished {
            return Vec::new();
        }
        self.finished = true;
        let mut events = Vec::new();
        if !self.reasoning.is_empty() {
            events.push(ResponseEvent::OutputItemDone(ResponseItem::Reasoning {
                id: "rs_0".into(),
                summary: Vec::new(),
                content: Some(vec![self.reasoning.clone()]),
                encrypted: None,
                provider_signature: None,
            }));
        }
        if !self.text.is_empty() {
            events.push(ResponseEvent::OutputItemDone(ResponseItem::Message {
                id: Some("msg_0".into()),
                role: Role::Assistant,
                content: vec![ContentItem::OutputText(self.text.clone())],
                phase: None,
            }));
        }
        for (_, (call_id, name, arguments)) in &self.calls {
            events.push(ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
                id: None,
                call_id: CallId(call_id.clone()),
                name: name.clone(),
                namespace: None,
                arguments: arguments.clone(),
            }));
        }
        events.push(ResponseEvent::Completed {
            response_id: self.response_id.clone(),
            usage: self.usage.clone(),
            end_turn: self
                .finish_reason
                .as_ref()
                .map(|reason| reason != "tool_calls"),
        });
        events
    }
}
