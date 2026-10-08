use chatbot_agent::model::{
    CallId, ContentItem, Prompt, ResponseEvent, ResponseItem, Role, ToolOutputPayload, ToolSpec,
    WireOptions,
};
use chatbot_agent::wire::{chat, sse::SseFramer, WireError};
use serde_json::{json, Value};

fn options(tool_results_as_user_messages: bool) -> WireOptions {
    WireOptions {
        model: "test-model".into(),
        supports_custom_tools: true,
        supports_reasoning_items: true,
        tool_results_as_user_messages,
    }
}

fn prompt() -> Prompt {
    Prompt {
        instructions: "Be concise".into(),
        input: vec![
            ResponseItem::Message {
                id: None,
                role: Role::User,
                content: vec![
                    ContentItem::InputText("What is in this picture?".into()),
                    ContentItem::InputImage(chatbot_agent::model::ImageRef {
                        url: "https://example.test/image.png".into(),
                        detail: Some("high".into()),
                    }),
                ],
                phase: None,
            },
            ResponseItem::Message {
                id: None,
                role: Role::Assistant,
                content: vec![ContentItem::OutputText("I will check.".into())],
                phase: None,
            },
            ResponseItem::FunctionCall {
                id: None,
                call_id: CallId("call_1".into()),
                name: "lookup".into(),
                namespace: None,
                arguments: "{\"query\":\"tea\"}".into(),
            },
            ResponseItem::FunctionCall {
                id: None,
                call_id: CallId("call_2".into()),
                name: "weather".into(),
                namespace: None,
                arguments: "{\"city\":\"Paris\"}".into(),
            },
            ResponseItem::FunctionCallOutput {
                call_id: CallId("call_1".into()),
                output: ToolOutputPayload::Text("A tea shop".into()),
            },
            ResponseItem::FunctionCallOutput {
                call_id: CallId("call_2".into()),
                output: ToolOutputPayload::Items(vec![
                    ContentItem::InputText("Sunny".into()),
                    ContentItem::InputImage(chatbot_agent::model::ImageRef {
                        url: "https://example.test/result.png".into(),
                        detail: None,
                    }),
                ]),
            },
            ResponseItem::CustomToolCall {
                id: None,
                call_id: CallId("patch_1".into()),
                name: "apply_patch".into(),
                input: "*** Begin Patch".into(),
            },
            ResponseItem::CustomToolCallOutput {
                call_id: CallId("patch_1".into()),
                output: ToolOutputPayload::Text("Applied".into()),
            },
            ResponseItem::Reasoning {
                id: "rs_internal".into(),
                summary: vec![],
                content: Some(vec!["private thought".into()]),
                encrypted: None,
                provider_signature: None,
            },
            ResponseItem::Message {
                id: None,
                role: Role::User,
                content: vec![ContentItem::InputText("And the weather?".into())],
                phase: None,
            },
        ],
        tools: vec![
            ToolSpec::Function {
                name: "lookup".into(),
                description: Some("Look up a place".into()),
                parameters: json!({"type":"object", "properties":{"query":{"type":"string"}}}),
                strict: true,
            },
            ToolSpec::Custom {
                name: "apply_patch".into(),
                description: None,
                grammar: "patch".into(),
            },
        ],
        parallel_tool_calls: true,
        reasoning_effort: Some("medium".into()),
        prompt_cache_key: None,
        max_output_tokens: Some(256),
    }
}

fn fixture_events() -> Vec<chatbot_agent::wire::sse::SseEvent> {
    let mut framer = SseFramer::new();
    let mut events = framer.push(include_bytes!("fixtures/chat_tools.sse"));
    events.extend(framer.finish());
    events
}

fn decode(events: &[chatbot_agent::wire::sse::SseEvent]) -> Vec<ResponseEvent> {
    let mut decoder = chat::StreamDecoder::new();
    let mut result = Vec::new();
    for event in events {
        result.extend(decoder.on_event(event).unwrap());
    }
    result
}

#[test]
fn request_serializes_messages_tools_and_call_pairs() {
    let request = chat::build_request(&prompt(), &options(false)).unwrap();
    assert_eq!(request["model"], "test-model");
    assert_eq!(request["stream"], true);
    assert_eq!(request["stream_options"]["include_usage"], true);
    assert_eq!(request["max_tokens"], 256);
    assert_eq!(request["reasoning_effort"], "medium");
    assert_eq!(
        request["messages"][0],
        json!({"role":"system", "content":"Be concise"})
    );
    assert_eq!(
        request["messages"][1]["content"][0],
        json!({"type":"text", "text":"What is in this picture?"})
    );
    assert_eq!(
        request["messages"][1]["content"][1],
        json!({"type":"image_url", "image_url":{"url":"https://example.test/image.png", "detail":"high"}})
    );
    assert_eq!(request["messages"][2]["role"], "assistant");
    assert_eq!(request["messages"][2]["content"], "I will check.");
    assert_eq!(
        request["messages"][2]["tool_calls"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(request["messages"][2]["tool_calls"][0]["id"], "call_1");
    assert_eq!(
        request["messages"][3],
        json!({"role":"tool", "tool_call_id":"call_1", "content":"A tea shop"})
    );
    assert_eq!(request["messages"][4]["content"], "Sunny\n[image omitted]");
    assert_eq!(
        request["messages"][5]["tool_calls"][0]["function"]["name"],
        "apply_patch"
    );
    assert_eq!(
        serde_json::from_str::<Value>(
            request["messages"][5]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        json!({"input":"*** Begin Patch"})
    );
    assert_eq!(request["tools"][0]["function"]["strict"], true);
    assert_eq!(
        request["tools"][1]["function"]["parameters"]["required"],
        json!(["input"])
    );
    assert_eq!(request["tool_choice"], "auto");
    assert_eq!(request["parallel_tool_calls"], true);
    assert_eq!(request["messages"][6]["content"], "Applied");
    assert_eq!(request["messages"][7]["content"], "And the weather?");
    assert!(request["messages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|message| message.to_string().find("private thought").is_none()));
}

#[test]
fn degraded_tool_results_use_user_messages_without_tool_fields() {
    let request = chat::build_request(&prompt(), &options(true)).unwrap();
    let messages = request["messages"].as_array().unwrap();
    assert!(messages.iter().all(|message| message["role"] != "tool"));
    assert!(messages
        .iter()
        .all(|message| message.get("tool_calls").is_none()));
    assert_eq!(messages[2]["content"], "I will check.\n[tool call call_1 lookup] {\"query\":\"tea\"}\n[tool call call_2 weather] {\"city\":\"Paris\"}");
    assert_eq!(
        messages[3]["content"],
        "[tool result call_1 lookup]\nA tea shop"
    );
    assert_eq!(
        messages[4]["content"],
        "[tool result call_2 weather]\nSunny\n[image omitted]"
    );
}

#[test]
fn decodes_fragmented_parallel_tool_calls_and_usage() {
    let decoded = decode(&fixture_events());
    let done = decoded
        .iter()
        .filter_map(|event| match event {
            ResponseEvent::OutputItemDone(item) => Some(item.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        done,
        vec![
            ResponseItem::Message {
                id: Some("msg_0".into()),
                role: Role::Assistant,
                content: vec![ContentItem::OutputText("Checking now.".into())],
                phase: None,
            },
            ResponseItem::FunctionCall {
                id: None,
                call_id: CallId("call_1".into()),
                name: "lookup".into(),
                namespace: None,
                arguments: "{\"query\":\"tea\"}".into(),
            },
            ResponseItem::FunctionCall {
                id: None,
                call_id: CallId("call_2".into()),
                name: "weather".into(),
                namespace: None,
                arguments: "{\"city\":\"Paris\"}".into(),
            },
        ]
    );
    let completions = decoded
        .iter()
        .filter(|event| matches!(event, ResponseEvent::Completed { .. }))
        .collect::<Vec<_>>();
    assert_eq!(completions.len(), 1);
    assert!(
        matches!(completions[0], ResponseEvent::Completed { response_id: Some(id), usage, end_turn: Some(false) } if id == "chatcmpl_fixture" && usage.input == 12 && usage.cached_input == 3 && usage.output == 5 && usage.reasoning_output == 2)
    );
}

#[test]
fn byte_at_a_time_sse_framing_has_identical_decode_events() {
    let payload = include_bytes!("fixtures/chat_tools.sse");
    let mut bytewise = SseFramer::new();
    let mut split_events = Vec::new();
    for byte in payload {
        split_events.extend(bytewise.push(&[*byte]));
    }
    split_events.extend(bytewise.finish());
    assert_eq!(decode(&split_events), decode(&fixture_events()));
}

#[test]
fn provider_error_chunk_is_reported() {
    let mut decoder = chat::StreamDecoder::new();
    let event = chatbot_agent::wire::sse::SseEvent {
        event: None,
        data: r#"{"error":{"type":"overloaded","message":"Try again"}}"#.into(),
    };
    assert!(
        matches!(decoder.on_event(&event), Err(WireError::Provider { status_or_type, message }) if status_or_type == "overloaded" && message == "Try again")
    );
}

#[test]
fn finish_without_done_emits_final_items_once() {
    let mut decoder = chat::StreamDecoder::new();
    for event in fixture_events().iter().take(8) {
        decoder.on_event(event).unwrap();
    }
    let first = decoder.finish();
    assert_eq!(
        first
            .iter()
            .filter(|event| matches!(event, ResponseEvent::OutputItemDone(_)))
            .count(),
        3
    );
    assert_eq!(
        first
            .iter()
            .filter(|event| matches!(event, ResponseEvent::Completed { .. }))
            .count(),
        1
    );
    assert!(decoder.finish().is_empty());
}
