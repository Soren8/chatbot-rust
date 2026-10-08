use chatbot_agent::model::{
    CallId, ContentItem, Prompt, ResponseEvent, ResponseItem, Role, ToolOutputPayload, ToolSpec,
    WireOptions,
};
use chatbot_agent::wire::{messages, sse::SseFramer, WireError};
use serde_json::{json, Value};

fn opts() -> WireOptions {
    WireOptions {
        model: "test-model".into(),
        supports_custom_tools: true,
        supports_reasoning_items: true,
        tool_results_as_user_messages: false,
    }
}

fn base_prompt(input: Vec<ResponseItem>) -> Prompt {
    Prompt {
        instructions: "Base instructions".into(),
        input,
        tools: Vec::new(),
        parallel_tool_calls: true,
        reasoning_effort: None,
        prompt_cache_key: None,
        max_output_tokens: None,
    }
}

fn user_text(text: &str) -> ResponseItem {
    ResponseItem::Message {
        id: None,
        role: Role::User,
        content: vec![ContentItem::InputText(text.into())],
        phase: None,
    }
}

fn text_blocks(value: &Value) -> Vec<Value> {
    value.as_array().unwrap().clone()
}

fn request_prompt() -> Prompt {
    let mut prompt = base_prompt(vec![
        ResponseItem::Message {
            id: None,
            role: Role::Developer,
            content: vec![ContentItem::InputText("Developer rules".into())],
            phase: None,
        },
        ResponseItem::Message {
            id: None,
            role: Role::User,
            content: vec![
                ContentItem::InputText("Inspect this".into()),
                ContentItem::InputImage(chatbot_agent::model::ImageRef {
                    url: "data:image/png;base64,AAEC".into(),
                    detail: None,
                }),
            ],
            phase: None,
        },
        ResponseItem::Reasoning {
            id: "reason_1".into(),
            summary: Vec::new(),
            content: Some(vec!["Thinking".into(), " carefully".into()]),
            encrypted: None,
            provider_signature: Some("signature-1".into()),
        },
        ResponseItem::Message {
            id: None,
            role: Role::Assistant,
            content: vec![ContentItem::OutputText("Working".into())],
            phase: None,
        },
        ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("call_1".into()),
            name: "lookup".into(),
            namespace: None,
            arguments: "{\"query\":\"alpha\"}".into(),
        },
        ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("call_2".into()),
            name: "calculate".into(),
            namespace: None,
            arguments: "{\"value\":2}".into(),
        },
        ResponseItem::FunctionCallOutput {
            call_id: CallId("call_1".into()),
            output: ToolOutputPayload::Text("found".into()),
        },
        ResponseItem::FunctionCallOutput {
            call_id: CallId("call_2".into()),
            output: ToolOutputPayload::Text("two".into()),
        },
        ResponseItem::CustomToolCall {
            id: None,
            call_id: CallId("patch_1".into()),
            name: "apply_patch".into(),
            input: "*** Begin Patch".into(),
        },
        ResponseItem::CustomToolCallOutput {
            call_id: CallId("patch_1".into()),
            output: ToolOutputPayload::Text("applied".into()),
        },
        user_text("newest input"),
    ]);
    prompt.tools = vec![
        ToolSpec::Function {
            name: "lookup".into(),
            description: Some("Find records".into()),
            parameters: json!({"type":"object","properties":{"query":{"type":"string"}}}),
            strict: false,
        },
        ToolSpec::Custom {
            name: "apply_patch".into(),
            description: None,
            grammar: "patch".into(),
        },
    ];
    prompt.parallel_tool_calls = false;
    prompt
}

#[test]
fn request_encodes_messages_tools_and_cache_breakpoints() {
    let request = messages::build_request(&request_prompt(), &opts()).unwrap();
    let system = text_blocks(&request["system"]);
    assert_eq!(system.len(), 2);
    assert_eq!(system[0]["text"], "Base instructions");
    assert_eq!(system[1]["text"], "Developer rules");
    assert_eq!(system[1]["cache_control"]["type"], "ephemeral");

    let messages = request["messages"].as_array().unwrap();
    assert_eq!(
        messages
            .iter()
            .map(|m| m["role"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec!["user", "assistant", "user", "assistant", "user"]
    );
    assert_eq!(messages[0]["content"][1]["source"]["type"], "base64");
    assert_eq!(
        messages[0]["content"][1]["source"]["media_type"],
        "image/png"
    );
    assert_eq!(messages[1]["content"][0]["type"], "thinking");
    assert_eq!(messages[1]["content"][0]["thinking"], "Thinking carefully");
    assert_eq!(messages[1]["content"][0]["signature"], "signature-1");
    assert!(messages[1]["content"][2]["input"].is_object());
    assert_eq!(messages[2]["content"].as_array().unwrap().len(), 2);
    assert_eq!(messages[2]["content"][0]["type"], "tool_result");
    assert_eq!(messages[2]["content"][1]["type"], "tool_result");
    assert_eq!(
        messages[3]["content"][0]["input"]["input"],
        "*** Begin Patch"
    );
    assert_eq!(messages[4]["content"][0]["type"], "tool_result");
    assert_eq!(messages[4]["content"][1]["text"], "newest input");
    assert_eq!(
        messages[4]["content"][0]["cache_control"]["type"],
        "ephemeral"
    );
    assert_eq!(request["tools"][1]["cache_control"]["type"], "ephemeral");
    assert_eq!(request["tool_choice"]["disable_parallel_tool_use"], true);
}

fn decode_fixture() -> (Vec<ResponseEvent>, ResponseEvent) {
    let mut framer = SseFramer::new();
    let sse_events = framer.push(include_bytes!("fixtures/messages_tools.sse"));
    let mut decoder = messages::StreamDecoder::new();
    let mut events = Vec::new();
    for event in &sse_events {
        events.extend(decoder.on_event(event).unwrap());
    }
    let completed = events.pop().unwrap();
    (events, completed)
}

#[test]
fn stream_fixture_decodes_items_and_usage() {
    let (events, completed) = decode_fixture();
    let done: Vec<ResponseItem> = events
        .iter()
        .filter_map(|event| match event {
            ResponseEvent::OutputItemDone(item) => Some(item.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(done.len(), 4);
    assert!(
        matches!(&done[0], ResponseItem::Reasoning {id, content, provider_signature, ..}
        if id == "msg_tools_0" && content.as_ref().unwrap() == &["Plan tools"]
            && provider_signature.as_deref() == Some("sig_thinking"))
    );
    assert_eq!(
        done[1],
        ResponseItem::Message {
            id: None,
            role: Role::Assistant,
            content: vec![ContentItem::OutputText("Ready.".into())],
            phase: None,
        }
    );
    assert!(
        matches!(&done[2], ResponseItem::FunctionCall {call_id, name, arguments, ..}
        if call_id.0 == "tool_a" && name == "lookup" && arguments == "{\"query\":\"weather\"}")
    );
    assert!(
        matches!(&done[3], ResponseItem::FunctionCall {call_id, name, arguments, ..}
        if call_id.0 == "tool_b" && name == "calculate" && arguments == "{\"value\":42}")
    );
    assert_eq!(
        completed,
        ResponseEvent::Completed {
            response_id: Some("msg_tools".into()),
            usage: chatbot_core::agent_thread::TokenUsage {
                input: 40,
                cached_input: 7,
                cache_write_input: 3,
                output: 18,
                reasoning_output: 0,
            },
            end_turn: Some(false),
        }
    );
}

#[test]
fn bytewise_framing_decodes_identically() {
    let fixture = include_bytes!("fixtures/messages_tools.sse");
    let mut framer = SseFramer::new();
    let mut sse_events = Vec::new();
    for byte in fixture {
        sse_events.extend(framer.push(&[*byte]));
    }
    sse_events.extend(framer.finish());
    let mut decoder = messages::StreamDecoder::new();
    let bytewise: Vec<_> = sse_events
        .iter()
        .flat_map(|event| decoder.on_event(event).unwrap())
        .collect();
    let (expected_items, completed) = decode_fixture();
    let mut expected = expected_items;
    expected.push(completed);
    assert_eq!(bytewise, expected);
}

#[test]
fn decoded_items_round_trip_preserves_thinking_and_tool_ids() {
    let (events, _) = decode_fixture();
    let items = events
        .into_iter()
        .filter_map(|event| match event {
            ResponseEvent::OutputItemDone(item) => Some(item),
            _ => None,
        })
        .collect();
    let mut prompt = base_prompt(items);
    prompt.input.push(user_text("continue"));
    let request = messages::build_request(&prompt, &opts()).unwrap();
    let assistant = request["messages"].as_array().unwrap().first().unwrap();
    assert_eq!(assistant["content"][0]["type"], "thinking");
    assert_eq!(assistant["content"][0]["signature"], "sig_thinking");
    assert_eq!(assistant["content"][2]["id"], "tool_a");
    assert_eq!(assistant["content"][3]["id"], "tool_b");
}

#[test]
fn provider_error_is_decoded() {
    let event = chatbot_agent::wire::sse::SseEvent {
        event: Some("error".into()),
        data: json!({"type":"error","error":{"type":"overloaded_error","message":"busy"}})
            .to_string(),
    };
    assert!(matches!(messages::StreamDecoder::new().on_event(&event),
        Err(WireError::Provider {status_or_type, message})
            if status_or_type == "overloaded_error" && message == "busy"));
}

#[test]
fn thinking_budget_expands_small_output_limit() {
    let mut prompt = base_prompt(vec![]);
    prompt.reasoning_effort = Some("low".into());
    prompt.max_output_tokens = Some(100);
    let request = messages::build_request(&prompt, &opts()).unwrap();
    assert_eq!(request["thinking"]["budget_tokens"], 2048);
    assert_eq!(request["max_tokens"], 6144);
}
