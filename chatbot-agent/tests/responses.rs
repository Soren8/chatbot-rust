use chatbot_agent::model::{
    CallId, ContentItem, ImageRef, MessagePhase, Prompt, ResponseEvent, ResponseItem, Role,
    ToolOutputPayload, ToolSpec, WireOptions,
};
use chatbot_agent::wire::{responses, sse::SseFramer, WireError};
use serde_json::{json, Value};

fn options() -> WireOptions {
    WireOptions {
        model: "test-model".into(),
        supports_custom_tools: true,
        supports_reasoning_items: true,
        tool_results_as_user_messages: false,
    }
}

fn empty_prompt() -> Prompt {
    Prompt {
        instructions: "Follow the instructions".into(),
        input: Vec::new(),
        tools: Vec::new(),
        parallel_tool_calls: true,
        reasoning_effort: Some("medium".into()),
        prompt_cache_key: Some("thread-1".into()),
        max_output_tokens: Some(500),
    }
}

fn request_prompt() -> Prompt {
    let mut prompt = empty_prompt();
    prompt.input = vec![
        ResponseItem::Message {
            id: None,
            role: Role::User,
            content: vec![
                ContentItem::InputText("What is in this image?".into()),
                ContentItem::InputImage(ImageRef {
                    url: "https://example.test/image.png".into(),
                    detail: Some("high".into()),
                }),
            ],
            phase: None,
        },
        ResponseItem::Message {
            id: Some("assistant_msg".into()),
            role: Role::Assistant,
            content: vec![ContentItem::InputText("Checking.".into())],
            phase: Some(MessagePhase::Commentary),
        },
        ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("call_read".into()),
            name: "read_file".into(),
            namespace: None,
            arguments: "{\"path\":\"README.md\"}".into(),
        },
        ResponseItem::FunctionCallOutput {
            call_id: CallId("call_read".into()),
            output: ToolOutputPayload::Items(vec![ContentItem::InputText("file text".into())]),
        },
        ResponseItem::CustomToolCall {
            id: Some("patch_item".into()),
            call_id: CallId("call_patch".into()),
            name: "apply_patch".into(),
            input: "*** Begin Patch".into(),
        },
        ResponseItem::CustomToolCallOutput {
            call_id: CallId("call_patch".into()),
            output: ToolOutputPayload::Text("Applied".into()),
        },
        ResponseItem::Reasoning {
            id: "reasoning_1".into(),
            summary: vec!["Inspect the inputs".into()],
            content: None,
            encrypted: Some("encrypted_blob".into()),
            provider_signature: None,
        },
        ResponseItem::Message {
            id: Some("newest".into()),
            role: Role::User,
            content: vec![ContentItem::InputText("Continue".into())],
            phase: None,
        },
    ];
    prompt.tools = vec![
        ToolSpec::Function {
            name: "read_file".into(),
            description: None,
            parameters: json!({"type":"object"}),
            strict: true,
        },
        ToolSpec::Custom {
            name: "apply_patch".into(),
            description: Some("Apply a patch".into()),
            grammar: "start: PATCH".into(),
        },
    ];
    prompt
}

#[test]
fn request_serializes_items_tools_and_capabilities() {
    let prompt = request_prompt();
    let request = responses::build_request(&prompt, &options()).unwrap();

    assert_eq!(request["model"], "test-model");
    assert_eq!(request["instructions"], "Follow the instructions");
    assert_eq!(request["stream"], true);
    assert_eq!(request["store"], false);
    assert_eq!(request["tool_choice"], "auto");
    assert_eq!(request["parallel_tool_calls"], true);
    assert_eq!(request["prompt_cache_key"], "thread-1");
    assert_eq!(request["max_output_tokens"], 500);
    assert_eq!(
        request["reasoning"],
        json!({"effort":"medium","summary":"auto"})
    );
    assert_eq!(request["include"], json!(["reasoning.encrypted_content"]));

    let input = request["input"].as_array().unwrap();
    assert!(input[0].get("id").is_none());
    assert_eq!(
        input[0]["content"][0],
        json!({"type":"input_text","text":"What is in this image?"})
    );
    assert_eq!(
        input[0]["content"][1],
        json!({"type":"input_image","image_url":"https://example.test/image.png","detail":"high"})
    );
    assert_eq!(input[1]["content"][0]["type"], "output_text");
    assert!(input[2].get("id").is_none());
    assert_eq!(input[2]["call_id"], "call_read");
    assert_eq!(input[3]["output"][0]["type"], "input_text");
    assert_eq!(input[4]["type"], "custom_tool_call");
    assert_eq!(input[5]["type"], "custom_tool_call_output");
    assert_eq!(input[6]["encrypted_content"], "encrypted_blob");
    assert_eq!(
        input[6]["summary"][0],
        json!({"type":"summary_text","text":"Inspect the inputs"})
    );
    assert_eq!(request["tools"][0].get("description"), None);
    assert_eq!(request["tools"][1]["format"]["syntax"], "lark");
}

#[test]
fn request_downgrades_custom_tools_and_drops_unsupported_reasoning() {
    let prompt = request_prompt();
    let mut opts = options();
    opts.supports_custom_tools = false;
    opts.supports_reasoning_items = false;
    let request = responses::build_request(&prompt, &opts).unwrap();
    let input = request["input"].as_array().unwrap();

    assert_eq!(input[4]["type"], "function_call");
    assert_eq!(input[4]["name"], "apply_patch");
    assert_eq!(
        serde_json::from_str::<Value>(input[4]["arguments"].as_str().unwrap()).unwrap(),
        json!({"input":"*** Begin Patch"})
    );
    assert_eq!(input[5]["type"], "function_call_output");
    assert!(input.iter().all(|item| item["type"] != "reasoning"));
    assert!(request.get("include").is_none());
    assert_eq!(
        request["tools"][1]["parameters"]["additionalProperties"],
        false
    );
}

fn decode_chunks(chunks: &[&[u8]]) -> (Vec<ResponseEvent>, Result<(), WireError>) {
    let mut framer = SseFramer::new();
    let mut decoder = responses::StreamDecoder::new();
    let mut output = Vec::new();
    for chunk in chunks {
        for event in framer.push(chunk) {
            match decoder.on_event(&event) {
                Ok(events) => output.extend(events),
                Err(error) => return (output, Err(error)),
            }
        }
    }
    for event in framer.finish() {
        match decoder.on_event(&event) {
            Ok(events) => output.extend(events),
            Err(error) => return (output, Err(error)),
        }
    }
    (output, Ok(()))
}

fn fixture_events() -> Vec<ResponseEvent> {
    let fixture = include_bytes!("fixtures/responses_tools.sse");
    let (events, result) = decode_chunks(&[fixture]);
    result.unwrap();
    events
}

fn done_items(events: &[ResponseEvent]) -> Vec<ResponseItem> {
    events
        .iter()
        .filter_map(|event| match event {
            ResponseEvent::OutputItemDone(item) => Some(item.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn decodes_output_items_tool_deltas_and_usage() {
    let events = fixture_events();
    let expected_items = vec![
        ResponseItem::Reasoning {
            id: "rs_1".into(),
            summary: vec!["Need to inspect the request.".into()],
            content: Some(Vec::new()),
            encrypted: Some("enc_reasoning_1".into()),
            provider_signature: None,
        },
        ResponseItem::Message {
            id: Some("msg_1".into()),
            role: Role::Assistant,
            content: vec![ContentItem::OutputText("I will check both files.".into())],
            phase: Some(MessagePhase::Commentary),
        },
        ResponseItem::FunctionCall {
            id: Some("fc_1".into()),
            call_id: CallId("call_alpha".into()),
            name: "read_file".into(),
            namespace: None,
            arguments: "{\"path\":\"a.rs\"}".into(),
        },
        ResponseItem::FunctionCall {
            id: Some("fc_2".into()),
            call_id: CallId("call_beta".into()),
            name: "read_file".into(),
            namespace: None,
            arguments: "{\"path\":\"b.rs\"}".into(),
        },
    ];
    assert_eq!(done_items(&events), expected_items);

    let call_ids = events
        .iter()
        .filter_map(|event| match event {
            ResponseEvent::ToolCallInputDelta { call_id, .. } => Some(call_id.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        call_ids,
        vec![CallId("call_alpha".into()), CallId("call_beta".into())]
    );

    assert!(events.iter().any(|event| matches!(
        event,
        ResponseEvent::Completed { response_id: Some(id), usage, end_turn: None }
            if id == "resp_tools"
                && usage.input == 120
                && usage.cached_input == 30
                && usage.cache_write_input == 0
                && usage.output == 45
                && usage.reasoning_output == 12
    )));
}

#[test]
fn bytewise_sse_input_decodes_identically() {
    let fixture = include_bytes!("fixtures/responses_tools.sse");
    let byte_chunks = fixture.iter().map(std::slice::from_ref).collect::<Vec<_>>();
    assert_eq!(decode_chunks(&[fixture]).0, decode_chunks(&byte_chunks).0);
}

#[test]
fn output_items_round_trip_through_request_builder() {
    let mut prompt = empty_prompt();
    prompt.input = done_items(&fixture_events());
    let request = responses::build_request(&prompt, &options()).unwrap();
    let input = request["input"].as_array().unwrap();

    assert_eq!(input[0]["type"], "reasoning");
    assert_eq!(input[0]["encrypted_content"], "enc_reasoning_1");
    assert_eq!(input[2]["call_id"], "call_alpha");
    assert_eq!(input[2]["arguments"], "{\"path\":\"a.rs\"}");
    assert_eq!(input[3]["call_id"], "call_beta");
    assert_eq!(input[3]["arguments"], "{\"path\":\"b.rs\"}");
}

#[test]
fn provider_failures_preserve_codes() {
    let mut decoder = responses::StreamDecoder::new();
    let failed = chatbot_agent::wire::sse::SseEvent {
        event: Some("response.failed".into()),
        data: json!({
            "type":"response.failed",
            "response":{"error":{"code":"server_error","message":"Generation failed"}},
        })
        .to_string(),
    };
    assert!(matches!(
        decoder.on_event(&failed),
        Err(WireError::Provider { status_or_type, message })
            if status_or_type == "server_error" && message == "Generation failed"
    ));

    let error = chatbot_agent::wire::sse::SseEvent {
        event: Some("error".into()),
        data: json!({"type":"error","error":{"code":"rate_limit","message":"Slow down"}})
            .to_string(),
    };
    assert!(matches!(
        decoder.on_event(&error),
        Err(WireError::Provider { status_or_type, message })
            if status_or_type == "rate_limit" && message == "Slow down"
    ));
}

#[test]
fn other_item_types_remain_forward_compatible() {
    let item = json!({"type":"future_item","value":1});
    let event = chatbot_agent::wire::sse::SseEvent {
        event: Some("response.output_item.done".into()),
        data: json!({"item":item}).to_string(),
    };
    let mut decoder = responses::StreamDecoder::new();
    assert_eq!(
        decoder.on_event(&event).unwrap(),
        vec![ResponseEvent::OutputItemDone(ResponseItem::Other(
            json!({"type":"future_item","value":1})
        ))]
    );
}
