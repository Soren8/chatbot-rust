use chatbot_agent::model::{Prompt, WireOptions};
use chatbot_agent::wire::{chat, messages, responses, sse::SseFramer};

fn opts() -> WireOptions {
    WireOptions {
        model: "test-model".into(),
        supports_custom_tools: true,
        supports_reasoning_items: true,
        tool_results_as_user_messages: false,
    }
}
fn prompt() -> Prompt {
    Prompt {
        instructions: "Be helpful".into(),
        input: vec![],
        tools: vec![],
        parallel_tool_calls: true,
        reasoning_effort: None,
        prompt_cache_key: None,
        max_output_tokens: None,
    }
}

#[test]
fn each_codec_builds_streaming_request() {
    let p = prompt();
    let o = opts();
    assert_eq!(responses::build_request(&p, &o).unwrap()["stream"], true);
    assert_eq!(chat::build_request(&p, &o).unwrap()["stream"], true);
    assert_eq!(messages::build_request(&p, &o).unwrap()["stream"], true);
}
#[test]
fn response_completion_decodes_usage() {
    let mut f = SseFramer::new();
    let events = f.push(include_bytes!("fixtures/responses.sse"));
    let mut d = responses::StreamDecoder::new();
    let all: Vec<_> = events.iter().flat_map(|e| d.on_event(e).unwrap()).collect();
    assert!(all.iter().any(|e|matches!(e,chatbot_agent::model::ResponseEvent::Completed{usage,..} if usage.input==12 && usage.cached_input==3 && usage.output==5 && usage.reasoning_output==2)));
}
#[test]
fn chat_completion_decodes_usage() {
    let mut f = SseFramer::new();
    let events = f.push(include_bytes!("fixtures/chat.sse"));
    let mut d = chat::StreamDecoder::new();
    let mut all = Vec::new();
    for e in &events {
        all.extend(d.on_event(e).unwrap());
    }
    assert!(all.iter().any(|e|matches!(e,chatbot_agent::model::ResponseEvent::Completed{usage,..} if usage.input==12 && usage.cached_input==3 && usage.output==5 && usage.reasoning_output==2)));
}
#[test]
fn messages_completion_decodes_usage() {
    let mut f = SseFramer::new();
    let events = f.push(include_bytes!("fixtures/messages.sse"));
    let mut d = messages::StreamDecoder::new();
    let mut all = Vec::new();
    for e in &events {
        all.extend(d.on_event(e).unwrap());
    }
    assert!(all.iter().any(|e|matches!(e,chatbot_agent::model::ResponseEvent::Completed{usage,..} if usage.input==12 && usage.cached_input==3 && usage.cache_write_input==2 && usage.output==5)));
}
#[test]
fn sse_handles_byte_splits_and_crlf_comments() {
    let payload = b":keepalive\r\nevent: message\r\ndata: caf\xc3\xa9\r\ndata: next\r\n\r\n";
    let mut bytewise = SseFramer::new();
    let mut got = Vec::new();
    for b in payload {
        got.extend(bytewise.push(&[*b]));
    }
    let mut whole = SseFramer::new();
    let together = whole.push(payload);
    assert_eq!(got, together);
    assert_eq!(got[0].event.as_deref(), Some("message"));
    assert_eq!(got[0].data, "café\nnext");
}
