use chatbot_agent::history::{compaction_limit, ContextManager, HistoryEntry, PromptCaps};
use chatbot_agent::model::{
    CallId, ContentItem, ImageRef, MessagePhase, ResponseItem, Role, ToolOutputPayload,
};
use chatbot_core::agent_thread::TokenUsage;
use serde_json::json;

fn entry(item: ResponseItem) -> HistoryEntry {
    HistoryEntry {
        item,
        provider: None,
    }
}

fn call(id: &str) -> ResponseItem {
    ResponseItem::FunctionCall {
        id: None,
        call_id: CallId(id.to_owned()),
        name: "tool".to_owned(),
        namespace: None,
        arguments: "{}".to_owned(),
    }
}

fn custom_call(id: &str) -> ResponseItem {
    ResponseItem::CustomToolCall {
        id: None,
        call_id: CallId(id.to_owned()),
        name: "tool".to_owned(),
        input: "{}".to_owned(),
    }
}

fn output(id: &str, text: &str) -> ResponseItem {
    ResponseItem::FunctionCallOutput {
        call_id: CallId(id.to_owned()),
        output: ToolOutputPayload::Text(text.to_owned()),
    }
}

fn custom_output(id: &str, text: &str) -> ResponseItem {
    ResponseItem::CustomToolCallOutput {
        call_id: CallId(id.to_owned()),
        output: ToolOutputPayload::Text(text.to_owned()),
    }
}

fn caps() -> PromptCaps {
    PromptCaps {
        provider: "provider-a".to_owned(),
        accepts_images: true,
        accepts_other_items: false,
        tool_output_token_cap: 10_000,
    }
}

#[test]
fn missing_call_output_is_inserted_immediately_after_call() {
    let manager = ContextManager::from_items(vec![entry(call("c1"))]);
    assert_eq!(
        manager.for_prompt(&caps()),
        vec![call("c1"), output("c1", "aborted"),]
    );
}

#[test]
fn orphan_output_is_removed() {
    let manager = ContextManager::from_items(vec![entry(output("orphan", "done"))]);
    assert!(manager.for_prompt(&caps()).is_empty());
}

#[test]
fn images_in_messages_and_tool_outputs_are_replaced() {
    let mut prompt_caps = caps();
    prompt_caps.accepts_images = false;
    let message = ResponseItem::Message {
        id: None,
        role: Role::User,
        content: vec![ContentItem::InputImage(ImageRef {
            url: "https://example.test/image".to_owned(),
            detail: None,
        })],
        phase: None::<MessagePhase>,
    };
    let tool_call = call("c1");
    let tool_result = ResponseItem::FunctionCallOutput {
        call_id: CallId("c1".to_owned()),
        output: ToolOutputPayload::Items(vec![ContentItem::InputImage(ImageRef {
            url: "https://example.test/tool-image".to_owned(),
            detail: None,
        })]),
    };
    let manager =
        ContextManager::from_items(vec![entry(message), entry(tool_call), entry(tool_result)]);
    let items = manager.for_prompt(&prompt_caps);
    assert!(matches!(
        &items[0],
        ResponseItem::Message { content, .. }
            if content == &vec![ContentItem::InputText("[image omitted]".to_owned())]
    ));
    assert!(matches!(
        &items[2],
        ResponseItem::FunctionCallOutput { output: ToolOutputPayload::Items(content), .. }
            if content == &vec![ContentItem::InputText("[image omitted]".to_owned())]
    ));
}

#[test]
fn foreign_reasoning_is_dropped_and_same_provider_is_kept() {
    let reasoning = |id: &str| ResponseItem::Reasoning {
        id: id.to_owned(),
        summary: vec![],
        content: None,
        encrypted: None,
        provider_signature: None,
    };
    let manager = ContextManager::from_items(vec![
        HistoryEntry {
            item: reasoning("foreign"),
            provider: Some("provider-b".to_owned()),
        },
        HistoryEntry {
            item: reasoning("native"),
            provider: Some("provider-a".to_owned()),
        },
    ]);
    assert_eq!(manager.for_prompt(&caps()), vec![reasoning("native")]);
}

#[test]
fn other_items_follow_provider_capability() {
    let other = ResponseItem::Other(json!({"opaque": true}));
    let manager = ContextManager::from_items(vec![entry(other.clone())]);
    assert!(manager.for_prompt(&caps()).is_empty());
    let mut accepts_other = caps();
    accepts_other.accepts_other_items = true;
    assert_eq!(manager.for_prompt(&accepts_other), vec![other]);
}

#[test]
fn oversized_tool_text_keeps_head_tail_and_omission_marker() {
    let mut prompt_caps = caps();
    prompt_caps.tool_output_token_cap = 2;
    let manager = ContextManager::from_items(vec![
        entry(call("c1")),
        entry(output("c1", "abcdefghijklmno")),
    ]);
    let items = manager.for_prompt(&prompt_caps);
    let ResponseItem::FunctionCallOutput {
        output: ToolOutputPayload::Text(text),
        ..
    } = &items[1]
    else {
        panic!("expected truncated text output");
    };
    assert!(text.starts_with("abcd"));
    assert!(text.ends_with("lmno"));
    assert!(text.contains("tokens omitted"));
}

#[test]
fn truncation_does_not_panic_at_multibyte_character_boundaries() {
    let mut prompt_caps = caps();
    prompt_caps.tool_output_token_cap = 2;
    let manager =
        ContextManager::from_items(vec![entry(call("c1")), entry(output("c1", "aééééééz"))]);
    let items = manager.for_prompt(&prompt_caps);
    assert!(matches!(
        &items[1],
        ResponseItem::FunctionCallOutput { output: ToolOutputPayload::Text(text), .. }
            if text.contains("tokens omitted")
    ));
}

#[test]
fn for_prompt_does_not_mutate_history_entries() {
    let original = vec![entry(call("c1")), entry(output("c1", "ok"))];
    let manager = ContextManager::from_items(original.clone());
    let _ = manager.for_prompt(&caps());
    assert_eq!(manager.entries(), original);
}

#[test]
fn estimated_tokens_uses_usage_then_estimates_new_items() {
    let mut manager = ContextManager::from_items(vec![entry(call("before"))]);
    let before_usage = manager.estimated_tokens();
    manager.set_last_usage(TokenUsage {
        input: 12,
        output: 7,
        ..TokenUsage::default()
    });
    assert_eq!(manager.estimated_tokens(), 19);
    manager.record([entry(call("after"))]);
    let serialized = serde_json::to_string(&call("after")).unwrap();
    assert_eq!(
        manager.estimated_tokens(),
        19 + serialized.len().div_ceil(4) as u64
    );
    assert!(before_usage > 0);
}

#[test]
fn replace_resets_usage_accounting() {
    let mut manager = ContextManager::from_items(vec![entry(call("before"))]);
    manager.set_last_usage(TokenUsage {
        input: 30,
        output: 5,
        ..TokenUsage::default()
    });
    manager.replace(vec![entry(call("replacement"))]);
    let expected = serde_json::to_string(&call("replacement"))
        .unwrap()
        .len()
        .div_ceil(4) as u64;
    assert_eq!(manager.estimated_tokens(), expected);
}

#[test]
fn compaction_limit_handles_all_option_combinations() {
    assert_eq!(compaction_limit(None, None), None);
    assert_eq!(compaction_limit(Some(100), None), Some(90));
    assert_eq!(compaction_limit(None, Some(40)), Some(40));
    assert_eq!(compaction_limit(Some(100), Some(80)), Some(80));
    assert_eq!(compaction_limit(Some(100), Some(95)), Some(90));
}

#[test]
fn custom_tool_calls_receive_aborted_outputs() {
    let manager = ContextManager::from_items(vec![entry(custom_call("custom"))]);
    assert_eq!(
        manager.for_prompt(&caps()),
        vec![custom_call("custom"), custom_output("custom", "aborted")]
    );
}

#[test]
fn message_items_round_trip_through_json() {
    let item = ResponseItem::Message {
        id: Some("item-1".to_owned()),
        role: Role::User,
        content: vec![
            ContentItem::InputText("hello".to_owned()),
            ContentItem::InputImage(ImageRef {
                url: "data:image/png;base64,AA==".to_owned(),
                detail: None,
            }),
            ContentItem::OutputText("hi".to_owned()),
        ],
        phase: None,
    };
    let value = serde_json::to_value(&item).expect("message serializes");
    assert_eq!(serde_json::from_value::<ResponseItem>(value).unwrap(), item);
}

#[test]
fn tool_output_items_round_trip_through_json() {
    for output in [
        ToolOutputPayload::Text("done".to_owned()),
        ToolOutputPayload::Items(vec![ContentItem::InputText("listing".to_owned())]),
    ] {
        let item = ResponseItem::FunctionCallOutput {
            call_id: CallId("call-1".to_owned()),
            output,
        };
        let value = serde_json::to_value(&item).expect("tool output serializes");
        assert_eq!(serde_json::from_value::<ResponseItem>(value).unwrap(), item);
    }
}
