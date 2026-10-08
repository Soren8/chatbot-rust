use std::{sync::Arc, time::Duration};

use chatbot_agent::{
    client::ModelError,
    history::ContextManager,
    model::{
        CallId, ContentItem, MessagePhase, ResponseEvent, ResponseItem, Role, ToolOutputPayload,
        ToolSpec,
    },
    sink::EventSink,
    tools::{ToolFuture, ToolInvocation, ToolResult, ToolRouter},
    turn::{run_turn, TurnInputQueue},
};
use chatbot_core::agent_thread::{EventBody, ThreadItem, TurnStatus, UserInput};
use tokio_util::sync::CancellationToken;

mod common;
use common::{completed, input, message, setup};

#[tokio::test]
async fn text_turn_records_history_and_lifecycle() {
    let (cfg, deps, _, sink) = setup(vec![Ok(vec![
        Ok(ResponseEvent::OutputItemAdded(ResponseItem::Message {
            id: Some("m_0".into()),
            role: Role::Assistant,
            content: Vec::new(),
            phase: None,
        })),
        Ok(ResponseEvent::OutputTextDelta {
            item_id: "m_0".into(),
            delta: "hello".into(),
        }),
        Ok(message("hello")),
        Ok(completed()),
    ])]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(history.entries().len(), 2);
    let events = sink.events.lock().unwrap();
    assert!(matches!(
        events.first(),
        Some(EventBody::TurnStarted { .. })
    ));
    let delta_id = events
        .iter()
        .find_map(|event| match event {
            EventBody::AgentMessageDelta { item_id, .. } => Some(item_id.clone()),
            _ => None,
        })
        .expect("missing text delta");
    let completed_id = events
        .iter()
        .find_map(|event| match event {
            EventBody::ItemCompleted {
                item: ThreadItem::AgentMessage { id, .. },
            } => Some(id.clone()),
            _ => None,
        })
        .expect("missing completed message");
    assert_eq!(delta_id, completed_id);
    assert!(matches!(
        events.last(),
        Some(EventBody::TurnCompleted { .. })
    ));
}

#[tokio::test]
async fn retryable_stream_error_retries_then_completes() {
    let (cfg, deps, _, sink) = setup(vec![
        Ok(vec![Err(ModelError::Retryable {
            message: "temporary".into(),
            retry_after: Some(Duration::ZERO),
        })]),
        Ok(vec![Ok(message("ok")), Ok(completed())]),
    ]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert!(sink
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|event| matches!(event, EventBody::StreamError { attempt: 1, .. })));
}

#[tokio::test]
async fn preturn_compaction_fails_on_empty_history() {
    let (mut cfg, deps, client, sink) = setup(vec![
        Err(ModelError::ContextWindowExceeded),
        Err(ModelError::ContextWindowExceeded),
        Err(ModelError::ContextWindowExceeded),
        Err(ModelError::ContextWindowExceeded),
    ]);
    cfg.compaction_limit = Some(0);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(
        outcome.status,
        TurnStatus::Failed(chatbot_core::agent_thread::TurnError::ContextWindowExceeded)
    );
    assert_eq!(client.prompts.lock().unwrap().len(), 1);
    assert!(sink
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|event| matches!(event, EventBody::Error { .. })));
}

#[tokio::test]
async fn calls_receive_outputs_before_follow_up_prompt() {
    let calls = vec![
        Ok(ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("a".into()),
            name: "slow".into(),
            namespace: None,
            arguments: "{}".into(),
        })),
        Ok(ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("b".into()),
            name: "fast".into(),
            namespace: None,
            arguments: "{}".into(),
        })),
        Ok(completed()),
    ];
    let (cfg, deps, client, _) = setup(vec![
        Ok(calls),
        Ok(vec![Ok(message("finished")), Ok(completed())]),
    ]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    let prompts = client.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 2);
    assert!(prompts[1].input.iter().any(
        |item| matches!(item, ResponseItem::FunctionCallOutput { call_id, .. } if call_id.0 == "a")
    ));
    assert!(prompts[1].input.iter().any(
        |item| matches!(item, ResponseItem::FunctionCallOutput { call_id, .. } if call_id.0 == "b")
    ));
    assert!(matches!(
        history.entries()[1].item,
        ResponseItem::FunctionCall { .. }
    ));
}

#[tokio::test]
async fn non_parallel_safe_call_blocks_calls_before_and_after() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct OverlapTools {
        active: Arc<AtomicBool>,
        overlap: Arc<AtomicUsize>,
    }
    impl ToolRouter for OverlapTools {
        fn specs(&self) -> Vec<ToolSpec> {
            Vec::new()
        }
        fn is_parallel_safe(&self, name: &str) -> bool {
            name != "unsafe"
        }
        fn dispatch(
            &self,
            call: ToolInvocation,
            _: Arc<dyn EventSink>,
            _: CancellationToken,
        ) -> ToolFuture {
            let active = self.active.clone();
            let overlap = self.overlap.clone();
            Box::pin(async move {
                if active.swap(true, Ordering::SeqCst) {
                    overlap.fetch_add(1, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                active.store(false, Ordering::SeqCst);
                ToolResult {
                    output: ToolOutputPayload::Text(call.name),
                    success: true,
                }
            })
        }
    }
    let calls = ["fast-before", "unsafe", "fast-after"]
        .into_iter()
        .map(|name| {
            Ok(ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
                id: None,
                call_id: CallId(name.into()),
                name: name.into(),
                namespace: None,
                arguments: "{}".into(),
            }))
        })
        .chain(std::iter::once(Ok(completed())))
        .collect();
    let (cfg, mut deps, _, _) = setup(vec![
        Ok(calls),
        Ok(vec![Ok(message("done")), Ok(completed())]),
    ]);
    let overlap = Arc::new(AtomicUsize::new(0));
    deps.tools = Arc::new(OverlapTools {
        active: Arc::new(AtomicBool::new(false)),
        overlap: overlap.clone(),
    });
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(
        overlap.load(Ordering::SeqCst),
        0,
        "unsafe calls must serialize both earlier and later calls"
    );
}

#[tokio::test]
async fn model_context_error_is_typed() {
    let (cfg, deps, _, _) = setup(vec![
        Err(ModelError::ContextWindowExceeded),
        Err(ModelError::ContextWindowExceeded),
        Err(ModelError::ContextWindowExceeded),
        Err(ModelError::ContextWindowExceeded),
    ]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(
        outcome.status,
        TurnStatus::Failed(chatbot_core::agent_thread::TurnError::ContextWindowExceeded)
    );
}

#[tokio::test]
async fn queue_input_is_recorded_as_steer() {
    let (cfg, deps, _, sink) = setup(vec![
        Ok(vec![Ok(message("first")), Ok(completed())]),
        Ok(vec![Ok(message("second")), Ok(completed())]),
    ]);
    let queue = TurnInputQueue::default();
    queue.push(vec![UserInput::Text {
        text: "steer".into(),
    }]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &queue,
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert!(sink.events.lock().unwrap().iter().any(|event| matches!(
        event,
        EventBody::ItemCompleted {
            item: ThreadItem::UserMessage {
                kind: chatbot_core::agent_thread::UserMessageKind::Steer,
                ..
            }
        }
    )));
}

#[tokio::test]
async fn anthropic_message_without_done_id_reuses_delta_id() {
    let (cfg, deps, _, sink) = setup(vec![Ok(vec![
        Ok(ResponseEvent::OutputTextDelta {
            item_id: "m_0".into(),
            delta: "hello".into(),
        }),
        Ok(ResponseEvent::OutputItemDone(ResponseItem::Message {
            id: None,
            role: Role::Assistant,
            content: vec![ContentItem::OutputText("hello".into())],
            phase: Some(MessagePhase::FinalAnswer),
        })),
        Ok(completed()),
    ])]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    let events = sink.events.lock().unwrap();
    let delta_id = events
        .iter()
        .find_map(|event| match event {
            EventBody::AgentMessageDelta { item_id, .. } => Some(item_id),
            _ => None,
        })
        .expect("missing text delta");
    let completed_id = events
        .iter()
        .find_map(|event| match event {
            EventBody::ItemCompleted {
                item: ThreadItem::AgentMessage { id, .. },
            } => Some(id),
            _ => None,
        })
        .expect("missing completed message");
    assert_eq!(delta_id, completed_id);
}

#[tokio::test]
async fn unsuccessful_tool_output_does_not_fail_turn() {
    struct ErrorTools;
    impl ToolRouter for ErrorTools {
        fn specs(&self) -> Vec<ToolSpec> {
            Vec::new()
        }
        fn is_parallel_safe(&self, _: &str) -> bool {
            true
        }
        fn dispatch(
            &self,
            _: ToolInvocation,
            _: Arc<dyn EventSink>,
            _: CancellationToken,
        ) -> ToolFuture {
            Box::pin(async {
                ToolResult {
                    output: ToolOutputPayload::Text("unknown tool".into()),
                    success: false,
                }
            })
        }
    }
    let call = ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
        id: None,
        call_id: CallId("missing".into()),
        name: "unknown".into(),
        namespace: None,
        arguments: "{}".into(),
    });
    let (cfg, mut deps, _, _) = setup(vec![
        Ok(vec![Ok(call), Ok(completed())]),
        Ok(vec![Ok(message("done")), Ok(completed())]),
    ]);
    deps.tools = Arc::new(ErrorTools);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Completed);
    assert!(history.entries().iter().any(|entry| matches!(
        &entry.item,
        ResponseItem::FunctionCallOutput { call_id, output: ToolOutputPayload::Text(text) }
            if call_id.0 == "missing" && text == "unknown tool"
    )));
}

#[tokio::test]
async fn interruption_does_not_duplicate_already_recorded_tool_output() {
    struct DelayedTools;
    impl ToolRouter for DelayedTools {
        fn specs(&self) -> Vec<ToolSpec> {
            Vec::new()
        }
        fn is_parallel_safe(&self, _: &str) -> bool {
            true
        }
        fn dispatch(
            &self,
            call: ToolInvocation,
            _: Arc<dyn EventSink>,
            cancel: CancellationToken,
        ) -> ToolFuture {
            Box::pin(async move {
                if call.call_id.0 == "first" {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    ToolResult {
                        output: ToolOutputPayload::Text("finished".into()),
                        success: true,
                    }
                } else {
                    cancel.cancelled().await;
                    ToolResult {
                        output: ToolOutputPayload::Text("aborted".into()),
                        success: false,
                    }
                }
            })
        }
    }
    let calls = vec![
        Ok(ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("first".into()),
            name: "first".into(),
            namespace: None,
            arguments: "{}".into(),
        })),
        Ok(ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
            id: None,
            call_id: CallId("second".into()),
            name: "second".into(),
            namespace: None,
            arguments: "{}".into(),
        })),
    ];
    let (cfg, mut deps, _, _) = setup(vec![Ok(calls)]);
    deps.tools = Arc::new(DelayedTools);
    let cancel = CancellationToken::new();
    let cancel_after = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(35)).await;
        cancel_after.cancel();
    });
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        cancel,
    )
    .await;
    assert_eq!(outcome.status, TurnStatus::Interrupted);
    let outputs = history
        .entries()
        .iter()
        .filter_map(|entry| match &entry.item {
            ResponseItem::FunctionCallOutput { call_id, .. } => Some(call_id.0.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(outputs.iter().filter(|id| **id == "first").count(), 1);
    assert_eq!(outputs.iter().filter(|id| **id == "second").count(), 1);
    assert_eq!(outputs.len(), 2);
}

#[tokio::test]
async fn follow_up_compacts_before_next_sampling_step() {
    let tool_call = ResponseEvent::OutputItemDone(ResponseItem::FunctionCall {
        id: None,
        call_id: CallId("compact-tool".into()),
        name: "tool".into(),
        namespace: None,
        arguments: "{}".into(),
    });
    let (mut cfg, deps, client, sink) = setup(vec![
        Ok(vec![Ok(tool_call), Ok(completed())]),
        Ok(vec![Ok(message("handoff")), Ok(completed())]),
        Ok(vec![Ok(message("done")), Ok(completed())]),
    ]);
    cfg.compaction_limit = Some(1);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome.status, TurnStatus::Completed);
    assert!(sink.records.lock().unwrap().iter().any(|entry| matches!(
        entry.item,
        ResponseItem::Compaction { .. }
    )));
    let prompts = client.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 3);
    assert!(matches!(
        prompts[2].input.first(),
        Some(ResponseItem::Message { role: Role::User, .. })
    ));
    assert!(prompts[2]
        .input
        .iter()
        .any(|item| matches!(item, ResponseItem::Compaction { .. })));
}

#[tokio::test]
async fn sampling_context_error_compacts_and_retries_step() {
    let (cfg, deps, client, sink) = setup(vec![
        Err(ModelError::ContextWindowExceeded),
        Ok(vec![Ok(message("handoff")), Ok(completed())]),
        Ok(vec![Ok(message("answer")), Ok(completed())]),
    ]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(client.prompts.lock().unwrap().len(), 3);
    assert!(sink.records.lock().unwrap().iter().any(|entry| matches!(
        entry.item,
        ResponseItem::Compaction { .. }
    )));
}

#[tokio::test]
async fn repeated_sampling_context_error_after_compaction_fails() {
    let (cfg, deps, client, _) = setup(vec![
        Err(ModelError::ContextWindowExceeded),
        Ok(vec![Ok(message("handoff")), Ok(completed())]),
        Err(ModelError::ContextWindowExceeded),
    ]);
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;

    assert_eq!(
        outcome.status,
        TurnStatus::Failed(chatbot_core::agent_thread::TurnError::ContextWindowExceeded)
    );
    assert_eq!(client.prompts.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn exhausted_retry_fails_provider_unavailable() {
    let (mut cfg, deps, _, sink) = setup(vec![
        Ok(vec![Err(ModelError::Retryable {
            message: "one".into(),
            retry_after: Some(Duration::ZERO),
        })]),
        Ok(vec![Err(ModelError::Retryable {
            message: "two".into(),
            retry_after: Some(Duration::ZERO),
        })]),
    ]);
    cfg.max_stream_retries = 1;
    let mut history = ContextManager::new();
    let outcome = run_turn(
        &cfg,
        &deps,
        &mut history,
        input(),
        &TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;
    assert_eq!(
        outcome.status,
        TurnStatus::Failed(chatbot_core::agent_thread::TurnError::ProviderUnavailable {
            attempts: 2
        })
    );
    assert!(sink
        .events
        .lock()
        .unwrap()
        .iter()
        .any(|event| matches!(event, EventBody::Error { .. })));
}

#[tokio::test]
async fn context_items_are_recorded_once_before_the_user_message() {
    let (mut cfg, deps, client, _) = setup(vec![
        Ok(vec![Ok(message("one")), Ok(completed())]),
        Ok(vec![Ok(message("two")), Ok(completed())]),
        Ok(vec![Ok(message("three")), Ok(completed())]),
    ]);
    let context = |text: &str| ResponseItem::Message {
        id: None,
        role: Role::User,
        content: vec![ContentItem::InputText(text.into())],
        phase: None,
    };
    let mut history = ContextManager::new();
    for docs in ["docs v1", "docs v1", "docs v2"] {
        cfg.context = vec![context(docs)];
        let outcome = run_turn(
            &cfg,
            &deps,
            &mut history,
            input(),
            &TurnInputQueue::default(),
            CancellationToken::new(),
        )
        .await;
        assert_eq!(outcome.status, TurnStatus::Completed);
    }

    let prompts = client.prompts.lock().unwrap();
    assert_eq!(prompts[0].input.len(), 2);
    assert_eq!(prompts[0].input[0], context("docs v1"));
    assert_eq!(prompts[1].input.len(), 4);
    assert_eq!(prompts[2].input.len(), 7);
    assert_eq!(prompts[2].input[5], context("docs v2"));
}
