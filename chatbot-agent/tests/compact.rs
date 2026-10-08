use chatbot_agent::{
    compact::{compact, SUMMARIZATION_PROMPT},
    history::{ContextManager, HistoryEntry},
    model::{ContentItem, ResponseItem, Role},
};
use chatbot_core::agent_thread::{CompactionPhase, EventBody, ItemId, TurnStatus};
use tokio_util::sync::CancellationToken;

mod common;
use common::{completed, message, setup};

fn user(text: &str) -> HistoryEntry {
    HistoryEntry {
        item: ResponseItem::Message {
            id: None,
            role: Role::User,
            content: vec![ContentItem::InputText(text.into())],
            phase: None,
        },
        provider: None,
    }
}

#[tokio::test]
async fn compaction_summarizes_and_replaces_history_atomically() {
    let (cfg, deps, client, sink) = setup(vec![Ok(vec![
        Ok(message("summary")),
        Ok(completed()),
    ])]);
    let mut history = ContextManager::from_items(vec![user("goal"), user("latest")]);

    let outcome = compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-1".into()),
        &CancellationToken::new(),
    )
    .await
    .expect("compaction succeeds");

    assert_eq!(outcome.usage.input, 2);
    assert_eq!(history.entries().len(), 3);
    assert!(matches!(
        &history.entries()[2].item,
        ResponseItem::Compaction { summary, .. } if summary == "summary"
    ));
    let prompts = client.prompts.lock().unwrap();
    assert!(prompts[0].tools.is_empty());
    assert!(matches!(prompts[0].input.last(), Some(ResponseItem::Message {
        role: Role::User,
        content,
        ..
    }) if matches!(content.as_slice(), [ContentItem::InputText(text)] if text == SUMMARIZATION_PROMPT)));
    let events = sink.events.lock().unwrap();
    assert!(matches!(
        &events[0],
        EventBody::ItemStarted { item: chatbot_core::agent_thread::ThreadItem::ContextCompaction {
            phase: CompactionPhase::Started,
            ..
        }}
    ));
    assert!(matches!(
        events.last(),
        Some(EventBody::ItemCompleted { item: chatbot_core::agent_thread::ThreadItem::ContextCompaction {
            phase: CompactionPhase::Completed,
            ..
        }})
    ));
    assert_eq!(sink.records.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn compaction_drops_oldest_history_after_context_window_error() {
    let (cfg, deps, client, _) = setup(vec![
        Err(chatbot_agent::client::ModelError::ContextWindowExceeded),
        Ok(vec![Ok(message("summary")), Ok(completed())]),
    ]);
    let mut history = ContextManager::from_items(vec![user("older"), user("newer")]);

    compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-2".into()),
        &CancellationToken::new(),
    )
    .await
    .expect("second request succeeds");

    let prompts = client.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 2);
    assert!(!prompts[1].input.iter().any(|item| matches!(
        item,
        ResponseItem::Message { role: Role::User, content, .. }
            if matches!(content.as_slice(), [ContentItem::InputText(text)] if text == "older")
    )));
}

#[tokio::test]
async fn compaction_failure_does_not_replace_history() {
    let (cfg, deps, _, _) = setup(vec![Err(
        chatbot_agent::client::ModelError::ContextWindowExceeded,
    )]);
    let mut history = ContextManager::new();
    let before = history.entries().to_vec();

    let result = compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-3".into()),
        &CancellationToken::new(),
    )
    .await;

    assert!(matches!(
        result,
        Err(chatbot_agent::compact::CompactionError::Failed(
            chatbot_core::agent_thread::TurnError::ContextWindowExceeded
        ))
    ));
    assert_eq!(history.entries(), before);
}

#[tokio::test]
async fn compaction_keeps_recent_user_messages_in_chronological_order() {
    let (cfg, deps, _, _) = setup(vec![Ok(vec![
        Ok(message("summary")),
        Ok(completed()),
    ])]);
    let oversized = HistoryEntry {
        item: ResponseItem::Other(serde_json::json!({"large": "x".repeat(100_000)})),
        provider: None,
    };
    let mut history = ContextManager::from_items(vec![
        oversized,
        user("recent one"),
        user("recent two"),
    ]);

    compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-recent-users".into()),
        &CancellationToken::new(),
    )
    .await
    .expect("compaction succeeds");

    let kept = history
        .entries()
        .iter()
        .filter_map(|entry| match &entry.item {
            ResponseItem::Message {
                role: Role::User,
                content,
                ..
            } => match content.as_slice() {
                [ContentItem::InputText(text)] => Some(text.as_str()),
                _ => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(kept, ["recent one", "recent two"], "kept lengths: {:?}", kept.iter().map(|text| text.len()).collect::<Vec<_>>());
}

#[tokio::test]
async fn compaction_retries_retryable_stream_errors() {
    let (cfg, deps, client, sink) = setup(vec![
        Ok(vec![Err(chatbot_agent::client::ModelError::Retryable {
            message: "temporary".into(),
            retry_after: Some(std::time::Duration::ZERO),
        })]),
        Ok(vec![Ok(message("summary")), Ok(completed())]),
    ]);
    let mut history = ContextManager::from_items(vec![user("goal")]);

    compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-retry".into()),
        &CancellationToken::new(),
    )
    .await
    .expect("retry succeeds");

    assert_eq!(client.prompts.lock().unwrap().len(), 2);
    assert!(sink.events.lock().unwrap().iter().any(|event| matches!(
        event,
        EventBody::StreamError { attempt: 1, .. }
    )));
}

#[tokio::test]
async fn compaction_context_retries_drop_one_oldest_entry_each_time() {
    let (cfg, deps, client, _) = setup(vec![
        Err(chatbot_agent::client::ModelError::ContextWindowExceeded),
        Err(chatbot_agent::client::ModelError::ContextWindowExceeded),
        Err(chatbot_agent::client::ModelError::ContextWindowExceeded),
        Err(chatbot_agent::client::ModelError::ContextWindowExceeded),
    ]);
    let mut history = ContextManager::from_items(vec![
        user("oldest"),
        user("middle"),
        user("newest"),
    ]);

    let result = compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-context-retries".into()),
        &CancellationToken::new(),
    )
    .await;

    assert!(matches!(
        result,
        Err(chatbot_agent::compact::CompactionError::Failed(
            chatbot_core::agent_thread::TurnError::ContextWindowExceeded
        ))
    ));
    let prompts = client.prompts.lock().unwrap();
    assert_eq!(prompts.len(), 4);
    for (index, omitted) in [None, Some("oldest"), Some("middle"), Some("newest")]
        .into_iter()
        .enumerate()
    {
        let users = prompts[index]
            .input
            .iter()
            .filter_map(|item| match item {
                ResponseItem::Message {
                    role: Role::User,
                    content,
                    ..
                } => match content.as_slice() {
                    [ContentItem::InputText(text)] if text != SUMMARIZATION_PROMPT => {
                        Some(text.as_str())
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect::<Vec<_>>();
        if let Some(omitted) = omitted {
            assert!(!users.contains(&omitted));
        }
        assert_eq!(users.len(), 3 - index);
    }
}

#[tokio::test]
async fn empty_summary_does_not_modify_history() {
    let (cfg, deps, _, sink) = setup(vec![Ok(vec![
        Ok(message("")),
        Ok(completed()),
    ])]);
    let mut history = ContextManager::from_items(vec![user("goal")]);
    let before = history.entries().to_vec();

    let result = compact(
        &cfg,
        &deps,
        &mut history,
        ItemId("compact-empty".into()),
        &CancellationToken::new(),
    )
    .await;

    assert!(matches!(
        result,
        Err(chatbot_agent::compact::CompactionError::Failed(
            chatbot_core::agent_thread::TurnError::Internal { reference }
        )) if reference == "empty_compaction"
    ));
    assert_eq!(history.entries(), before);
    assert!(sink.records.lock().unwrap().is_empty());
}

#[tokio::test]
async fn preturn_compaction_is_counted_and_turn_completes() {
    let (mut cfg, deps, client, _) = setup(vec![
        Ok(vec![Ok(message("summary")), Ok(completed())]),
        Ok(vec![Ok(message("answer")), Ok(completed())]),
    ]);
    cfg.compaction_limit = Some(1);
    let mut history = ContextManager::from_items(vec![user("old context")]);

    let outcome = chatbot_agent::turn::run_turn(
        &cfg,
        &deps,
        &mut history,
        common::input(),
        &chatbot_agent::turn::TurnInputQueue::default(),
        CancellationToken::new(),
    )
    .await;

    assert_eq!(outcome.status, TurnStatus::Completed);
    assert_eq!(outcome.usage.input, 4);
    assert_eq!(client.prompts.lock().unwrap().len(), 2);
}
