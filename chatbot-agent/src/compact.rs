//! Local model-history compaction (agent-loop.md §7).

use chatbot_core::agent_thread::{
    CompactionPhase, EventBody, ItemId, ThreadItem, TokenUsage, TurnError,
};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::{
    client::{ModelError, ResponseStream},
    history::{estimate_item_tokens, ContextManager, HistoryEntry},
    model::{ContentItem, Prompt, ResponseEvent, ResponseItem, Role},
    turn::{map_error, retry, SamplingFailure, TurnConfig, TurnDeps},
};

pub const SUMMARIZATION_PROMPT: &str = "Create a concise plain-text handoff summary of the conversation. Cover the user's goal, key decisions, files and identifiers touched (preserve identifiers verbatim), current state, and open tasks or next steps.";
pub const RECENT_USER_MESSAGE_BUDGET: u64 = 20_000;

#[derive(Debug, Clone)]
pub struct CompactionOutcome {
    pub usage: TokenUsage,
    pub tokens_before: u64,
    pub tokens_after: u64,
}

#[derive(Debug)]
pub enum CompactionError {
    Interrupted,
    Failed(TurnError),
}

pub async fn compact(
    cfg: &TurnConfig,
    deps: &TurnDeps,
    history: &mut ContextManager,
    item_id: ItemId,
    cancel: &CancellationToken,
) -> Result<CompactionOutcome, CompactionError> {
    let tokens_before = history.estimated_tokens();
    let started = ThreadItem::ContextCompaction {
        id: item_id.clone(),
        phase: CompactionPhase::Started,
        tokens_before,
        tokens_after: 0,
    };
    if deps
        .sink
        .emit(cfg.turn_id, vec![EventBody::ItemStarted { item: started }])
        .await
        .is_err()
    {
        return Err(internal_sink());
    }

    let mut working_items = history.entries().to_vec();
    let mut dropped = 0;
    let mut retries = 0;
    let (usage, summary) = loop {
        if cancel.is_cancelled() {
            return Err(CompactionError::Interrupted);
        }
        let working = ContextManager::from_items(working_items.clone());
        let mut prompt = working.for_prompt(&cfg.caps);
        prompt.push(ResponseItem::Message {
            id: None,
            role: Role::User,
            content: vec![ContentItem::InputText(SUMMARIZATION_PROMPT.to_owned())],
            phase: None,
        });
        let request = Prompt {
            instructions: cfg.instructions.clone(),
            input: prompt,
            tools: Vec::new(),
            parallel_tool_calls: false,
            reasoning_effort: cfg.reasoning_effort.clone(),
            prompt_cache_key: cfg.prompt_cache_key.clone(),
            max_output_tokens: cfg.max_output_tokens,
        };
        let stream = tokio::select! {
            _ = cancel.cancelled() => return Err(CompactionError::Interrupted),
            result = deps.client.stream(&request, &cfg.wire) => match result {
                Ok(stream) => stream,
                Err(ModelError::Retryable { message, retry_after }) => {
                    if retries >= cfg.max_stream_retries {
                        return Err(CompactionError::Failed(TurnError::ProviderUnavailable { attempts: retries + 1 }));
                    }
                    retries += 1;
                    retry(cfg, deps, &message, retry_after, retries, cancel).await
                        .map_err(|_| CompactionError::Interrupted)?;
                    continue;
                }
                Err(ModelError::ContextWindowExceeded) if dropped < 3 => {
                    if let Some(index) = oldest_drop_index(&working_items) {
                        working_items.remove(index);
                        dropped += 1;
                    } else {
                        return Err(CompactionError::Failed(TurnError::ContextWindowExceeded));
                    }
                    continue;
                }
                Err(error) => return Err(compaction_map_error(error)),
            }
        };
        match collect(stream, cancel).await {
            Ok((response_usage, text)) => break (response_usage, text),
            Err(StreamFailure::Interrupted) => return Err(CompactionError::Interrupted),
            Err(StreamFailure::Retryable(message, delay)) => {
                if retries >= cfg.max_stream_retries {
                    return Err(CompactionError::Failed(TurnError::ProviderUnavailable {
                        attempts: retries + 1,
                    }));
                }
                retries += 1;
                retry(cfg, deps, &message, delay, retries, cancel)
                    .await
                    .map_err(|_| CompactionError::Interrupted)?;
            }
            Err(StreamFailure::ContextWindowExceeded) if dropped < 3 => {
                if let Some(index) = oldest_drop_index(&working_items) {
                    working_items.remove(index);
                    dropped += 1;
                } else {
                    return Err(CompactionError::Failed(TurnError::ContextWindowExceeded));
                }
            }
            Err(StreamFailure::ContextWindowExceeded) => {
                return Err(CompactionError::Failed(TurnError::ContextWindowExceeded));
            }
            Err(StreamFailure::Other(error)) => return Err(compaction_map_error(error)),
        }
    };
    if summary.is_empty() {
        return Err(CompactionError::Failed(TurnError::Internal {
            reference: "empty_compaction".into(),
        }));
    }
    let mut kept_users = Vec::new();
    let mut budget = 0;
    for entry in working_items.iter().rev() {
        let ResponseItem::Message {
            role: Role::User,
            content,
            ..
        } = &entry.item
        else {
            continue;
        };
        if content.len() == 1
            && matches!(&content[0], ContentItem::InputText(text) if text == SUMMARIZATION_PROMPT)
        {
            continue;
        }
        let item_tokens = estimate_item_tokens(&entry.item);
        if budget + item_tokens > RECENT_USER_MESSAGE_BUDGET {
            break;
        }
        budget += item_tokens;
        kept_users.push(entry.clone());
    }
    kept_users.reverse();
    kept_users.push(HistoryEntry {
        item: ResponseItem::Compaction {
            summary,
            replaced_through: crate::model::Ordinal(cfg.ordinal as u64),
        },
        provider: None,
    });
    let replacement = kept_users;
    let tokens_after = ContextManager::from_items(replacement.clone()).estimated_tokens();
    let completed = ThreadItem::ContextCompaction {
        id: item_id,
        phase: CompactionPhase::Completed,
        tokens_before,
        tokens_after,
    };
    if deps
        .sink
        .replace(
            cfg.turn_id,
            replacement.clone(),
            vec![EventBody::ItemCompleted { item: completed }],
        )
        .await
        .is_err()
    {
        return Err(internal_sink());
    }
    history.replace(replacement);
    Ok(CompactionOutcome {
        usage,
        tokens_before,
        tokens_after,
    })
}

fn oldest_drop_index(entries: &[HistoryEntry]) -> Option<usize> {
    entries
        .iter()
        .position(|entry| {
            !matches!(
                entry.item,
                ResponseItem::Message {
                    role: Role::User,
                    ..
                }
            )
        })
        .or_else(|| (!entries.is_empty()).then_some(0))
}

fn internal_sink() -> CompactionError {
    CompactionError::Failed(TurnError::Internal {
        reference: "event_sink".into(),
    })
}

fn compaction_map_error(error: ModelError) -> CompactionError {
    match map_error(error) {
        SamplingFailure::Interrupted => CompactionError::Interrupted,
        SamplingFailure::Failure(error) => CompactionError::Failed(error),
    }
}

enum StreamFailure {
    Interrupted,
    Retryable(String, Option<std::time::Duration>),
    ContextWindowExceeded,
    Other(ModelError),
}

async fn collect(
    mut stream: ResponseStream,
    cancel: &CancellationToken,
) -> Result<(TokenUsage, String), StreamFailure> {
    let mut text = String::new();
    loop {
        let event = tokio::select! {
            _ = cancel.cancelled() => return Err(StreamFailure::Interrupted),
            event = stream.next() => event,
        };
        match event {
            None => {
                return Err(StreamFailure::Retryable(
                    "stream closed before completion".into(),
                    None,
                ))
            }
            Some(Err(ModelError::Retryable {
                message,
                retry_after,
            })) => return Err(StreamFailure::Retryable(message, retry_after)),
            Some(Err(ModelError::ContextWindowExceeded)) => {
                return Err(StreamFailure::ContextWindowExceeded)
            }
            Some(Err(error)) => return Err(StreamFailure::Other(error)),
            Some(Ok(ResponseEvent::OutputItemDone(ResponseItem::Message {
                role: Role::Assistant,
                content,
                ..
            }))) => {
                for part in content {
                    if let ContentItem::OutputText(part) = part {
                        text.push_str(&part);
                    }
                }
            }
            Some(Ok(ResponseEvent::Completed { usage, .. })) => return Ok((usage, text)),
            Some(Ok(_)) => {}
        }
    }
}
