use std::sync::{Arc, Mutex};

use chatbot_agent::{
    history::HistoryEntry,
    model::{ContentItem, ResponseItem, Role},
    sink::{EventSink, SinkFuture},
};
use chatbot_core::{
    agent_log::TurnId,
    agent_thread::{EventBody, ItemId, ReviewOutput, ThreadItem, TurnStatus},
};
use serde::Deserialize;

/// What `POST /threads/{id}/review` reviews (events-and-storage.md §7).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewTarget {
    Uncommitted,
    BaseBranch { branch: String },
    Commit { sha: String },
    Custom { instructions: String },
}

pub fn prompt(target: &ReviewTarget) -> String {
    let scope = match target {
        ReviewTarget::Uncommitted => "Review the uncommitted changes in the working tree: `git diff HEAD` and the untracked files listed by `git status --porcelain`.".to_owned(),
        ReviewTarget::BaseBranch { branch } => format!(
            "Review the changes on the current branch against `{branch}`: `git diff $(git merge-base HEAD {branch})`."
        ),
        ReviewTarget::Commit { sha } => format!("Review commit `{sha}`: `git show {sha}`."),
        ReviewTarget::Custom { instructions } => instructions.clone(),
    };
    format!(
        "{scope}\n\nInspect the changes with read-only commands. Do not modify files. Report findings ordered by severity, prioritizing bugs, security problems and missing tests over style. Give each finding as `path:line` with a short explanation, then end with a one-paragraph overall assessment."
    )
}

/// Runs a review turn on a child history: the turn's own history is dropped,
/// a `Review` item brackets the turn, and only the final answer is recorded
/// into the parent history as a `<review_result>` user message.
pub struct ReviewSink {
    pub inner: Arc<dyn EventSink>,
    last_message: Mutex<Option<String>>,
    result: Mutex<Option<HistoryEntry>>,
}

impl ReviewSink {
    pub fn new(inner: Arc<dyn EventSink>) -> Self {
        Self {
            inner,
            last_message: Mutex::new(None),
            result: Mutex::new(None),
        }
    }

    /// The parent history entry recorded when the review completed.
    pub fn take_result(&self) -> Option<HistoryEntry> {
        self.result.lock().unwrap().take()
    }

    async fn forward(&self, turn: TurnId, events: Vec<EventBody>) -> Result<(), chatbot_agent::sink::SinkError> {
        let mut out = Vec::with_capacity(events.len() + 1);
        let mut completed = false;
        for event in events {
            match &event {
                EventBody::ItemCompleted {
                    item: ThreadItem::AgentMessage { text, .. },
                } => *self.last_message.lock().unwrap() = Some(text.clone()),
                EventBody::TurnCompleted { turn } => {
                    completed = turn.status == TurnStatus::Completed
                }
                _ => {}
            }
            let started = matches!(event, EventBody::TurnStarted { .. });
            if matches!(event, EventBody::TurnCompleted { .. }) {
                let summary = self.last_message.lock().unwrap().clone();
                out.push(EventBody::ItemCompleted {
                    item: ThreadItem::Review {
                        id: ItemId(format!("{turn}:review:exited")),
                        entered: false,
                        review: Some(ReviewOutput {
                            findings: Vec::new(),
                            summary,
                        }),
                    },
                });
            }
            out.push(event);
            if started {
                out.push(EventBody::ItemCompleted {
                    item: ThreadItem::Review {
                        id: ItemId(format!("{turn}:review:entered")),
                        entered: true,
                        review: None,
                    },
                });
            }
        }
        let text = self.last_message.lock().unwrap().clone();
        match text.filter(|_| completed) {
            Some(text) => {
                let entry = HistoryEntry {
                    item: ResponseItem::Message {
                        id: None,
                        role: Role::User,
                        content: vec![ContentItem::InputText(format!(
                            "<review_result>\n{text}\n</review_result>"
                        ))],
                        phase: None,
                    },
                    provider: None,
                };
                *self.result.lock().unwrap() = Some(entry.clone());
                self.inner.record(turn, vec![entry], out).await
            }
            None => self.inner.emit(turn, out).await,
        }
    }
}

impl EventSink for ReviewSink {
    fn emit<'a>(&'a self, turn_id: TurnId, events: Vec<EventBody>) -> SinkFuture<'a> {
        Box::pin(self.forward(turn_id, events))
    }

    fn record<'a>(
        &'a self,
        turn_id: TurnId,
        _history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(self.forward(turn_id, events))
    }

    fn replace<'a>(
        &'a self,
        turn_id: TurnId,
        _history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(self.forward(turn_id, events))
    }
}
