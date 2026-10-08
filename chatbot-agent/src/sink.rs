//! Where a turn's output goes: model history and UI events (agent-loop.md §2.4).

use std::{future::Future, pin::Pin};

use chatbot_core::{agent_log::TurnId, agent_thread::EventBody};

use crate::history::HistoryEntry;

pub type SinkFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SinkError>> + Send + 'a>>;

#[derive(Debug, thiserror::Error)]
#[error("event sink failed: {0}")]
pub struct SinkError(pub String);

pub trait EventSink: Send + Sync {
    /// Append UI events (deltas, lifecycle) for the turn.
    fn emit<'a>(&'a self, turn_id: TurnId, events: Vec<EventBody>) -> SinkFuture<'a>;
    /// Append model history and the matching UI events in one log append.
    fn record<'a>(
        &'a self,
        turn_id: TurnId,
        history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a>;
    /// Replace the model history (after compaction) and emit events atomically.
    fn replace<'a>(
        &'a self,
        turn_id: TurnId,
        history: Vec<HistoryEntry>,
        events: Vec<EventBody>,
    ) -> SinkFuture<'a>;
}
