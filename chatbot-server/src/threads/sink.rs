use chatbot_agent::{
    history::HistoryEntry,
    sink::{EventSink, SinkError, SinkFuture},
};
use chatbot_core::{
    agent_log::{AgentLog, TurnId},
    agent_thread::{self, EventBody, EventOrigin, HistoryRecord, ReplaceReason},
};
use serde_json::Value;
use std::sync::Arc;

pub struct ThreadEventSink {
    pub log: Arc<AgentLog>,
    pub thread: Arc<super::hub::LoadedThread>,
    pub now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl ThreadEventSink {
    async fn append(&self, turn: TurnId, mut events: Vec<EventBody>) -> Result<(), SinkError> {
        self.thread
            .emit_many(
                self.log.clone(),
                Some(turn),
                EventOrigin::Native,
                events,
                (self.now_ms)(),
            )
            .await
            .map(|_| ())
            .map_err(|e| SinkError(e.to_string()))
    }

    fn history_records(history: Vec<HistoryEntry>) -> Result<Vec<HistoryRecord>, SinkError> {
        history
            .into_iter()
            .map(|entry| {
                Ok(HistoryRecord {
                    item: serde_json::to_value(entry.item).map_err(|e| SinkError(e.to_string()))?,
                    provider: entry.provider,
                })
            })
            .collect()
    }
}

impl EventSink for ThreadEventSink {
    fn emit<'a>(&'a self, turn_id: TurnId, events: Vec<EventBody>) -> SinkFuture<'a> {
        Box::pin(self.append(turn_id, events))
    }

    fn record<'a>(
        &'a self,
        turn_id: TurnId,
        history: Vec<HistoryEntry>,
        mut events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(async move {
            let items = Self::history_records(history)?;
            events.push(EventBody::HistoryAppend { items });
            self.append(turn_id, events).await
        })
    }

    fn replace<'a>(
        &'a self,
        turn_id: TurnId,
        history: Vec<HistoryEntry>,
        mut events: Vec<EventBody>,
    ) -> SinkFuture<'a> {
        Box::pin(async move {
            let items = Self::history_records(history)?;
            events.push(EventBody::HistoryReplace {
                items,
                reason: ReplaceReason::Compaction,
            });
            self.append(turn_id, events).await
        })
    }
}

pub fn decode_history(value: Value) -> Result<HistoryEntry, serde_json::Error> {
    #[derive(serde::Deserialize)]
    struct StoredHistoryEntry {
        item: chatbot_agent::model::ResponseItem,
        provider: Option<String>,
    }
    let entry: StoredHistoryEntry = serde_json::from_value(value)?;
    Ok(HistoryEntry {
        item: entry.item,
        provider: entry.provider,
    })
}

pub fn decode_history_record(
    record: chatbot_core::agent_thread::HistoryRecord,
) -> Result<HistoryEntry, serde_json::Error> {
    let mut entry = decode_history(record.item)?;
    entry.provider = record.provider;
    Ok(entry)
}
