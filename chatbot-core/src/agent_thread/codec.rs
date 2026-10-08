//! JSON codec between thread events and encrypted log records.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::agent_log::{Durability, NewRecord, OpenedRecord, ThreadId, TurnId};

use super::{EventBody, EventOrigin, ThreadEvent};

pub const KIND_EVENT: u8 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodecError {
    #[error("event is not persisted")]
    NotPersisted,
    #[error("unknown record kind {0}")]
    UnknownKind(u8),
    #[error("malformed event record")]
    Malformed,
}

#[derive(Serialize, Deserialize)]
struct StoredEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    turn_id: Option<TurnId>,
    ts_ms: u64,
    origin: EventOrigin,
    body: EventBody,
}

pub fn encode(
    turn_id: Option<TurnId>,
    ts_ms: u64,
    origin: EventOrigin,
    body: EventBody,
) -> Result<NewRecord, CodecError> {
    if !body.is_persisted() {
        return Err(CodecError::NotPersisted);
    }
    let plaintext = serde_json::to_vec(&StoredEvent {
        turn_id,
        ts_ms,
        origin,
        body,
    })
    .map_err(|_| CodecError::Malformed)?;
    Ok(NewRecord {
        kind: KIND_EVENT,
        plaintext,
    })
}

pub fn decode(thread_id: ThreadId, record: &OpenedRecord) -> Result<ThreadEvent, CodecError> {
    if record.kind != KIND_EVENT {
        return Err(CodecError::UnknownKind(record.kind));
    }
    let stored: StoredEvent =
        serde_json::from_slice(&record.plaintext).map_err(|_| CodecError::Malformed)?;
    Ok(ThreadEvent {
        seq: record.seq,
        thread_id,
        turn_id: stored.turn_id,
        ts_ms: stored.ts_ms,
        origin: stored.origin,
        body: stored.body,
    })
}

pub fn durability(body: &EventBody) -> Durability {
    if body.is_lifecycle() {
        Durability::Immediate
    } else {
        Durability::Deferred
    }
}
