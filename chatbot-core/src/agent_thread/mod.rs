//! Serde models and event codec for agent threads.

mod codec;
mod events;
mod items;
mod model;

pub use codec::{decode, durability, encode, CodecError, KIND_EVENT};
pub use events::{
    EventBody, EventOrigin, HistoryRecord, OutputStream, RateLimitSnapshot, ReplaceReason,
    ThreadEvent,
};
pub use items::*;
pub use model::{
    ItemId, ThreadRepository, ThreadSettings, ThreadSummary, TokenUsage, TurnError, TurnStatus,
    TurnSummary,
};

#[cfg(test)]
mod tests;
