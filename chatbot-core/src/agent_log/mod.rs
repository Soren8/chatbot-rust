//! Encrypted, append-only event storage for agent threads.

mod ids;
mod keys;
mod store;
mod tables;

pub use ids::{RequestId, ThreadId, TurnId};
pub use keys::RunKey;
pub use store::{
    AgentLog, CustodyMode, Durability, LogError, NewRecord, NewThread, OpenedRecord,
    PendingRequest, RuntimeKind, ThreadIndex, ThreadStatus, TurnIndex,
};

#[cfg(test)]
mod tests;
