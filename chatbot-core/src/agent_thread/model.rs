//! Thread, turn, and item summary data types.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::agent_log::{CustodyMode, RuntimeKind, ThreadId, ThreadStatus, TurnId};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ItemId(pub String);

impl ItemId {
    pub fn for_turn(ordinal: u32, n: u32) -> Self {
        Self(format!("t{ordinal}-{n}"))
    }
}

impl fmt::Display for ItemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSettings {
    pub model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collaboration_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadSummary {
    pub id: ThreadId,
    pub runtime: RuntimeKind,
    pub privacy: String,
    pub custody: CustodyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<ThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_path: Option<String>,
    pub settings: ThreadSettings,
    pub status: ThreadStatus,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// A GitHub repository cloned into a thread's workspace. Agent work is pushed
/// to `branch` and proposed against `base_branch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadRepository {
    pub connection_id: uuid::Uuid,
    pub owner: String,
    pub name: String,
    pub base_branch: String,
    pub branch: String,
    pub private: bool,
    /// Trusted repositories load project docs, skills and config
    /// (agent-loop.md §11.3).
    #[serde(default)]
    pub trusted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub input: u64,
    pub cached_input: u64,
    pub cache_write_input: u64,
    pub output: u64,
    pub reasoning_output: u64,
}

impl TokenUsage {
    pub fn add(&mut self, other: &TokenUsage) {
        self.input += other.input;
        self.cached_input += other.cached_input;
        self.cache_write_input += other.cache_write_input;
        self.output += other.output;
        self.reasoning_output += other.reasoning_output;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "error", rename_all = "snake_case")]
pub enum TurnStatus {
    InProgress,
    Completed,
    Interrupted,
    Failed(TurnError),
    AwaitingKey,
    AwaitingApproval,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TurnError {
    ContextWindowExceeded,
    UsageLimit { resets_at_ms: Option<u64> },
    ProviderUnavailable { attempts: u32 },
    PrivacyDenied { destination: String },
    BudgetExceeded,
    RunnerUnavailable,
    Internal { reference: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSummary {
    pub id: TurnId,
    pub ordinal: u32,
    pub status: TurnStatus,
    pub started_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<u64>,
    pub usage: TokenUsage,
    pub model: String,
}
