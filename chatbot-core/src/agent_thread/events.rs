//! Thread event envelopes and event body types.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent_log::{RequestId, ThreadId, ThreadStatus, TurnId};

use super::{
    ApprovalRequest, ItemId, Question, ReviewDecision, ThreadItem, ThreadRepository,
    ThreadSettings, ThreadSummary, TokenUsage, TurnError, TurnSummary,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventOrigin {
    Native,
    Control,
    Adapter(String),
}

impl Serialize for EventOrigin {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Native => serializer.serialize_str("native"),
            Self::Control => serializer.serialize_str("control"),
            Self::Adapter(kind) if !kind.is_empty() => {
                serializer.serialize_str(&format!("adapter:{kind}"))
            }
            Self::Adapter(_) => Err(serde::ser::Error::custom("adapter kind must not be empty")),
        }
    }
}
impl<'de> Deserialize<'de> for EventOrigin {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "native" => Ok(Self::Native),
            "control" => Ok(Self::Control),
            _ if value
                .strip_prefix("adapter:")
                .is_some_and(|kind| !kind.is_empty()) =>
            {
                Ok(Self::Adapter(value[8..].to_owned()))
            }
            _ => Err(serde::de::Error::custom("invalid event origin")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryRecord {
    pub item: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplaceReason {
    Compaction,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventBody {
    ThreadStarted {
        thread: ThreadSummary,
    },
    ThreadSettingsChanged {
        settings: ThreadSettings,
    },
    ThreadStatusChanged {
        status: ThreadStatus,
    },
    TurnStarted {
        turn: TurnSummary,
    },
    TurnCompleted {
        turn: TurnSummary,
    },
    TurnDiff {
        unified_diff: String,
        exact: bool,
    },
    SnapshotTaken {
        not_restorable: Vec<String>,
    },
    TokenCount {
        last: TokenUsage,
        total: TokenUsage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_window: Option<u64>,
    },
    RateLimits {
        snapshot: RateLimitSnapshot,
    },
    ItemStarted {
        item: ThreadItem,
    },
    ItemUpdated {
        item: ThreadItem,
    },
    ItemCompleted {
        item: ThreadItem,
    },
    AgentMessageDelta {
        item_id: ItemId,
        delta: String,
    },
    ReasoningDelta {
        item_id: ItemId,
        summary_index: u32,
        delta: String,
    },
    CommandOutputDelta {
        item_id: ItemId,
        stream: OutputStream,
        #[serde(with = "base64_bytes")]
        chunk: Vec<u8>,
    },
    ToolInputDelta {
        item_id: ItemId,
        delta: String,
    },
    ApprovalRequested {
        request: ApprovalRequest,
    },
    ApprovalResolved {
        request_id: RequestId,
        decision: ReviewDecision,
    },
    UserInputRequested {
        request_id: RequestId,
        questions: Vec<Question>,
    },
    UserInputAnswered {
        request_id: RequestId,
    },
    ClientToolCall {
        request_id: RequestId,
        tool: String,
        arguments: Value,
    },
    StreamError {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retrying_in_ms: Option<u64>,
        attempt: u32,
    },
    Warning {
        message: String,
    },
    Error {
        error: TurnError,
    },
    EventsLost {
        from_seq: u64,
        to_seq: u64,
    },
    HistoryAppend {
        items: Vec<HistoryRecord>,
    },
    HistoryReplace {
        items: Vec<HistoryRecord>,
        reason: ReplaceReason,
    },
    /// Native session of the external harness that ran the turn, kept so the
    /// next turn resumes it.
    HarnessSession {
        harness: String,
        session: String,
    },
    /// Remote OpenCode connection selected for this thread.
    AgentConnectionAttached {
        connection_id: uuid::Uuid,
    },
    /// Workspace selected for this thread.
    WorkspaceAttached {
        workspace_id: uuid::Uuid,
    },
    /// GitHub repository cloned into the thread workspace.
    RepositoryAttached {
        repository: ThreadRepository,
    },
    /// Pull request opened from the thread's branch.
    PullRequestCreated {
        number: u64,
        url: String,
        head: String,
        base: String,
    },
    Heartbeat,
}

impl EventBody {
    pub fn is_persisted(&self) -> bool {
        !matches!(self, Self::Heartbeat)
    }
    pub fn is_client_visible(&self) -> bool {
        !matches!(
            self,
            Self::HistoryAppend { .. } | Self::HistoryReplace { .. } | Self::HarnessSession { .. }
        )
    }

    pub fn is_lifecycle(&self) -> bool {
        matches!(
            self,
            Self::ThreadStarted { .. }
                | Self::ThreadSettingsChanged { .. }
                | Self::ThreadStatusChanged { .. }
                | Self::TurnStarted { .. }
                | Self::TurnCompleted { .. }
                | Self::ItemCompleted { .. }
                | Self::ApprovalRequested { .. }
                | Self::ApprovalResolved { .. }
                | Self::UserInputRequested { .. }
                | Self::UserInputAnswered { .. }
                | Self::ClientToolCall { .. }
                | Self::Error { .. }
                | Self::EventsLost { .. }
                | Self::WorkspaceAttached { .. }
                | Self::RepositoryAttached { .. }
                | Self::PullRequestCreated { .. }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStream {
    Stdout,
    Stderr,
    Pty,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RateLimitSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_ms: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadEvent {
    pub seq: u64,
    pub thread_id: ThreadId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<TurnId>,
    pub ts_ms: u64,
    pub origin: EventOrigin,
    pub body: EventBody,
}

mod base64_bytes {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .map_err(serde::de::Error::custom)
    }
}
