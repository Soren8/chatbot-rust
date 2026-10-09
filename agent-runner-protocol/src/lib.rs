use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;
const MAX_BUFFERED_OUTPUT_BYTES: usize = 1024 * 1024;

macro_rules! string_id {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);
    };
}

string_id!(ThreadId);
string_id!(TurnId);
string_id!(CallId);
string_id!(PtySessionId);
string_id!(HarnessSessionId);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FrameId(pub u64);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerFrame {
    pub id: FrameId,
    pub reply_to: Option<FrameId>,
    pub body: RunnerBody,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunnerBody {
    Hello {
        protocol_version: u32,
        runner_credential: String,
    },
    ToolCall {
        thread_id: ThreadId,
        turn_id: TurnId,
        call_id: CallId,
        tool: String,
        input: Value,
        env: EnvironmentSpec,
        deadline: Value,
    },
    ToolCancel {
        call_id: CallId,
    },
    PtyOpen {
        session_id: PtySessionId,
        cwd: String,
        rows: u16,
        cols: u16,
    },
    PtyWrite {
        session_id: PtySessionId,
        bytes: String,
    },
    PtyResize {
        session_id: PtySessionId,
        rows: u16,
        cols: u16,
    },
    PtyKill {
        session_id: PtySessionId,
    },
    Snapshot {
        worktree: String,
        ref_name: String,
    },
    Restore {
        worktree: String,
        snapshot: String,
        #[serde(default)]
        keep: Vec<String>,
    },
    /// Paths changed and the binary patch between two snapshot commits.
    SnapshotDiff {
        worktree: String,
        from: String,
        to: String,
    },
    /// Paths that differ between a snapshot and the current working tree.
    SnapshotChanges {
        worktree: String,
        snapshot: String,
    },
    /// Deletes refs under `prefix` beyond the newest `keep_latest` or older
    /// than `max_age_secs`.
    PruneSnapshots {
        worktree: String,
        prefix: String,
        keep_latest: u32,
        max_age_secs: u64,
    },
    HarnessStart {
        harness_session_id: HarnessSessionId,
        harness: String,
        payload: Value,
    },
    HarnessInput {
        harness_session_id: HarnessSessionId,
        input: Value,
    },
    HarnessAnswer {
        harness_session_id: HarnessSessionId,
        request_id: String,
        answer: Value,
    },
    HarnessStop {
        harness_session_id: HarnessSessionId,
    },
    /// Project docs and repository skills for `cwd` (agent-loop.md §6.2–§6.3).
    ReadContextFiles {
        cwd: String,
        max_bytes: u32,
    },
    /// Branch, divergence from `base` and changed-path count of a worktree.
    GitStatus {
        worktree: String,
        base: Option<String>,
    },
    GitOp {
        op: GitOpKind,
        /// The broker-minted token for this operation only; empty for anonymous access.
        #[serde(default)]
        token_ref: String,
        /// An SSH deploy key and pinned known_hosts line for this operation only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssh_credential: Option<SshCredential>,
    },
    HelloReply {
        protocol_version: u32,
        capabilities: Value,
        tools: Value,
        os: String,
        sandboxes: Value,
        harnesses: Value,
        orphaned_calls: Vec<CallId>,
    },
    ToolProgress {
        call_id: CallId,
        kind: String,
        payload: Value,
    },
    ToolResult {
        call_id: CallId,
        output: ToolOutput,
    },
    ApprovalNeeded {
        call_id: CallId,
        request: Value,
    },
    HarnessEvent {
        harness_session_id: HarnessSessionId,
        envelope: Value,
    },
    ModelRequest {
        harness_session_id: HarnessSessionId,
        request: Value,
    },
    Heartbeat {
        load: Value,
        active_calls: Vec<CallId>,
    },
    PtyOutput {
        session_id: PtySessionId,
        bytes: String,
    },
    PtyExited {
        session_id: PtySessionId,
        exit_code: Option<i32>,
    },
    SnapshotTaken {
        commit: String,
        not_restorable: Vec<String>,
    },
    Restored {
        restored: Vec<String>,
        deleted: Vec<String>,
        skipped: Vec<String>,
    },
    SnapshotDiffReport {
        paths: Vec<String>,
        patch: String,
    },
    SnapshotChangesReport {
        paths: Vec<String>,
    },
    SnapshotsPruned {
        deleted: Vec<String>,
    },
    GitOpDone,
    /// `branch` is `None` on a detached HEAD; `ahead`/`behind` are `None`
    /// when `base` was not given or does not resolve.
    GitStatusReport {
        branch: Option<String>,
        ahead: Option<u32>,
        behind: Option<u32>,
        changed: u32,
    },
    /// `docs` are root-first; `project_root` is the nearest `.git` ancestor.
    ContextFilesReport {
        project_root: Option<String>,
        docs: Vec<ContextDoc>,
        skills: Vec<SkillEntry>,
        #[serde(default)]
        config: Option<String>,
        #[serde(default)]
        rules: Vec<(String, String)>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextDoc {
    pub path: String,
    pub contents: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillEntry {
    pub name: String,
    pub description: String,
    pub path: String,
    pub allow_implicit_invocation: bool,
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentSpec {
    pub cwd: String,
    pub sandbox_profile: String,
    pub network_policy: Value,
    pub env: BTreeMap<String, String>,
    pub granted_overrides: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshCredential {
    pub private_key: String,
    pub known_hosts: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GitOpKind {
    Clone {
        url: String,
        dest: String,
        branch: Option<String>,
        filter: String,
    },
    Fetch {
        repo: String,
    },
    Worktree {
        repo: String,
        dest: String,
        branch: String,
        base: String,
    },
    Push {
        worktree: String,
        remote_branch: String,
        force: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolOutput {
    pub model: Value,
    pub item: Value,
    pub success: bool,
    pub history_token_cap: Option<u64>,
}

use serde_json::Value;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame exceeds maximum size")]
    TooLarge,
    #[error("invalid frame JSON: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn encode_frame(frame: &RunnerFrame) -> Result<Vec<u8>, FrameError> {
    let json = serde_json::to_vec(frame)?;
    if json.len() > MAX_FRAME_BYTES || json.len() > u32::MAX as usize {
        return Err(FrameError::TooLarge);
    }
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_be_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

#[derive(Debug, Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    pub fn next(&mut self) -> Result<Option<RunnerFrame>, FrameError> {
        if self.buffer.len() < 4 {
            return Ok(None);
        }
        let length = u32::from_be_bytes(self.buffer[..4].try_into().expect("four bytes")) as usize;
        if length > MAX_FRAME_BYTES {
            self.buffer.clear();
            return Err(FrameError::TooLarge);
        }
        if self.buffer.len() < 4 + length {
            return Ok(None);
        }
        let payload = self.buffer[4..4 + length].to_vec();
        self.buffer.drain(..4 + length);
        Ok(Some(serde_json::from_slice(&payload)?))
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolViolation {
    #[error("unknown call id")]
    UnknownCall,
    #[error("unknown PTY session id")]
    UnknownPty,
    #[error("unknown harness session id")]
    UnknownHarness,
    #[error("output chunk exceeds maximum")]
    OversizeChunk,
    #[error("buffered output exceeds maximum")]
    BufferLimit,
    #[error("message is not valid from runner to control plane")]
    Direction,
}

#[derive(Debug, Default)]
pub struct IssuedIds {
    calls: HashSet<CallId>,
    ptys: HashSet<PtySessionId>,
    harnesses: HashSet<HarnessSessionId>,
    buffered: HashMap<CallId, usize>,
}

impl IssuedIds {
    pub fn issue_call(&mut self, id: CallId) {
        self.calls.insert(id);
    }
    pub fn issue_pty(&mut self, id: PtySessionId) {
        self.ptys.insert(id);
    }
    pub fn issue_harness(&mut self, id: HarnessSessionId) {
        self.harnesses.insert(id);
    }
    pub fn complete_call(&mut self, id: &CallId) {
        self.calls.remove(id);
        self.buffered.remove(id);
    }
    pub fn close_pty(&mut self, id: &PtySessionId) {
        self.ptys.remove(id);
    }
    pub fn close_harness(&mut self, id: &HarnessSessionId) {
        self.harnesses.remove(id);
    }
    /// Releases output the control plane has consumed; the cap bounds what is buffered, not the call's total.
    pub fn release_output(&mut self, id: &CallId, bytes: usize) {
        if let Some(total) = self.buffered.get_mut(id) {
            *total = total.saturating_sub(bytes);
        }
    }

    pub fn validate_inbound(&mut self, body: &RunnerBody) -> Result<(), ProtocolViolation> {
        match body {
            RunnerBody::ToolProgress {
                call_id, payload, ..
            } => {
                self.require_call(call_id)?;
                let bytes = serde_json::to_vec(payload)
                    .map_err(|_| ProtocolViolation::OversizeChunk)?
                    .len();
                self.add_output(call_id, bytes)
            }
            RunnerBody::ToolResult { call_id, .. } | RunnerBody::ApprovalNeeded { call_id, .. } => {
                self.require_call(call_id)
            }
            RunnerBody::HarnessEvent {
                harness_session_id,
                envelope,
            }
            | RunnerBody::ModelRequest {
                harness_session_id,
                request: envelope,
            } => {
                self.require_harness(harness_session_id)?;
                let bytes = serde_json::to_vec(envelope)
                    .map_err(|_| ProtocolViolation::OversizeChunk)?
                    .len();
                if bytes > MAX_OUTPUT_CHUNK_BYTES {
                    return Err(ProtocolViolation::OversizeChunk);
                }
                Ok(())
            }
            RunnerBody::Heartbeat { active_calls, .. } => {
                for call in active_calls {
                    self.require_call(call)?;
                }
                Ok(())
            }
            RunnerBody::PtyOutput { session_id, bytes } => {
                self.require_pty(session_id)?;
                if bytes.len() > MAX_OUTPUT_CHUNK_BYTES {
                    return Err(ProtocolViolation::OversizeChunk);
                }
                Ok(())
            }
            RunnerBody::PtyExited { session_id, .. } => self.require_pty(session_id),
            RunnerBody::HelloReply { .. }
            | RunnerBody::SnapshotTaken { .. }
            | RunnerBody::Restored { .. }
            | RunnerBody::SnapshotDiffReport { .. }
            | RunnerBody::SnapshotChangesReport { .. }
            | RunnerBody::SnapshotsPruned { .. }
            | RunnerBody::GitOpDone
            | RunnerBody::GitStatusReport { .. }
            | RunnerBody::ContextFilesReport { .. }
            | RunnerBody::Error { .. } => Ok(()),
            _ => Err(ProtocolViolation::Direction),
        }
    }

    fn require_call(&self, id: &CallId) -> Result<(), ProtocolViolation> {
        self.calls
            .contains(id)
            .then_some(())
            .ok_or(ProtocolViolation::UnknownCall)
    }
    fn require_pty(&self, id: &PtySessionId) -> Result<(), ProtocolViolation> {
        self.ptys
            .contains(id)
            .then_some(())
            .ok_or(ProtocolViolation::UnknownPty)
    }
    fn require_harness(&self, id: &HarnessSessionId) -> Result<(), ProtocolViolation> {
        self.harnesses
            .contains(id)
            .then_some(())
            .ok_or(ProtocolViolation::UnknownHarness)
    }
    fn add_output(&mut self, id: &CallId, bytes: usize) -> Result<(), ProtocolViolation> {
        if bytes > MAX_OUTPUT_CHUNK_BYTES {
            return Err(ProtocolViolation::OversizeChunk);
        }
        let total = self.buffered.entry(id.clone()).or_default();
        if total.saturating_add(bytes) > MAX_BUFFERED_OUTPUT_BYTES {
            return Err(ProtocolViolation::BufferLimit);
        }
        *total += bytes;
        Ok(())
    }
}
