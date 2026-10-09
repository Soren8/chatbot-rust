//! Public domain types for chat history / sets.
//!
//! Display names and message content live only in decrypted snapshots —
//! never in store keys or plain metadata used for indexing.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use uuid::Uuid;
use zeroize::Zeroize;
use crate::config::PrivacyLevel;

/// Opaque set identity. Safe to log and store unencrypted.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SetId(Uuid);

impl SetId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    pub fn parse(s: &str) -> Result<Self, uuid::Error> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

impl Default for SetId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for SetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SetId({})", self.0)
    }
}

/// Monotonic CAS version for a set payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SetVersion(pub u64);

impl SetVersion {
    pub const INITIAL: Self = Self(0);

    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for SetVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// One user/assistant exchange.
pub type HistoryPair = (String, String);

/// Stable pair identity. Safe to log and store unencrypted. Never reused.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PairId(Uuid);

impl PairId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub fn as_uuid(self) -> Uuid {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Hyphenated lowercase UUID (canonical form inside `[IMAGE:img:…]` tags).
    pub fn as_hyphenated(&self) -> String {
        self.0.as_hyphenated().to_string()
    }

    pub fn parse(s: &str) -> Result<Self, uuid::Error> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

impl Default for PairId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PairId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for PairId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PairId({})", self.0)
    }
}

/// Stable image identity. Safe to log and store unencrypted. Never reused.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ImageId(Uuid);

impl ImageId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub fn as_uuid(self) -> Uuid {
        self.0
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        self.0.as_bytes()
    }

    /// Hyphenated lowercase UUID (canonical form inside `[IMAGE:img:…]` tags).
    pub fn as_hyphenated(&self) -> String {
        self.0.as_hyphenated().to_string()
    }

    pub fn parse(s: &str) -> Result<Self, uuid::Error> {
        Ok(Self(Uuid::parse_str(s)?))
    }
}

impl Default for ImageId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ImageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for ImageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImageId({})", self.0)
    }
}

/// Decrypted whole-set snapshot used by prepare/finalize and pure ops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetSnapshot {
    pub set_id: SetId,
    pub version: SetVersion,
    pub display_name: String,
    pub memory: String,
    pub system_prompt: String,
    pub history: Vec<HistoryPair>,
    /// Aligned with `history`. Empty on pre-chunk fixtures; format-2 loads fill it.
    #[serde(default)]
    pub pair_ids: Vec<PairId>,
    #[serde(default)]
    pub thread_refs: Vec<ThreadRef>,
    pub is_default: bool,
    #[serde(default = "PrivacyLevel::default_chat")]
    pub privacy_level: PrivacyLevel,
}

impl SetSnapshot {
    pub fn empty(
        set_id: SetId,
        display_name: impl Into<String>,
        system_prompt: impl Into<String>,
        is_default: bool,
    ) -> Self {
        Self {
            set_id,
            version: SetVersion::INITIAL,
            display_name: display_name.into(),
            memory: String::new(),
            system_prompt: system_prompt.into(),
            history: Vec::new(),
            pair_ids: Vec::new(),
            thread_refs: Vec::new(),
            is_default,
            privacy_level: PrivacyLevel::default_chat(),
        }
    }
}

/// Durable-normalized snapshot: exactly what `load_logical` returns and what
/// the store seals. Decodable format-2 attachments carry `[IMAGE:img:…]`
/// refs; undecodable `[IMAGE:...]` sequences persist literally as opaque text
/// by design, and whole-blob v0/v1 entries keep empty `pair_ids` with payload
/// text as sealed.
///
/// Private to `history`. The process cache stores only this shape; public
/// callers keep using `SetSnapshot` DTOs — materialized from
/// `HistoryService::load`, logically shaped from `HistoryService::load_logical`.
///
/// Only the store may construct this type (load/commit output) plus imageless
/// snapshots. The invariant is store provenance, not text shape: content
/// checks here would panic on accepted opaque input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LogicalSnapshot(SetSnapshot);

/// Wipe the decrypted text so evicted cache entries do not leave plaintext in
/// freed memory.
fn zeroize_snapshot(snapshot: &mut SetSnapshot) {
    snapshot.display_name.zeroize();
    snapshot.memory.zeroize();
    snapshot.system_prompt.zeroize();
    for (user, assistant) in &mut snapshot.history {
        user.zeroize();
        assistant.zeroize();
    }
}

impl Drop for LogicalSnapshot {
    fn drop(&mut self) {
        zeroize_snapshot(&mut self.0);
    }
}

impl LogicalSnapshot {
    pub(super) fn as_snapshot(&self) -> &SetSnapshot {
        &self.0
    }

    pub(super) fn into_snapshot(mut self) -> SetSnapshot {
        let placeholder = SetSnapshot::empty(self.0.set_id, "", "", false);
        std::mem::replace(&mut self.0, placeholder)
    }

    /// Wrap a snapshot already in durable normalized form: store
    /// `load_logical` / commit output, or an imageless working copy. Never
    /// wrap incoming working copies — commit normalizes first and returns
    /// the sealed shape instead.
    pub(super) fn from_normalized(snapshot: SetSnapshot) -> Self {
        Self(snapshot)
    }
}

/// List-sets row after decrypt (name only available with a valid key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetSummary {
    pub set_id: SetId,
    pub version: SetVersion,
    pub display_name: String,
    pub updated_at: u64,
    pub is_default: bool,
    pub privacy_level: PrivacyLevel,
}

/// Immutable prepare-time capture for chat/regenerate finalize.
///
/// Finalize must commit from this capture only — never from live session RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareCapture {
    pub set_id: SetId,
    pub version: SetVersion,
    pub history: Vec<HistoryPair>,
    /// Copied from `SetSnapshot.pair_ids` (same length as `history` on format 2).
    pub pair_ids: Vec<PairId>,
    pub thread_refs: Vec<ThreadRef>,
    pub memory: String,
    pub system_prompt: String,
    pub display_name: String,
    pub is_default: bool,
    pub privacy_level: PrivacyLevel,
    /// Regenerate: index of the pair being replaced; `None` for plain chat append.
    pub insertion_index: Option<usize>,
    /// Regenerate/edit: user message text for the replaced pair.
    pub replace_user_message: Option<String>,
}

impl PrepareCapture {
    pub fn from_snapshot(snapshot: &SetSnapshot) -> Self {
        Self {
            set_id: snapshot.set_id,
            version: snapshot.version,
            history: snapshot.history.clone(),
            pair_ids: snapshot.pair_ids.clone(),
            thread_refs: snapshot.thread_refs.clone(),
            memory: snapshot.memory.clone(),
            system_prompt: snapshot.system_prompt.clone(),
            display_name: snapshot.display_name.clone(),
            is_default: snapshot.is_default,
            privacy_level: snapshot.privacy_level,
            insertion_index: None,
            replace_user_message: None,
        }
    }

    pub fn with_regenerate(mut self, insertion_index: usize, user_message: impl Into<String>) -> Self {
        self.insertion_index = Some(insertion_index);
        self.replace_user_message = Some(user_message.into());
        self
    }

    /// History prefix sent to the model for regenerate (pairs before insertion index).
    pub fn context_history_for_model(&self) -> Vec<HistoryPair> {
        match self.insertion_index {
            Some(idx) => self.history.iter().take(idx).cloned().collect(),
            None => self.history.clone(),
        }
    }
}

/// Plaintext payload stored inside AEAD (no set_id/version — those bind via AAD/meta).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetPayloadV1 {
    pub display_name: String,
    pub memory: String,
    pub system_prompt: String,
    pub history: Vec<HistoryPair>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thread_refs: Vec<ThreadRef>,
}

/// A native thread anchored after a pair in the set's history timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadRef {
    pub thread_id: Uuid,
    /// Number of legacy pairs preceding the thread; `history.len()` places it at the end.
    pub after_pair_index: usize,
}

impl SetPayloadV1 {
    pub fn from_snapshot(snapshot: &SetSnapshot) -> Self {
        Self {
            display_name: snapshot.display_name.clone(),
            memory: snapshot.memory.clone(),
            system_prompt: snapshot.system_prompt.clone(),
            history: snapshot.history.clone(),
            thread_refs: snapshot.thread_refs.clone(),
        }
    }

    pub fn into_snapshot(self, set_id: SetId, version: SetVersion, is_default: bool) -> SetSnapshot {
        SetSnapshot {
            set_id,
            version,
            display_name: self.display_name,
            memory: self.memory,
            system_prompt: self.system_prompt,
            history: self.history,
            pair_ids: Vec::new(),
            thread_refs: self.thread_refs,
            is_default,
            privacy_level: PrivacyLevel::default_chat(),
        }
    }
}

/// Sealed header: memory + system prompt only (not history, not display name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderV1 {
    pub memory: String,
    pub system_prompt: String,
}

/// Ordered pair/image identity for a set. Bound to set CAS version via AAD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ManifestV1 {
    pub pairs: Vec<ManifestPair>,
    /// Set whose AAD sealed each pair/image blob copied verbatim from another
    /// set (fork), keyed by pair/image uuid. Absent: sealed under this set.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sealed_in: BTreeMap<Uuid, SetId>,
    /// Set whose AAD sealed a header copied verbatim from another set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_sealed_in: Option<SetId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thread_refs: Vec<ThreadRef>,
}

impl ManifestV1 {
    /// AAD set id for the blob `id` stored under `own`.
    pub fn sealed_in(&self, own: SetId, id: Uuid) -> SetId {
        self.sealed_in.get(&id).copied().unwrap_or(own)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPair {
    pub pair_id: PairId,
    pub generation: u32,
    pub image_ids: Vec<ImageId>,
}

/// One pair's sealed text. Image tags are `[IMAGE:img:<uuid>]`, never data URLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairPayloadV1 {
    pub user: String,
    pub assistant: String,
}

/// Raw image bytes (binary on-disk framing, not JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePayloadV1 {
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Thumbnail bytes (binary on-disk framing, not JSON).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThumbPayloadV1 {
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Paged history view for `/load_set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetPage {
    pub set_id: SetId,
    pub version: SetVersion,
    pub display_name: String,
    pub memory: String,
    pub system_prompt: String,
    pub is_default: bool,
    pub privacy_level: PrivacyLevel,
    pub history: Vec<HistoryPair>,
    pub thread_refs: Vec<ThreadRef>,
    pub history_start: usize,
    pub history_total: usize,
    pub has_more: bool,
}

/// Discriminator for AAD / blob format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BlobFormat {
    /// Legacy Fernet-wrapped JSON payload (migration).
    FernetLegacy = 0,
    /// AES-256-GCM whole-set payload v1.
    AeadV1 = 1,
    /// AES-256-GCM chunked header / manifest / pair / image / thumb.
    AeadChunkedV2 = 2,
}

impl BlobFormat {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::FernetLegacy),
            1 => Some(Self::AeadV1),
            2 => Some(Self::AeadChunkedV2),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn aad_kind(self) -> &'static str {
        match self {
            Self::FernetLegacy => "set_payload_fernet",
            Self::AeadV1 => "set_payload_v1",
            Self::AeadChunkedV2 => "set_payload_chunked_v2",
        }
    }

    pub fn is_chunked(self) -> bool {
        matches!(self, Self::AeadChunkedV2)
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn legacy_set_payload_round_trips_without_thread_refs() {
        let old = r#"{"display_name":"set","memory":"","system_prompt":"sys","history":[["u","a"]]}"#;
        let decoded: SetPayloadV1 = serde_json::from_str(old).unwrap();
        assert!(decoded.thread_refs.is_empty());
        assert_eq!(serde_json::to_string(&decoded).unwrap(), old);
    }

    #[test]
    fn zeroize_snapshot_clears_plaintext_fields() {
        let mut snapshot = SetSnapshot::empty(SetId::new(), "name", "prompt", false);
        snapshot.memory = "memory".into();
        snapshot.history = vec![("user".into(), "assistant".into())];
        zeroize_snapshot(&mut snapshot);
        assert!(snapshot.display_name.is_empty());
        assert!(snapshot.memory.is_empty());
        assert!(snapshot.system_prompt.is_empty());
        assert!(snapshot
            .history
            .iter()
            .all(|(user, assistant)| user.is_empty() && assistant.is_empty()));
    }
}
