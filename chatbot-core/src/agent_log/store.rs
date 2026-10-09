//! Agent thread metadata, encrypted events, and secondary-index storage.

use std::path::Path;
use std::sync::Arc;

use redb::{Database, Durability as RedbDurability, ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::config::PrivacyLevel;
use crate::enc_key::EncryptionKey;

use super::ids::{RequestId, ThreadId, TurnId};
use super::keys;
use super::tables::*;
use super::RunKey;

const SCHEMA: u64 = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LogError {
    #[error("storage error: {0}")]
    Storage(String),
    #[error("thread not found")]
    NotFound,
    #[error("thread version conflict; current version is {current}")]
    VersionConflict { current: u64 },
    #[error("data key rejected")]
    KeyRejected,
    #[error("corrupt agent log record")]
    Corrupt,
    #[error("operation unsupported")]
    Unsupported,
    #[error("unsupported agent log schema")]
    UnsupportedSchema,
    #[error("invalid input")]
    InvalidInput,
}

impl From<redb::Error> for LogError {
    fn from(e: redb::Error) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::TransactionError> for LogError {
    fn from(e: redb::TransactionError) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::TableError> for LogError {
    fn from(e: redb::TableError) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::CommitError> for LogError {
    fn from(e: redb::CommitError) -> Self {
        Self::Storage(e.to_string())
    }
}
impl From<redb::StorageError> for LogError {
    fn from(e: redb::StorageError) -> Self {
        Self::Storage(e.to_string())
    }
}

fn validate_owner(owner: &str) -> Result<(), LogError> {
    if owner.is_empty() || owner.len() > 256 {
        Err(LogError::InvalidInput)
    } else {
        Ok(())
    }
}

fn verify_head(index: &ThreadIndex, key: &RunKey) -> Result<(), LogError> {
    let subkey = keys::subkey(key, index.id, b"head");
    let plaintext = keys::aes_open(
        &subkey[..],
        &keys::head_aad(&index.owner, index.id, index.key_epoch),
        &index.head_tag,
    )?;
    if plaintext.as_slice() != index.head_seq.to_be_bytes() {
        return Err(LogError::Corrupt);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Native,
    Opencode,
    Codex,
    Claude,
    Acp,
    Gemini,
    Hermes,
    Terminal,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CustodyMode {
    Attended,
    RunKey,
    ServerManaged,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ThreadStatus {
    Idle,
    Running,
    AwaitingApproval,
    AwaitingInput,
    AwaitingKey,
    Failed,
    Archived,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadIndex {
    pub id: ThreadId,
    pub owner: String,
    pub conversation_id: Option<Uuid>,
    pub runtime: RuntimeKind,
    pub privacy: PrivacyLevel,
    pub custody: CustodyMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<ThreadId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_path: Option<String>,
    pub status: ThreadStatus,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub head_seq: u64,
    #[serde(default)]
    pub head_tag: Vec<u8>,
    pub key_epoch: u32,
    pub version: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NewThread {
    pub owner: String,
    pub conversation_id: Option<Uuid>,
    pub runtime: RuntimeKind,
    pub privacy: PrivacyLevel,
    pub custody: CustodyMode,
    pub parent_thread_id: Option<ThreadId>,
    pub agent_path: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnIndex {
    pub turn_id: TurnId,
    pub ordinal: u32,
    pub status: String,
    pub first_seq: u64,
    pub last_seq: Option<u64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingRequest {
    pub request_id: RequestId,
    pub thread_id: ThreadId,
    pub kind: String,
    pub created_at_ms: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRecord {
    pub kind: u8,
    pub plaintext: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRecord {
    pub seq: u64,
    pub kind: u8,
    pub plaintext: Vec<u8>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    Immediate,
    Deferred,
}

#[derive(Clone)]
pub struct AgentLog {
    pub(crate) db: Arc<Database>,
}

impl std::fmt::Debug for AgentLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentLog").finish_non_exhaustive()
    }
}

impl AgentLog {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, LogError> {
        let dir = root.as_ref().join("agent");
        std::fs::create_dir_all(&dir).map_err(|e| LogError::Storage(e.to_string()))?;
        let db =
            Database::create(dir.join("redb")).map_err(|e| LogError::Storage(e.to_string()))?;
        let tx = db.begin_write()?;
        {
            let mut meta = tx.open_table(META)?;
            let current = meta.get("schema")?.map(|v| v.value()).unwrap_or(0);
            if current > SCHEMA {
                return Err(LogError::UnsupportedSchema);
            }
            if current == 0 {
                meta.insert("schema", SCHEMA)?;
            }
            tx.open_table(THREADS)?;
            tx.open_table(THREAD_KEYS)?;
            tx.open_table(THREAD_TITLES)?;
            tx.open_table(EVENTS)?;
            tx.open_table(TURNS)?;
            tx.open_table(PENDING_REQUESTS)?;
        }
        tx.commit()?;
        Ok(Self { db: Arc::new(db) })
    }

    pub fn create_thread(
        &self,
        new: NewThread,
        data_key: &EncryptionKey,
        now_ms: u64,
    ) -> Result<(ThreadIndex, RunKey), LogError> {
        self.create_thread_with_master_key(new, data_key, None, now_ms)
    }

    pub fn create_thread_with_master_key(
        &self,
        new: NewThread,
        data_key: &EncryptionKey,
        server_master_key: Option<&EncryptionKey>,
        now_ms: u64,
    ) -> Result<(ThreadIndex, RunKey), LogError> {
        validate_owner(&new.owner)?;
        if new.custody == CustodyMode::ServerManaged && server_master_key.is_none() {
            return Err(LogError::Unsupported);
        }
        let id = ThreadId::new();
        let key = RunKey::generate();
        let index = ThreadIndex {
            id,
            owner: new.owner.clone(),
            conversation_id: new.conversation_id,
            runtime: new.runtime,
            privacy: new.privacy,
            custody: new.custody,
            parent_thread_id: new.parent_thread_id,
            agent_path: new.agent_path,
            status: ThreadStatus::Idle,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            head_seq: 0,
            head_tag: keys::aes_seal(
                &keys::subkey(&key, id, b"head")[..],
                &keys::head_aad(&new.owner, id, 0),
                &0u64.to_be_bytes(),
            )?,
            key_epoch: 0,
            version: 1,
        };
        let idx = serde_json::to_vec(&index).map_err(|e| LogError::Storage(e.to_string()))?;
        let wrapped = keys::wrap(&index.owner, id, 0, &key, data_key)?;
        let server_wrapped = server_master_key
            .map(|master_key| keys::server_wrap(&index.owner, id, 0, &key, master_key))
            .transpose()?;
        let tx = self.db.begin_write()?;
        tx.open_table(THREADS)?
            .insert(user_thread_key(&index.owner, id).as_slice(), idx.as_slice())?;
        let mut wrapped_keys = tx.open_table(THREAD_KEYS)?;
        wrapped_keys.insert(
            epoch_key(&index.owner, id, 0).as_slice(),
            wrapped.as_slice(),
        )?;
        if let Some(server_wrapped) = server_wrapped {
            wrapped_keys.insert(
                server_epoch_key(&index.owner, id, 0).as_slice(),
                server_wrapped.as_slice(),
            )?;
        }
        drop(wrapped_keys);
        tx.commit()?;
        Ok((index, key))
    }

    pub fn unlock(
        &self,
        owner: &str,
        thread: ThreadId,
        data_key: &EncryptionKey,
    ) -> Result<RunKey, LogError> {
        validate_owner(owner)?;
        let index = self.get_thread(owner, thread)?.ok_or(LogError::NotFound)?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(THREAD_KEYS)?;
        let value = table
            .get(epoch_key(owner, thread, index.key_epoch).as_slice())?
            .ok_or(LogError::NotFound)?;
        keys::unwrap(owner, thread, index.key_epoch, value.value(), data_key)
    }

    pub fn unlock_server_managed(
        &self,
        owner: &str,
        thread: ThreadId,
        master_key: &EncryptionKey,
    ) -> Result<RunKey, LogError> {
        validate_owner(owner)?;
        let index = self.get_thread(owner, thread)?.ok_or(LogError::NotFound)?;
        if index.custody != CustodyMode::ServerManaged {
            return Err(LogError::Unsupported);
        }
        let tx = self.db.begin_read()?;
        let table = tx.open_table(THREAD_KEYS)?;
        let value = table
            .get(server_epoch_key(owner, thread, index.key_epoch).as_slice())?
            .ok_or(LogError::NotFound)?;
        keys::server_unwrap(owner, thread, index.key_epoch, value.value(), master_key)
    }

    pub fn get_thread(
        &self,
        owner: &str,
        thread: ThreadId,
    ) -> Result<Option<ThreadIndex>, LogError> {
        validate_owner(owner)?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(THREADS)?;
        let Some(v) = table.get(user_thread_key(owner, thread).as_slice())? else {
            return Ok(None);
        };
        let index: ThreadIndex =
            serde_json::from_slice(v.value()).map_err(|_| LogError::Corrupt)?;
        if index.owner != owner {
            return Ok(None);
        }
        Ok(Some(index))
    }

    pub fn list_owners(&self) -> Result<Vec<String>, LogError> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(THREADS)?;
        let mut owners = std::collections::BTreeSet::new();
        for item in table.iter()? {
            let (key, value) = item?;
            let key = key.value();
            if key.len() < 18 {
                continue;
            }
            let owner_len = u16::from_le_bytes([key[0], key[1]]) as usize;
            if key.len() != 2 + owner_len + 16 {
                continue;
            }
            let row: ThreadIndex =
                serde_json::from_slice(value.value()).map_err(|_| LogError::Corrupt)?;
            if row.owner.as_bytes() == &key[2..2 + owner_len] {
                owners.insert(row.owner);
            }
        }
        Ok(owners.into_iter().collect())
    }

    pub fn list_threads(&self, owner: &str) -> Result<Vec<ThreadIndex>, LogError> {
        validate_owner(owner)?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(THREADS)?;
        let prefix = user_prefix(owner);
        let mut rows = Vec::new();
        let range = match prefix_end(&prefix) {
            Some(end) => table.range(prefix.as_slice()..end.as_slice())?,
            None => table.range(prefix.as_slice()..)?,
        };
        for item in range {
            let (key, value) = item?;
            if key.value().len() != prefix.len() + 16 {
                continue;
            }
            let row: ThreadIndex =
                serde_json::from_slice(value.value()).map_err(|_| LogError::Corrupt)?;
            if row.owner == owner {
                rows.push(row);
            }
        }
        rows.sort_by_key(|row| std::cmp::Reverse(row.updated_at_ms));
        Ok(rows)
    }

    /// Updates mutable metadata with version checking; identity, owner, sequence, epoch, and version are protected.
    pub fn update_thread(
        &self,
        owner: &str,
        thread: ThreadId,
        expected_version: u64,
        now_ms: u64,
        f: impl FnOnce(&mut ThreadIndex),
    ) -> Result<ThreadIndex, LogError> {
        validate_owner(owner)?;
        let tx = self.db.begin_write()?;
        let table_key = user_thread_key(owner, thread);
        let mut table = tx.open_table(THREADS)?;
        let current = table.get(table_key.as_slice())?.ok_or(LogError::NotFound)?;
        let mut index: ThreadIndex =
            serde_json::from_slice(current.value()).map_err(|_| LogError::Corrupt)?;
        drop(current);
        if index.owner != owner {
            return Err(LogError::NotFound);
        }
        if index.version != expected_version {
            return Err(LogError::VersionConflict {
                current: index.version,
            });
        }
        let (id, owner_copy, head, head_tag, epoch, version) = (
            index.id,
            index.owner.clone(),
            index.head_seq,
            index.head_tag.clone(),
            index.key_epoch,
            index.version,
        );
        f(&mut index);
        index.id = id;
        index.owner = owner_copy;
        index.head_seq = head;
        index.head_tag = head_tag;
        index.key_epoch = epoch;
        index.version = version + 1;
        index.updated_at_ms = now_ms;
        let bytes = serde_json::to_vec(&index).map_err(|e| LogError::Storage(e.to_string()))?;
        table.insert(table_key.as_slice(), bytes.as_slice())?;
        drop(table);
        tx.commit()?;
        Ok(index)
    }

    pub fn set_title(
        &self,
        owner: &str,
        thread: ThreadId,
        key: &RunKey,
        title: &str,
    ) -> Result<(), LogError> {
        let index = self.get_thread(owner, thread)?.ok_or(LogError::NotFound)?;
        let subkey = keys::subkey(key, thread, b"title");
        let sealed = keys::aes_seal(
            &subkey[..],
            &keys::title_aad(owner, thread, index.key_epoch),
            title.as_bytes(),
        )?;
        let mut value = index.key_epoch.to_be_bytes().to_vec();
        value.extend_from_slice(&sealed);
        let tx = self.db.begin_write()?;
        tx.open_table(THREAD_TITLES)?
            .insert(thread.as_bytes().as_slice(), value.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    pub fn title(
        &self,
        owner: &str,
        thread: ThreadId,
        key: &RunKey,
    ) -> Result<Option<String>, LogError> {
        self.get_thread(owner, thread)?.ok_or(LogError::NotFound)?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(THREAD_TITLES)?;
        let Some(value) = table.get(thread.as_bytes().as_slice())? else {
            return Ok(None);
        };
        let bytes = value.value();
        if bytes.len() < 4 {
            return Err(LogError::Corrupt);
        }
        let epoch = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| LogError::Corrupt)?);
        let subkey = keys::subkey(key, thread, b"title");
        let plain = keys::aes_open(
            &subkey[..],
            &keys::title_aad(owner, thread, epoch),
            &bytes[4..],
        )?;
        let title = String::from_utf8(plain).map_err(|_| LogError::Corrupt)?;
        Ok(Some(title))
    }

    /// Appends records with consecutive sequence numbers and commits at the requested durability.
    pub fn append(
        &self,
        owner: &str,
        thread: ThreadId,
        key: &RunKey,
        records: &[NewRecord],
        durability: Durability,
        now_ms: u64,
    ) -> Result<u64, LogError> {
        validate_owner(owner)?;
        let mut tx = self.db.begin_write()?;
        let table_key = user_thread_key(owner, thread);
        let mut threads = tx.open_table(THREADS)?;
        let current = threads
            .get(table_key.as_slice())?
            .ok_or(LogError::NotFound)?;
        let mut index: ThreadIndex =
            serde_json::from_slice(current.value()).map_err(|_| LogError::Corrupt)?;
        drop(current);
        if index.owner != owner {
            return Err(LogError::NotFound);
        }
        if records.is_empty() {
            return Ok(index.head_seq);
        }
        let subkey = keys::subkey(key, thread, b"events");
        let mut events = tx.open_table(EVENTS)?;
        let mut seq = index.head_seq;
        for record in records {
            seq = seq.checked_add(1).ok_or(LogError::Corrupt)?;
            let aad = keys::record_aad(owner, thread, seq, index.key_epoch, record.kind);
            let sealed = keys::aes_seal(&subkey[..], &aad, &record.plaintext)?;
            let mut stored = vec![1, record.kind];
            stored.extend_from_slice(&index.key_epoch.to_be_bytes());
            stored.extend_from_slice(&sealed);
            events.insert(event_key(thread, seq).as_slice(), stored.as_slice())?;
        }
        index.head_seq = seq;
        index.head_tag = keys::aes_seal(
            &keys::subkey(key, thread, b"head")[..],
            &keys::head_aad(owner, thread, index.key_epoch),
            &seq.to_be_bytes(),
        )?;
        index.updated_at_ms = now_ms;
        let encoded = serde_json::to_vec(&index).map_err(|e| LogError::Storage(e.to_string()))?;
        threads.insert(table_key.as_slice(), encoded.as_slice())?;
        drop(events);
        drop(threads);
        tx.set_durability(match durability {
            Durability::Immediate => RedbDurability::Immediate,
            Durability::Deferred => RedbDurability::None,
        })
        .map_err(|e| LogError::Storage(e.to_string()))?;
        tx.commit()?;
        Ok(seq)
    }

    /// Reads records after a sequence, rejecting gaps in the selected range.
    pub fn read(
        &self,
        owner: &str,
        thread: ThreadId,
        key: &RunKey,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<OpenedRecord>, LogError> {
        let index = self.get_thread(owner, thread)?.ok_or(LogError::NotFound)?;
        verify_head(&index, key)?;
        if after_seq == u64::MAX {
            return Ok(Vec::new());
        }
        let tx = self.db.begin_read()?;
        let table = tx.open_table(EVENTS)?;
        let start = event_key(thread, after_seq + 1);
        let end = event_key(thread, u64::MAX);
        let range = table.range(start.as_slice()..=end.as_slice())?;
        let subkey = keys::subkey(key, thread, b"events");
        let mut out = Vec::new();
        let mut expected = after_seq + 1;
        let mut hit_limit = false;
        for item in range {
            let (key_bytes, value) = item?;
            let raw_key = key_bytes.value();
            let seq = u64::from_be_bytes(raw_key[16..].try_into().map_err(|_| LogError::Corrupt)?);
            if out.len() >= limit {
                hit_limit = true;
                break;
            }
            if seq != expected {
                return Err(LogError::Corrupt);
            }
            expected = seq.saturating_add(1);
            let record = value.value();
            if record.len() < 2 + 4 + 12 + 16 || record[0] != 1 {
                return Err(LogError::Corrupt);
            }
            let kind = record[1];
            let epoch = u32::from_be_bytes(record[2..6].try_into().map_err(|_| LogError::Corrupt)?);
            let aad = keys::record_aad(owner, thread, seq, epoch, kind);
            let plaintext = keys::aes_open(&subkey[..], &aad, &record[6..])?;
            out.push(OpenedRecord {
                seq,
                kind,
                plaintext,
            });
        }
        if !hit_limit && expected <= index.head_seq {
            return Err(LogError::Corrupt);
        }
        if out.last().is_some_and(|r| r.seq > index.head_seq) {
            return Err(LogError::Corrupt);
        }
        Ok(out)
    }

    pub fn put_turn(
        &self,
        owner: &str,
        thread: ThreadId,
        turn: &TurnIndex,
    ) -> Result<(), LogError> {
        if self.get_thread(owner, thread)?.is_none() {
            return Err(LogError::NotFound);
        }
        let bytes = serde_json::to_vec(turn).map_err(|e| LogError::Storage(e.to_string()))?;
        let tx = self.db.begin_write()?;
        tx.open_table(TURNS)?
            .insert(turn_key(thread, turn.ordinal).as_slice(), bytes.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    pub fn turns(&self, owner: &str, thread: ThreadId) -> Result<Vec<TurnIndex>, LogError> {
        if self.get_thread(owner, thread)?.is_none() {
            return Err(LogError::NotFound);
        }
        let tx = self.db.begin_read()?;
        let table = tx.open_table(TURNS)?;
        let start = turn_key(thread, 0);
        let end = turn_key(thread, u32::MAX);
        let mut out = Vec::new();
        for item in table.range(start.as_slice()..=end.as_slice())? {
            let (_k, v) = item?;
            out.push(serde_json::from_slice(v.value()).map_err(|_| LogError::Corrupt)?);
        }
        out.sort_by_key(|t: &TurnIndex| t.ordinal);
        Ok(out)
    }

    pub fn put_pending(&self, owner: &str, req: &PendingRequest) -> Result<(), LogError> {
        if self.get_thread(owner, req.thread_id)?.is_none() {
            return Err(LogError::NotFound);
        }
        let bytes = serde_json::to_vec(req).map_err(|e| LogError::Storage(e.to_string()))?;
        let tx = self.db.begin_write()?;
        tx.open_table(PENDING_REQUESTS)?.insert(
            user_request_key(owner, req.request_id).as_slice(),
            bytes.as_slice(),
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn remove_pending(&self, owner: &str, request: RequestId) -> Result<bool, LogError> {
        validate_owner(owner)?;
        let tx = self.db.begin_write()?;
        let removed = tx
            .open_table(PENDING_REQUESTS)?
            .remove(user_request_key(owner, request).as_slice())?
            .is_some();
        tx.commit()?;
        Ok(removed)
    }

    pub fn pending(&self, owner: &str) -> Result<Vec<PendingRequest>, LogError> {
        validate_owner(owner)?;
        let tx = self.db.begin_read()?;
        let table = tx.open_table(PENDING_REQUESTS)?;
        let prefix = user_prefix(owner);
        let mut out = Vec::new();
        let range = match prefix_end(&prefix) {
            Some(end) => table.range(prefix.as_slice()..end.as_slice())?,
            None => table.range(prefix.as_slice()..)?,
        };
        for item in range {
            let (_k, v) = item?;
            let req: PendingRequest =
                serde_json::from_slice(v.value()).map_err(|_| LogError::Corrupt)?;
            out.push(req);
        }
        Ok(out)
    }

    /// Deletes a thread's wrapped keys first, then shreds its events and indexes.
    pub fn delete_thread(&self, owner: &str, thread: ThreadId) -> Result<bool, LogError> {
        validate_owner(owner)?;
        let tx = self.db.begin_write()?;
        let tkey = user_thread_key(owner, thread);
        if tx.open_table(THREADS)?.get(tkey.as_slice())?.is_none() {
            return Ok(false);
        }
        {
            let mut keys = tx.open_table(THREAD_KEYS)?;
            let remove: Vec<Vec<u8>> = match prefix_end(&tkey) {
                Some(end) => keys.range(tkey.as_slice()..end.as_slice())?,
                None => keys.range(tkey.as_slice()..)?,
            }
            .map(|item| item.map(|(key, _)| key.value().to_vec()))
            .collect::<Result<_, _>>()?;
            for key in remove {
                keys.remove(key.as_slice())?;
            }
        }
        tx.open_table(THREAD_TITLES)?
            .remove(thread.as_bytes().as_slice())?;
        {
            let mut events = tx.open_table(EVENTS)?;
            let start = event_key(thread, 0);
            let end = event_key(thread, u64::MAX);
            let remove: Vec<Vec<u8>> = events
                .range(start.as_slice()..=end.as_slice())?
                .map(|item| item.map(|(key, _)| key.value().to_vec()))
                .collect::<Result<_, _>>()?;
            for key in remove {
                events.remove(key.as_slice())?;
            }
        }
        {
            let mut turns = tx.open_table(TURNS)?;
            let start = turn_key(thread, 0);
            let end = turn_key(thread, u32::MAX);
            let remove: Vec<Vec<u8>> = turns
                .range(start.as_slice()..=end.as_slice())?
                .map(|item| item.map(|(key, _)| key.value().to_vec()))
                .collect::<Result<_, _>>()?;
            for key in remove {
                turns.remove(key.as_slice())?;
            }
        }
        {
            let mut pending = tx.open_table(PENDING_REQUESTS)?;
            let prefix = user_prefix(owner);
            let range = match prefix_end(&prefix) {
                Some(end) => pending.range(prefix.as_slice()..end.as_slice())?,
                None => pending.range(prefix.as_slice()..)?,
            };
            let mut remove = Vec::new();
            for item in range {
                let (key, value) = item?;
                let request: PendingRequest =
                    serde_json::from_slice(value.value()).map_err(|_| LogError::Corrupt)?;
                if request.thread_id == thread {
                    remove.push(key.value().to_vec());
                }
            }
            for key in remove {
                pending.remove(key.as_slice())?;
            }
        }
        let removed = tx.open_table(THREADS)?.remove(tkey.as_slice())?.is_some();
        tx.commit()?;
        Ok(removed)
    }
}
