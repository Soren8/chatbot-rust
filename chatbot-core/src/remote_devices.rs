//! Durable (`remember = true`) OpenCode remote-control device tokens.
//!
//! Tokens are 32 random bytes, base64url-encoded; only the SHA-256 hex
//! digest is stored. Records live in one redb database under
//! `{host_data_dir}/remote_devices.redb`, keyed by device id, with the
//! token-hash table keyed by the digest so bearer lookup is one probe.
//! `remember = false` devices never touch this store; the server keeps
//! those in memory and deletes them when the socket closes.
//!
//! This module is pure storage: pairing codes, live sockets and prompt
//! relaying live in `chatbot-server`.

use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::Rng;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const DEVICES: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("devices");
const TOKEN_INDEX: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("token_index");

pub const MAX_DEVICE_NAME_LEN: usize = 80;

/// One persisted `remember = true` device. `token_hash` is the hex SHA-256
/// of the presented token string; the token itself is never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRecord {
    pub device_id: String,
    pub owner: String,
    pub device_name: String,
    pub token_hash: String,
    pub created_at_secs: u64,
    pub remember: bool,
}

#[derive(Debug, Error)]
pub enum DeviceStoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Database(String),
    #[error("record error: {0}")]
    Record(String),
}

impl From<redb::Error> for DeviceStoreError {
    fn from(err: redb::Error) -> Self {
        DeviceStoreError::Database(err.to_string())
    }
}
impl From<redb::TransactionError> for DeviceStoreError {
    fn from(err: redb::TransactionError) -> Self {
        DeviceStoreError::Database(err.to_string())
    }
}
impl From<redb::TableError> for DeviceStoreError {
    fn from(err: redb::TableError) -> Self {
        DeviceStoreError::Database(err.to_string())
    }
}
impl From<redb::CommitError> for DeviceStoreError {
    fn from(err: redb::CommitError) -> Self {
        DeviceStoreError::Database(err.to_string())
    }
}
impl From<redb::StorageError> for DeviceStoreError {
    fn from(err: redb::StorageError) -> Self {
        DeviceStoreError::Database(err.to_string())
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SHA-256 hex digest of a token string — the only form stored.
pub fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// 32 random bytes, base64url (no padding): the bearer token shape.
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Trim and cap a user-supplied device name: control characters become
/// spaces, runs of whitespace collapse, at most [`MAX_DEVICE_NAME_LEN`]
/// chars. Empty input yields `"OpenCode"`.
pub fn sanitize_device_name(name: &str) -> String {
    let mut out = String::new();
    let mut last_was_space = true;
    for ch in name.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if ch.is_whitespace() {
            if last_was_space {
                continue;
            }
            last_was_space = true;
            out.push(' ');
        } else {
            last_was_space = false;
            out.push(ch);
        }
    }
    let trimmed = out.trim();
    let capped: String = trimmed.chars().take(MAX_DEVICE_NAME_LEN).collect();
    let capped = capped.trim();
    if capped.is_empty() {
        "OpenCode".to_string()
    } else {
        capped.to_string()
    }
}

/// Durable device store rooted at one explicit data directory (tests use
/// an owned temp dir; production passes the host data dir).
pub struct DeviceStore {
    db: Database,
    path: PathBuf,
}

impl DeviceStore {
    /// Open (or create) `{root}/remote_devices.redb`.
    pub fn open(root: &Path) -> Result<Self, DeviceStoreError> {
        std::fs::create_dir_all(root)?;
        let path = root.join("remote_devices.redb");
        let db = Database::create(&path)
            .map_err(|e| DeviceStoreError::Database(e.to_string()))?;
        let store = Self { db, path };
        store.init_schema()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn init_schema(&self) -> Result<(), DeviceStoreError> {
        let txn = self.db.begin_write()?;
        {
            let _ = txn.open_table(DEVICES)?;
            let _ = txn.open_table(TOKEN_INDEX)?;
        }
        txn.commit()?;
        Ok(())
    }

    fn encode(record: &DeviceRecord) -> Result<Vec<u8>, DeviceStoreError> {
        serde_json::to_vec(record).map_err(|e| DeviceStoreError::Record(e.to_string()))
    }

    fn decode(bytes: &[u8]) -> Result<DeviceRecord, DeviceStoreError> {
        serde_json::from_slice(bytes).map_err(|e| DeviceStoreError::Record(e.to_string()))
    }

    /// Persist a `remember = true` device (caller guarantees `remember`).
    pub fn insert(&self, record: &DeviceRecord) -> Result<(), DeviceStoreError> {
        let encoded = Self::encode(record)?;
        let txn = self.db.begin_write()?;
        {
            let mut devices = txn.open_table(DEVICES)?;
            devices.insert(record.device_id.as_bytes(), encoded.as_slice())?;
            let mut index = txn.open_table(TOKEN_INDEX)?;
            index.insert(
                record.token_hash.as_bytes(),
                record.device_id.as_bytes(),
            )?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Look a device up by its token hash (single index probe).
    pub fn by_token_hash(&self, token_hash: &str) -> Result<Option<DeviceRecord>, DeviceStoreError> {
        let txn = self.db.begin_read()?;
        let device_id = {
            let index = txn.open_table(TOKEN_INDEX)?;
            let found = index.get(token_hash.as_bytes())?;
            let owned = found.map(|v| String::from_utf8_lossy(v.value()).into_owned());
            owned
        };
        let Some(device_id) = device_id else {
            return Ok(None);
        };
        let bytes = {
            let table = txn.open_table(DEVICES)?;
            let found = table.get(device_id.as_bytes())?;
            let owned = found.map(|value| value.value().to_vec());
            owned
        };
        match bytes {
            Some(bytes) => Ok(Some(Self::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// All durable devices owned by `owner`, oldest first.
    pub fn list_for_owner(&self, owner: &str) -> Result<Vec<DeviceRecord>, DeviceStoreError> {
        let txn = self.db.begin_read()?;
        let mut rows: Vec<Vec<u8>> = Vec::new();
        {
            let table = txn.open_table(DEVICES)?;
            for entry in table.iter()? {
                let (_, value) = entry?;
                rows.push(value.value().to_vec());
            }
        }
        let mut out = Vec::new();
        for row in &rows {
            let record = Self::decode(row)?;
            if record.owner == owner {
                out.push(record);
            }
        }
        out.sort_by_key(|r| r.created_at_secs);
        Ok(out)
    }

    /// Delete one device (and its token index entry) by id; `true` when a
    /// row existed. Ownership is the caller's check.
    pub fn delete(&self, device_id: &str) -> Result<bool, DeviceStoreError> {
        let txn = self.db.begin_write()?;
        let removed = {
            let mut devices = txn.open_table(DEVICES)?;
            let mut index = txn.open_table(TOKEN_INDEX)?;
            let removed_row = match devices.remove(device_id.as_bytes())? {
                Some(old) => {
                    let decoded = Self::decode(old.value());
                    drop(old);
                    decoded.ok()
                }
                None => None,
            };
            if let Some(record) = removed_row {
                let _ = index.remove(record.token_hash.as_bytes());
                true
            } else {
                false
            }
        };
        txn.commit()?;
        Ok(removed)
    }
}

/// Mint a fresh token + record for `owner` (pure: no persistence).
pub fn mint(owner: &str, device_name: &str, remember: bool) -> (String, DeviceRecord) {
    let token = generate_token();
    let record = DeviceRecord {
        device_id: generate_device_id(),
        owner: owner.to_string(),
        device_name: sanitize_device_name(device_name),
        token_hash: hash_token(&token),
        created_at_secs: now_secs(),
        remember,
    };
    (token, record)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_temp() -> (tempfile::TempDir, DeviceStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = DeviceStore::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn sanitize_caps_and_cleans() {
        assert_eq!(sanitize_device_name("  My\tBox  "), "My Box");
        assert_eq!(sanitize_device_name(""), "OpenCode");
        assert_eq!(sanitize_device_name("a\u{0007}b"), "a b");
        assert_eq!(sanitize_device_name(&"x".repeat(200)).chars().count(), MAX_DEVICE_NAME_LEN);
    }

    #[test]
    fn mint_then_lookup_and_reopen() {
        let (root, store) = open_temp();
        let (token, record) = mint("alice", "Box", true);
        store.insert(&record).unwrap();
        let found = store.by_token_hash(&hash_token(&token)).unwrap().unwrap();
        assert_eq!(found.device_id, record.device_id);
        assert_eq!(found.owner, "alice");
        // Re-open the same directory: remember tokens survive.
        drop(store);
        let reopened = DeviceStore::open(root.path()).unwrap();
        let again = reopened.by_token_hash(&hash_token(&token)).unwrap().unwrap();
        assert_eq!(again.device_id, record.device_id);
        assert_eq!(reopened.list_for_owner("alice").unwrap().len(), 1);
        assert!(reopened.list_for_owner("bob").unwrap().is_empty());
        assert!(reopened.delete(&record.device_id).unwrap());
        assert!(reopened.by_token_hash(&hash_token(&token)).unwrap().is_none());
        assert!(!reopened.delete(&record.device_id).unwrap());
    }
}
