//! Sealed per-user workspace metadata.

use aes_gcm::aead::{Aead, AeadCore, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::{
    account_service::AccountService, config::PrivacyLevel, enc_key::EncryptionKey,
    names::normalise_username,
};

const META: TableDefinition<'_, &str, u64> = TableDefinition::new("workspace_schema");
const RECORDS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("workspaces");
const SCHEMA: u64 = 1;
const LIMIT: usize = 3;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WorkspaceError {
    #[error("invalid workspace input")]
    InvalidInput,
    #[error("encryption key missing or invalid")]
    InvalidKey,
    #[error("workspace not found")]
    NotFound,
    #[error("workspace revision conflict")]
    Conflict { current_revision: u64 },
    #[error("workspace limit reached")]
    LimitReached,
    #[error("workspace data invalid or authentication failed")]
    Corrupt,
    #[error("unsupported workspace schema")]
    UnsupportedSchema,
    #[error("workspace storage unavailable")]
    Storage,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct WorkspaceRecord {
    pub id: Uuid,
    pub revision: u64,
    pub name: String,
    pub privacy: PrivacyLevel,
    pub created_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedRecord {
    name: String,
    privacy: PrivacyLevel,
    created_at_ms: u64,
}

struct Owned {
    db: Database,
    accounts: AccountService,
}
#[derive(Clone)]
pub struct WorkspaceService(std::sync::Arc<Owned>);

fn storage<E>(_: E) -> WorkspaceError {
    WorkspaceError::Storage
}
fn owner(user: &str) -> Result<String, WorkspaceError> {
    normalise_username(user).map_err(|_| WorkspaceError::InvalidInput)
}
fn aad(owner: &str, id: Uuid, revision: u64) -> Vec<u8> {
    let mut out = b"chatbot-workspace-payload-v1\0".to_vec();
    out.extend_from_slice(&(owner.len() as u32).to_le_bytes());
    out.extend_from_slice(owner.as_bytes());
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&SCHEMA.to_le_bytes());
    out.extend_from_slice(&revision.to_le_bytes());
    out
}
fn cipher(key: &EncryptionKey) -> Aes256Gcm {
    let hk = Hkdf::<Sha256>::new(None, key.as_bytes());
    let mut derived = [0u8; 32];
    hk.expand(b"chatbot-workspace-payload-v1", &mut derived)
        .expect("valid key size");
    let cipher = Aes256Gcm::new_from_slice(&derived).expect("valid AES key size");
    derived.zeroize();
    cipher
}
fn seal(
    owner: &str,
    id: Uuid,
    revision: u64,
    record: &SealedRecord,
    key: &EncryptionKey,
) -> Result<Vec<u8>, WorkspaceError> {
    let mut plain = serde_json::to_vec(record).map_err(storage)?;
    let nonce: Nonce<<Aes256Gcm as AeadCore>::NonceSize> = Nonce::generate();
    let result = cipher(key).encrypt(
        &nonce,
        Payload {
            msg: &plain,
            aad: &aad(owner, id, revision),
        },
    );
    plain.zeroize();
    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&result.map_err(|_| WorkspaceError::Corrupt)?);
    Ok(blob)
}
fn unseal(
    owner: &str,
    id: Uuid,
    revision: u64,
    blob: &[u8],
    key: &EncryptionKey,
) -> Result<SealedRecord, WorkspaceError> {
    if blob.len() < 28 {
        return Err(WorkspaceError::Corrupt);
    }
    let nonce: [u8; 12] = blob[..12].try_into().map_err(|_| WorkspaceError::Corrupt)?;
    let mut plain = cipher(key)
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &blob[12..],
                aad: &aad(owner, id, revision),
            },
        )
        .map_err(|_| WorkspaceError::Corrupt)?;
    let result = serde_json::from_slice(&plain).map_err(|_| WorkspaceError::Corrupt);
    plain.zeroize();
    result
}
fn encode(owner: &str, revision: u64, blob: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(2 + owner.len() + 8 + blob.len());
    value.extend_from_slice(&(owner.len() as u16).to_le_bytes());
    value.extend_from_slice(owner.as_bytes());
    value.extend_from_slice(&revision.to_le_bytes());
    value.extend_from_slice(blob);
    value
}
fn decode(value: &[u8]) -> Result<(&str, u64, &[u8]), WorkspaceError> {
    if value.len() < 2 {
        return Err(WorkspaceError::Corrupt);
    }
    let len = u16::from_le_bytes([value[0], value[1]]) as usize;
    if value.len() < 2 + len + 8 + 28 {
        return Err(WorkspaceError::Corrupt);
    }
    let owner = std::str::from_utf8(&value[2..2 + len]).map_err(|_| WorkspaceError::Corrupt)?;
    let revision = u64::from_le_bytes(
        value[2 + len..2 + len + 8]
            .try_into()
            .map_err(|_| WorkspaceError::Corrupt)?,
    );
    Ok((owner, revision, &value[2 + len + 8..]))
}
fn valid_name(name: &str) -> bool {
    let name = name.trim();
    (1..=64).contains(&name.chars().count()) && !name.chars().any(char::is_control)
}
fn project(id: Uuid, revision: u64, secret: SealedRecord) -> WorkspaceRecord {
    WorkspaceRecord {
        id,
        revision,
        name: secret.name,
        privacy: secret.privacy,
        created_at_ms: secret.created_at_ms,
    }
}

impl WorkspaceService {
    pub fn open(root: impl AsRef<Path>, accounts: AccountService) -> Result<Self, WorkspaceError> {
        let dir = root.as_ref().join("workspaces");
        std::fs::create_dir_all(&dir).map_err(storage)?;
        let db = Database::create(dir.join("redb")).map_err(storage)?;
        let tx = db.begin_write().map_err(storage)?;
        {
            let mut meta = tx.open_table(META).map_err(storage)?;
            let current = meta
                .get("schema")
                .map_err(storage)?
                .map(|v| v.value())
                .unwrap_or(0);
            if current > SCHEMA {
                return Err(WorkspaceError::UnsupportedSchema);
            }
            if current == 0 {
                meta.insert("schema", SCHEMA).map_err(storage)?;
            }
            tx.open_table(RECORDS).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self(std::sync::Arc::new(Owned { db, accounts })))
    }
    fn verify(&self, user: &str, key: &EncryptionKey) -> Result<String, WorkspaceError> {
        let owner = owner(user)?;
        let users = self.0.accounts.users().map_err(storage)?;
        if !users.has_key_verifier(&owner).map_err(storage)?
            || !users
                .verify_encryption_key(&owner, key.as_bytes())
                .map_err(storage)?
        {
            return Err(WorkspaceError::InvalidKey);
        }
        Ok(owner)
    }
    pub fn create(
        &self,
        user: &str,
        key: &EncryptionKey,
        name: String,
        privacy: PrivacyLevel,
        now_ms: u64,
    ) -> Result<WorkspaceRecord, WorkspaceError> {
        let owner = self.verify(user, key)?;
        let name = name.trim().to_owned();
        if !valid_name(&name) {
            return Err(WorkspaceError::InvalidInput);
        }
        let id = Uuid::new_v4();
        let revision = 1;
        let secret = SealedRecord {
            name,
            privacy,
            created_at_ms: now_ms,
        };
        let blob = seal(&owner, id, revision, &secret, key)?;
        let tx = self.0.db.begin_write().map_err(storage)?;
        {
            let mut table = tx.open_table(RECORDS).map_err(storage)?;
            let mut count = 0;
            for item in table.iter().map_err(storage)? {
                let (_, value) = item.map_err(storage)?;
                if decode(value.value())?.0 == owner {
                    count += 1;
                }
            }
            if count >= LIMIT {
                return Err(WorkspaceError::LimitReached);
            }
            table
                .insert(
                    id.as_bytes().as_slice(),
                    encode(&owner, revision, &blob).as_slice(),
                )
                .map_err(storage)?;
        }
        let result = project(id, revision, secret);
        tx.commit().map_err(storage)?;
        Ok(result)
    }
    pub fn list(
        &self,
        user: &str,
        key: &EncryptionKey,
    ) -> Result<Vec<WorkspaceRecord>, WorkspaceError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_read().map_err(storage)?;
        let table = tx.open_table(RECORDS).map_err(storage)?;
        let mut result = Vec::new();
        for item in table.iter().map_err(storage)? {
            let (id, value) = item.map_err(storage)?;
            let (record_owner, revision, blob) = decode(value.value())?;
            if record_owner != owner {
                continue;
            }
            let id = Uuid::from_slice(id.value()).map_err(|_| WorkspaceError::Corrupt)?;
            result.push(project(
                id,
                revision,
                unseal(&owner, id, revision, blob, key)?,
            ));
        }
        result.sort_by_key(|record| record.created_at_ms);
        Ok(result)
    }
    pub fn get(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
    ) -> Result<WorkspaceRecord, WorkspaceError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_read().map_err(storage)?;
        let table = tx.open_table(RECORDS).map_err(storage)?;
        let value = table
            .get(id.as_bytes().as_slice())
            .map_err(storage)?
            .ok_or(WorkspaceError::NotFound)?;
        let (record_owner, revision, blob) = decode(value.value())?;
        if record_owner != owner {
            return Err(WorkspaceError::NotFound);
        }
        Ok(project(
            id,
            revision,
            unseal(&owner, id, revision, blob, key)?,
        ))
    }
    pub fn delete(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
        expected_revision: u64,
    ) -> Result<(), WorkspaceError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_write().map_err(storage)?;
        {
            let mut table = tx.open_table(RECORDS).map_err(storage)?;
            let old = table
                .get(id.as_bytes().as_slice())
                .map_err(storage)?
                .ok_or(WorkspaceError::NotFound)?;
            let (record_owner, revision, blob) = decode(old.value())?;
            if record_owner != owner {
                return Err(WorkspaceError::NotFound);
            }
            if revision != expected_revision {
                return Err(WorkspaceError::Conflict {
                    current_revision: revision,
                });
            }
            unseal(&owner, id, revision, blob, key)?;
            drop(old);
            table.remove(id.as_bytes().as_slice()).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    fn setup() -> (
        tempfile::TempDir,
        WorkspaceService,
        EncryptionKey,
        EncryptionKey,
    ) {
        let root = tempdir().unwrap();
        let accounts =
            AccountService::with_root_and_secret(root.path().join("accounts"), "workspace-tests");
        let users = accounts.users().unwrap();
        let a = EncryptionKey::from_header_value("alice-secret").unwrap();
        let b = EncryptionKey::from_header_value("bob-secret").unwrap();
        users.ensure_key_verifier("alice", a.as_bytes()).unwrap();
        users.ensure_key_verifier("bob", b.as_bytes()).unwrap();
        let service = WorkspaceService::open(root.path(), accounts).unwrap();
        (root, service, a, b)
    }
    #[test]
    fn workspace_crud_quota_key_and_owner_boundaries() {
        let (_root, service, a, b) = setup();
        let record = service
            .create("alice", &a, " Work ".into(), PrivacyLevel::Private, 20)
            .unwrap();
        assert_eq!(record.name, "Work");
        assert_eq!(service.get("alice", &a, record.id).unwrap(), record);
        assert_eq!(service.list("alice", &a).unwrap(), vec![record.clone()]);
        assert_eq!(
            service.get("bob", &b, record.id),
            Err(WorkspaceError::NotFound)
        );
        for n in 2..=3 {
            service
                .create("alice", &a, format!("Work {n}"), PrivacyLevel::Standard, n)
                .unwrap();
        }
        assert_eq!(
            service.create("alice", &a, "Fourth".into(), PrivacyLevel::Private, 4),
            Err(WorkspaceError::LimitReached)
        );
        assert_eq!(
            service.get("alice", &b, record.id),
            Err(WorkspaceError::InvalidKey)
        );
        assert_eq!(
            service.delete("alice", &a, record.id, 99),
            Err(WorkspaceError::Conflict {
                current_revision: 1
            })
        );
        service.delete("alice", &a, record.id, 1).unwrap();
        assert_eq!(
            service.get("alice", &a, record.id),
            Err(WorkspaceError::NotFound)
        );
    }
}
