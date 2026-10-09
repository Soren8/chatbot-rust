//! Encrypted per-account Android push device registrations.

use std::path::Path;

use aes_gcm::aead::{Aead, AeadCore, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroize;

use crate::{account_service::AccountService, enc_key::EncryptionKey, names::normalise_username};

const META: TableDefinition<'_, &str, u64> = TableDefinition::new("agent_push_schema");
const DEVICES: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("agent_push_devices");
const SCHEMA: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushDevice {
    pub platform: String,
    pub token: String,
}

#[derive(Debug, Error)]
pub enum AgentPushError {
    #[error("encryption key missing or invalid")]
    InvalidKey,
    #[error("invalid push device")]
    InvalidInput,
    #[error("push device storage unavailable")]
    Storage,
    #[error("unsupported push device schema")]
    UnsupportedSchema,
    #[error("push device data invalid or authentication failed")]
    Corrupt,
}

#[derive(Clone)]
pub struct AgentPushService {
    db: std::sync::Arc<Database>,
    accounts: AccountService,
}

fn storage<E>(_: E) -> AgentPushError { AgentPushError::Storage }

fn cipher(key: &EncryptionKey) -> Aes256Gcm {
    let hk = Hkdf::<Sha256>::new(None, key.as_bytes());
    let mut derived = [0u8; 32];
    hk.expand(b"chatbot-agent-push-payload-v1", &mut derived).expect("valid key size");
    let cipher = Aes256Gcm::new_from_slice(&derived).expect("valid AES key size");
    derived.zeroize();
    cipher
}

fn aad(owner: &str) -> Vec<u8> {
    let mut output = b"chatbot-agent-push-aad-v1\0".to_vec();
    output.extend_from_slice(&(owner.len() as u32).to_le_bytes());
    output.extend_from_slice(owner.as_bytes());
    output.extend_from_slice(&SCHEMA.to_le_bytes());
    output
}

fn seal(owner: &str, devices: &[PushDevice], key: &EncryptionKey) -> Result<Vec<u8>, AgentPushError> {
    let mut plain = serde_json::to_vec(devices).map_err(storage)?;
    let nonce: Nonce<<Aes256Gcm as AeadCore>::NonceSize> = Nonce::generate();
    let result = cipher(key).encrypt(&nonce, Payload { msg: &plain, aad: &aad(owner) });
    plain.zeroize();
    let encrypted = result.map_err(|_| AgentPushError::Corrupt)?;
    let mut output = nonce.to_vec();
    output.extend_from_slice(&encrypted);
    Ok(output)
}

fn unseal(owner: &str, blob: &[u8], key: &EncryptionKey) -> Result<Vec<PushDevice>, AgentPushError> {
    if blob.len() < 28 { return Err(AgentPushError::Corrupt); }
    let nonce: [u8; 12] = blob[..12].try_into().map_err(|_| AgentPushError::Corrupt)?;
    let mut plain = cipher(key).decrypt(&nonce.into(), Payload { msg: &blob[12..], aad: &aad(owner) }).map_err(|_| AgentPushError::Corrupt)?;
    let devices = serde_json::from_slice(&plain).map_err(|_| AgentPushError::Corrupt);
    plain.zeroize();
    devices
}

impl AgentPushService {
    pub fn open(root: impl AsRef<Path>, accounts: AccountService) -> Result<Self, AgentPushError> {
        let dir = root.as_ref().join("agent-push");
        std::fs::create_dir_all(&dir).map_err(storage)?;
        let db = Database::create(dir.join("redb")).map_err(storage)?;
        let tx = db.begin_write().map_err(storage)?;
        {
            let mut meta = tx.open_table(META).map_err(storage)?;
            let current = meta.get("schema").map_err(storage)?.map(|value| value.value()).unwrap_or(0);
            if current > SCHEMA { return Err(AgentPushError::UnsupportedSchema); }
            if current == 0 { meta.insert("schema", SCHEMA).map_err(storage)?; }
            tx.open_table(DEVICES).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self { db: std::sync::Arc::new(db), accounts })
    }

    fn owner(&self, user: &str, key: &EncryptionKey) -> Result<String, AgentPushError> {
        let owner = normalise_username(user).map_err(|_| AgentPushError::InvalidKey)?;
        let users = self.accounts.users().map_err(storage)?;
        if !users.has_key_verifier(&owner).map_err(storage)? || !users.verify_encryption_key(&owner, key.as_bytes()).map_err(storage)? {
            return Err(AgentPushError::InvalidKey);
        }
        Ok(owner)
    }

    fn load(&self, owner: &str, key: &EncryptionKey) -> Result<Vec<PushDevice>, AgentPushError> {
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(DEVICES).map_err(storage)?;
        let Some(value) = table.get(owner.as_bytes()).map_err(storage)? else { return Ok(Vec::new()); };
        unseal(owner, value.value(), key)
    }

    fn save(&self, owner: &str, key: &EncryptionKey, devices: &[PushDevice]) -> Result<(), AgentPushError> {
        let blob = seal(owner, devices, key)?;
        let tx = self.db.begin_write().map_err(storage)?;
        tx.open_table(DEVICES).map_err(storage)?.insert(owner.as_bytes(), blob.as_slice()).map_err(storage)?;
        tx.commit().map_err(storage)
    }

    pub fn register(&self, user: &str, key: &EncryptionKey, platform: &str, token: &str) -> Result<(), AgentPushError> {
        if platform != "android" || token.is_empty() || token.len() > 4096 || token.chars().any(char::is_control) {
            return Err(AgentPushError::InvalidInput);
        }
        let owner = self.owner(user, key)?;
        let mut devices = self.load(&owner, key)?;
        devices.retain(|device| device.token != token);
        devices.push(PushDevice { platform: platform.into(), token: token.into() });
        self.save(&owner, key, &devices)
    }

    pub fn remove(&self, user: &str, key: &EncryptionKey, token: &str) -> Result<(), AgentPushError> {
        let owner = self.owner(user, key)?;
        let mut devices = self.load(&owner, key)?;
        devices.retain(|device| device.token != token);
        self.save(&owner, key, &devices)
    }

    pub fn devices(&self, user: &str, key: &EncryptionKey) -> Result<Vec<PushDevice>, AgentPushError> {
        let owner = self.owner(user, key)?;
        self.load(&owner, key)
    }
}
