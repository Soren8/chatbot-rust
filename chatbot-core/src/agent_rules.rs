//! Encrypted per-account native-agent exec-policy rules.

use std::path::Path;

use aes_gcm::aead::{Aead, AeadCore, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroize;

use crate::{account_service::AccountService, enc_key::EncryptionKey, names::normalise_username};

const META: TableDefinition<'_, &str, u64> = TableDefinition::new("agent_rules_schema");
const RULES: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("agent_rules");
const SCHEMA: u64 = 1;
pub const MAX_RULE_BYTES: usize = 64 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AgentRulesError {
    #[error("encryption key missing or invalid")]
    InvalidKey,
    #[error("rule text is too large")]
    InvalidInput,
    #[error("rule data invalid or authentication failed")]
    Corrupt,
    #[error("unsupported agent rule schema")]
    UnsupportedSchema,
    #[error("agent rule storage unavailable")]
    Storage,
}

#[derive(Clone)]
pub struct AgentRulesService {
    db: std::sync::Arc<Database>,
    accounts: AccountService,
}

fn storage<E>(_: E) -> AgentRulesError { AgentRulesError::Storage }

fn cipher(key: &EncryptionKey) -> Aes256Gcm {
    let hk = Hkdf::<Sha256>::new(None, key.as_bytes());
    let mut derived = [0u8; 32];
    hk.expand(b"chatbot-agent-rules-payload-v1", &mut derived).expect("valid key size");
    let cipher = Aes256Gcm::new_from_slice(&derived).expect("valid AES key size");
    derived.zeroize();
    cipher
}

fn aad(owner: &str) -> Vec<u8> {
    let mut output = b"chatbot-agent-rules-aad-v1\0".to_vec();
    output.extend_from_slice(&(owner.len() as u32).to_le_bytes());
    output.extend_from_slice(owner.as_bytes());
    output.extend_from_slice(&SCHEMA.to_le_bytes());
    output
}

fn seal(owner: &str, text: &str, key: &EncryptionKey) -> Result<Vec<u8>, AgentRulesError> {
    let mut plain = text.as_bytes().to_vec();
    let nonce: Nonce<<Aes256Gcm as AeadCore>::NonceSize> = Nonce::generate();
    let result = cipher(key).encrypt(&nonce, Payload { msg: &plain, aad: &aad(owner) });
    plain.zeroize();
    let encrypted = result.map_err(|_| AgentRulesError::Corrupt)?;
    let mut output = nonce.to_vec();
    output.extend_from_slice(&encrypted);
    Ok(output)
}

fn unseal(owner: &str, blob: &[u8], key: &EncryptionKey) -> Result<String, AgentRulesError> {
    if blob.len() < 28 { return Err(AgentRulesError::Corrupt); }
    let nonce: [u8; 12] = blob[..12].try_into().map_err(|_| AgentRulesError::Corrupt)?;
    let mut plain = cipher(key).decrypt(&nonce.into(), Payload { msg: &blob[12..], aad: &aad(owner) }).map_err(|_| AgentRulesError::Corrupt)?;
    let text = String::from_utf8(plain.clone()).map_err(|_| AgentRulesError::Corrupt);
    plain.zeroize();
    text
}

impl AgentRulesService {
    pub fn open(root: impl AsRef<Path>, accounts: AccountService) -> Result<Self, AgentRulesError> {
        let dir = root.as_ref().join("agent-rules");
        std::fs::create_dir_all(&dir).map_err(storage)?;
        let db = Database::create(dir.join("redb")).map_err(storage)?;
        let tx = db.begin_write().map_err(storage)?;
        {
            let mut meta = tx.open_table(META).map_err(storage)?;
            let current = meta.get("schema").map_err(storage)?.map(|value| value.value()).unwrap_or(0);
            if current > SCHEMA { return Err(AgentRulesError::UnsupportedSchema); }
            if current == 0 { meta.insert("schema", SCHEMA).map_err(storage)?; }
            tx.open_table(RULES).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self { db: std::sync::Arc::new(db), accounts })
    }

    fn owner(&self, user: &str, key: &EncryptionKey) -> Result<String, AgentRulesError> {
        let owner = normalise_username(user).map_err(|_| AgentRulesError::InvalidKey)?;
        let users = self.accounts.users().map_err(storage)?;
        if !users.has_key_verifier(&owner).map_err(storage)? || !users.verify_encryption_key(&owner, key.as_bytes()).map_err(storage)? {
            return Err(AgentRulesError::InvalidKey);
        }
        Ok(owner)
    }

    pub fn get(&self, user: &str, key: &EncryptionKey) -> Result<String, AgentRulesError> {
        let owner = self.owner(user, key)?;
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(RULES).map_err(storage)?;
        let Some(value) = table.get(owner.as_bytes()).map_err(storage)? else { return Ok(String::new()); };
        unseal(&owner, value.value(), key)
    }

    pub fn put(&self, user: &str, key: &EncryptionKey, text: &str) -> Result<(), AgentRulesError> {
        if text.len() > MAX_RULE_BYTES { return Err(AgentRulesError::InvalidInput); }
        let owner = self.owner(user, key)?;
        let blob = seal(&owner, text, key)?;
        let tx = self.db.begin_write().map_err(storage)?;
        tx.open_table(RULES).map_err(storage)?.insert(owner.as_bytes(), blob.as_slice()).map_err(storage)?;
        tx.commit().map_err(storage)
    }
}
