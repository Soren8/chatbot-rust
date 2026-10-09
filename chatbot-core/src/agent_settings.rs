//! Encrypted per-account native-agent settings.

use std::{collections::BTreeMap, path::Path};

use aes_gcm::aead::{Aead, AeadCore, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroize;

use crate::{account_service::AccountService, enc_key::EncryptionKey, names::normalise_username};

const META: TableDefinition<'_, &str, u64> = TableDefinition::new("agent_settings_schema");
const SETTINGS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("agent_settings");
const SCHEMA: u64 = 1;
pub const MAX_SETTINGS_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct UserAgentSettings {
    #[serde(default)]
    pub default_permission_profile: Option<String>,
    #[serde(default)]
    pub disabled_tools: Vec<String>,
    #[serde(default)]
    pub model_profiles: BTreeMap<String, ModelProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelProfile {
    pub model: String,
    #[serde(default)]
    pub effort: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AgentSettingsError {
    #[error("encryption key missing or invalid")]
    InvalidKey,
    #[error("settings are too large or invalid")]
    InvalidInput,
    #[error("invalid permission profile")]
    InvalidProfile,
    #[error("settings data invalid or authentication failed")]
    Corrupt,
    #[error("unsupported agent settings schema")]
    UnsupportedSchema,
    #[error("agent settings storage unavailable")]
    Storage,
}

#[derive(Clone)]
pub struct AgentSettingsService {
    db: std::sync::Arc<Database>,
    accounts: AccountService,
}

fn storage<E>(_: E) -> AgentSettingsError { AgentSettingsError::Storage }

fn cipher(key: &EncryptionKey) -> Aes256Gcm {
    let hk = Hkdf::<Sha256>::new(None, key.as_bytes());
    let mut derived = [0u8; 32];
    hk.expand(b"chatbot-agent-settings-payload-v1", &mut derived).expect("valid key size");
    let cipher = Aes256Gcm::new_from_slice(&derived).expect("valid AES key size");
    derived.zeroize();
    cipher
}

fn aad(owner: &str) -> Vec<u8> {
    let mut output = b"chatbot-agent-settings-aad-v1\0".to_vec();
    output.extend_from_slice(&(owner.len() as u32).to_le_bytes());
    output.extend_from_slice(owner.as_bytes());
    output.extend_from_slice(&SCHEMA.to_le_bytes());
    output
}

fn seal(owner: &str, text: &str, key: &EncryptionKey) -> Result<Vec<u8>, AgentSettingsError> {
    let mut plain = text.as_bytes().to_vec();
    let nonce: Nonce<<Aes256Gcm as AeadCore>::NonceSize> = Nonce::generate();
    let result = cipher(key).encrypt(&nonce, Payload { msg: &plain, aad: &aad(owner) });
    plain.zeroize();
    let encrypted = result.map_err(|_| AgentSettingsError::Corrupt)?;
    let mut output = nonce.to_vec();
    output.extend_from_slice(&encrypted);
    Ok(output)
}

fn unseal(owner: &str, blob: &[u8], key: &EncryptionKey) -> Result<String, AgentSettingsError> {
    if blob.len() < 28 { return Err(AgentSettingsError::Corrupt); }
    let nonce: [u8; 12] = blob[..12].try_into().map_err(|_| AgentSettingsError::Corrupt)?;
    let mut plain = cipher(key).decrypt(&nonce.into(), Payload { msg: &blob[12..], aad: &aad(owner) }).map_err(|_| AgentSettingsError::Corrupt)?;
    let text = String::from_utf8(plain.clone()).map_err(|_| AgentSettingsError::Corrupt);
    plain.zeroize();
    text
}

impl AgentSettingsService {
    pub fn open(root: impl AsRef<Path>, accounts: AccountService) -> Result<Self, AgentSettingsError> {
        let dir = root.as_ref().join("agent-settings");
        std::fs::create_dir_all(&dir).map_err(storage)?;
        let db = Database::create(dir.join("redb")).map_err(storage)?;
        let tx = db.begin_write().map_err(storage)?;
        {
            let mut meta = tx.open_table(META).map_err(storage)?;
            let current = meta.get("schema").map_err(storage)?.map(|value| value.value()).unwrap_or(0);
            if current > SCHEMA { return Err(AgentSettingsError::UnsupportedSchema); }
            if current == 0 { meta.insert("schema", SCHEMA).map_err(storage)?; }
            tx.open_table(SETTINGS).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self { db: std::sync::Arc::new(db), accounts })
    }

    fn owner(&self, user: &str, key: &EncryptionKey) -> Result<String, AgentSettingsError> {
        let owner = normalise_username(user).map_err(|_| AgentSettingsError::InvalidKey)?;
        let users = self.accounts.users().map_err(storage)?;
        if !users.has_key_verifier(&owner).map_err(storage)? || !users.verify_encryption_key(&owner, key.as_bytes()).map_err(storage)? {
            return Err(AgentSettingsError::InvalidKey);
        }
        Ok(owner)
    }

    pub fn get(&self, user: &str, key: &EncryptionKey) -> Result<UserAgentSettings, AgentSettingsError> {
        let owner = self.owner(user, key)?;
        let tx = self.db.begin_read().map_err(storage)?;
        let table = tx.open_table(SETTINGS).map_err(storage)?;
        let Some(value) = table.get(owner.as_bytes()).map_err(storage)? else { return Ok(UserAgentSettings::default()); };
        let text = unseal(&owner, value.value(), key)?;
        serde_json::from_str(&text).map_err(|_| AgentSettingsError::Corrupt)
    }

    pub fn put(&self, user: &str, key: &EncryptionKey, settings: &UserAgentSettings) -> Result<(), AgentSettingsError> {
        if settings.default_permission_profile.as_deref().is_some_and(|value| !matches!(value, "read-only" | "auto" | "full-auto")) {
            return Err(AgentSettingsError::InvalidProfile);
        }
        if settings.model_profiles.keys().any(|name| !valid_profile_name(name)) {
            return Err(AgentSettingsError::InvalidProfile);
        }
        let text = serde_json::to_string(settings).map_err(|_| AgentSettingsError::InvalidInput)?;
        if text.len() > MAX_SETTINGS_BYTES { return Err(AgentSettingsError::InvalidInput); }
        let owner = self.owner(user, key)?;
        let blob = seal(&owner, &text, key)?;
        let tx = self.db.begin_write().map_err(storage)?;
        tx.open_table(SETTINGS).map_err(storage)?.insert(owner.as_bytes(), blob.as_slice()).map_err(storage)?;
        tx.commit().map_err(storage)
    }
}

pub fn valid_profile_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn stores_encrypted_user_settings_and_rejects_invalid_names() {
        let root = tempdir().unwrap();
        let accounts = AccountService::with_root_and_secret(root.path().join("accounts"), "settings-tests");
        let users = accounts.users().unwrap();
        let key = EncryptionKey::from_header_value("alice-secret").unwrap();
        users.ensure_key_verifier("alice", key.as_bytes()).unwrap();
        let service = AgentSettingsService::open(root.path(), accounts).unwrap();
        assert_eq!(service.get("alice", &key).unwrap(), UserAgentSettings::default());
        let settings = UserAgentSettings {
            default_permission_profile: Some("read-only".into()),
            disabled_tools: vec!["apply_patch".into()],
            model_profiles: BTreeMap::from([("careful".into(), ModelProfile { model: "test-model".into(), effort: Some("high".into()) })]),
        };
        service.put("alice", &key, &settings).unwrap();
        assert_eq!(service.get("alice", &key).unwrap(), settings);
        let invalid = UserAgentSettings { model_profiles: BTreeMap::from([("bad name".into(), ModelProfile { model: "m".into(), effort: None })]), ..UserAgentSettings::default() };
        assert_eq!(service.put("alice", &key, &invalid), Err(AgentSettingsError::InvalidProfile));
    }
}
