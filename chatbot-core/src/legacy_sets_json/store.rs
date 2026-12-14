//! Read/write helpers for the pre-redb `sets.json` on-disk format.
//!
//! **Migration-only / test-seed surface.** Production handlers must not call
//! mutating methods except through [`crate::history::migration`].

use crate::config::app_config;
use crate::fernet_crypto::{self, FernetError};
use crate::names::{self, DEFAULT_SET_NAME};
use serde::{Deserialize, Serialize};
use serde_json;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

fn current_timestamp() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug, Error)]
pub enum PersistenceError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid username")]
    InvalidUsername,
    #[error("invalid set name")]
    InvalidSetName,
    #[error("encryption key required")]
    MissingEncryptionKey,
    #[error("invalid encryption key")]
    InvalidEncryptionKey,
    #[error("fernet decryption failed")]
    DecryptionFailed,
    #[error("utf8 error: {0}")]
    Utf8(#[from] std::str::Utf8Error),
}

fn map_fernet(err: FernetError) -> PersistenceError {
    match err {
        FernetError::InvalidEncryptionKey => PersistenceError::InvalidEncryptionKey,
        FernetError::DecryptionFailed => PersistenceError::DecryptionFailed,
        FernetError::Utf8(err) => PersistenceError::Utf8(err),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetData {
    pub memory: String,
    pub system_prompt: String,
    pub history: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetMetadata {
    pub created: f64,
    #[serde(default)]
    pub modified: f64,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<SetData>,
}

impl SetMetadata {
    fn new(encrypted: bool) -> Self {
        let now = current_timestamp();
        Self {
            created: now,
            modified: now,
            encrypted,
            data: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedSet {
    pub memory: String,
    pub system_prompt: String,
    pub history: Vec<(String, String)>,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Copy)]
pub enum EncryptionMode<'a> {
    Plaintext,
    Fernet(&'a [u8]),
}

struct NormalisedSets {
    sets: HashMap<String, SetMetadata>,
    needs_write: bool,
    folded_files: Vec<PathBuf>,
}

pub struct LegacySetsStore {
    sets_dir: PathBuf,
    default_system_prompt: String,
}

impl LegacySetsStore {
    pub fn new() -> Result<Self, PersistenceError> {
        let config = app_config();
        Self::with_data_dir(
            config.host_data_dir.clone(),
            config.default_system_prompt.clone(),
        )
    }

    /// Open persistence under an arbitrary data root (`{data_dir}/user_sets`).
    pub fn with_data_dir(
        data_dir: impl Into<PathBuf>,
        default_system_prompt: impl Into<String>,
    ) -> Result<Self, PersistenceError> {
        let sets_dir = data_dir.into().join("user_sets");
        fs::create_dir_all(&sets_dir)?;
        Ok(Self {
            sets_dir,
            default_system_prompt: default_system_prompt.into(),
        })
    }

    /// Path to the user's legacy `sets.json` (if any).
    pub fn sets_json_path(&self, username: &str) -> Result<PathBuf, PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        Ok(self.sets_dir.join(username).join("sets.json"))
    }

    pub fn normalise_username(username: &str) -> Result<String, PersistenceError> {
        names::normalise_username(username)
            .map_err(|_| PersistenceError::InvalidUsername)
    }

    pub fn normalise_set_name(set_name: Option<&str>) -> Result<String, PersistenceError> {
        names::normalise_set_name(set_name).map_err(|_| PersistenceError::InvalidSetName)
    }

    pub fn normalise_custom_set_name(set_name: &str) -> Result<String, PersistenceError> {
        names::normalise_custom_set_name(set_name).map_err(|_| PersistenceError::InvalidSetName)
    }

    fn ensure_user_dir(&self, username: &str) -> Result<PathBuf, PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let dir = self.sets_dir.join(&username);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn sets_file(&self, username: &str) -> Result<PathBuf, PersistenceError> {
        let user_dir = self.ensure_user_dir(username)?;
        Ok(user_dir.join("sets.json"))
    }

    /// Read path for the write APIs: persists the normalised view and removes
    /// split files that were folded into it.
    fn read_sets(
        &self,
        username: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<HashMap<String, SetMetadata>, PersistenceError> {
        let normalised = self.normalised_sets(username, encryption)?;
        if normalised.needs_write {
            self.write_sets(username, &normalised.sets, encryption)?;
            for file in normalised.folded_files {
                let _ = fs::remove_file(file);
            }
        }
        Ok(normalised.sets)
    }

    /// Compute the normalised view (split files folded in, default set added)
    /// without touching the legacy files. Migration reads through this so the
    /// source stays intact until the redb import has committed.
    fn normalised_sets(
        &self,
        username: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<NormalisedSets, PersistenceError> {
        let path = self.sets_file(username)?;
        let bytes = if path.exists() { fs::read(&path)? } else { Vec::new() };
        if bytes.is_empty() {
            let mut map = HashMap::new();
            map.insert(DEFAULT_SET_NAME.to_string(), SetMetadata::new(false));
            return Ok(NormalisedSets {
                sets: map,
                needs_write: true,
                folded_files: Vec::new(),
            });
        }

        let mut is_plaintext = false;
        let contents = match encryption.as_ref() {
            Some(mode @ EncryptionMode::Fernet(_)) => match self.decrypt(&bytes, *mode) {
                Ok(decrypted) => decrypted,
                Err(PersistenceError::DecryptionFailed) => {
                    let lossy = String::from_utf8_lossy(&bytes);
                    if serde_json::from_str::<HashMap<String, SetMetadata>>(&lossy).is_ok() {
                        is_plaintext = true;
                        lossy.into_owned()
                    } else {
                        return Err(PersistenceError::DecryptionFailed);
                    }
                }
                Err(err) => return Err(err),
            },
            _ => {
                is_plaintext = true;
                String::from_utf8_lossy(&bytes).into_owned()
            }
        };

        let raw: HashMap<String, SetMetadata> = serde_json::from_str(&contents)?;
        let mut sanitised = HashMap::new();
        let mut needs_migration = is_plaintext && encryption.is_some();
        let mut migrated_files = Vec::new();

        for (name, mut meta) in raw.into_iter() {
            if let Ok(valid) = LegacySetsStore::normalise_set_name(Some(&name)) {
                if meta.data.is_none() {
                    match self.migrate_set_data(username, &valid, encryption.as_ref()) {
                        Ok((data, files)) => {
                            meta.data = Some(data);
                            migrated_files.extend(files);
                            needs_migration = true;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "legacy split set files unreadable");
                        }
                    }
                }
                sanitised.insert(valid, meta);
            }
        }

        if !sanitised.contains_key(DEFAULT_SET_NAME) {
            sanitised.insert(DEFAULT_SET_NAME.to_string(), SetMetadata::new(false));
            needs_migration = true;
        }

        Ok(NormalisedSets {
            sets: sanitised,
            needs_write: needs_migration,
            folded_files: migrated_files,
        })
    }

    fn migrate_set_data(
        &self,
        username: &str,
        set_name: &str,
        encryption: Option<&EncryptionMode<'_>>,
    ) -> Result<(SetData, Vec<PathBuf>), PersistenceError> {
        let mut migrated_files = Vec::new();

        let memory_path = self.file_path(username, set_name, "_memory.txt")?;
        let prompt_path = self.file_path(username, set_name, "_prompt.txt")?;
        let history_path = self.file_path(username, set_name, "_history.json")?;

        let sets = self.read_sets_internal(username)?;
        let metadata = sets.get(set_name);
        let encrypted = metadata.map(|meta| meta.encrypted).unwrap_or(false);

        let file_encryption = if encrypted {
            encryption
                .copied()
                .ok_or(PersistenceError::MissingEncryptionKey)?
        } else {
            EncryptionMode::Plaintext
        };

        let memory = if memory_path.exists() {
            let bytes = fs::read(&memory_path)?;
            migrated_files.push(memory_path);
            self.decrypt(&bytes, file_encryption)?
        } else {
            String::new()
        };

        let prompt = if prompt_path.exists() {
            let bytes = fs::read(&prompt_path)?;
            migrated_files.push(prompt_path);
            self.decrypt(&bytes, file_encryption)?
        } else {
            self.default_system_prompt.clone()
        };

        let history = if history_path.exists() {
            let bytes = fs::read(&history_path)?;
            migrated_files.push(history_path);
            let decrypted = self.decrypt(&bytes, file_encryption)?;
            LegacySetsStore::parse_history(&decrypted)?
        } else {
            Vec::new()
        };

        Ok((
            SetData {
                memory,
                system_prompt: prompt,
                history,
            },
            migrated_files,
        ))
    }

    fn read_sets_internal(
        &self,
        username: &str,
    ) -> Result<HashMap<String, SetMetadata>, PersistenceError> {
        let path = self.sets_file(username)?;
        if !path.exists() {
            return Ok(HashMap::new());
        }
        let bytes = fs::read(&path)?;
        if bytes.is_empty() {
            return Ok(HashMap::new());
        }
        // This is only used for metadata check during migration, so we try to parse it as JSON.
        // If it's encrypted, it will fail, but that's okay because we only migrate if it's plaintext.
        let contents = String::from_utf8_lossy(&bytes);
        Ok(serde_json::from_str(&contents).unwrap_or_default())
    }

    fn write_sets(
        &self,
        username: &str,
        sets: &HashMap<String, SetMetadata>,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<(), PersistenceError> {
        let path = self.sets_file(username)?;
        let data = serde_json::to_string_pretty(sets)?;
        let payload = match encryption {
            Some(mode) => self.encrypt(&data, mode)?,
            None => data.into_bytes(),
        };
        fs::write(path, payload)?;
        Ok(())
    }

    fn file_path(
        &self,
        username: &str,
        set_name: &str,
        suffix: &str,
    ) -> Result<PathBuf, PersistenceError> {
        let dir = self.ensure_user_dir(username)?;
        Ok(dir.join(format!("{}{}", set_name, suffix)))
    }

    fn encrypt(
        &self,
        content: &str,
        encryption: EncryptionMode<'_>,
    ) -> Result<Vec<u8>, PersistenceError> {
        LegacySetsStore::encrypt_bytes(content.as_bytes(), encryption)
    }

    pub fn encrypt_bytes(
        content: &[u8],
        encryption: EncryptionMode<'_>,
    ) -> Result<Vec<u8>, PersistenceError> {
        match encryption {
            EncryptionMode::Plaintext => Ok(content.to_vec()),
            EncryptionMode::Fernet(key) => {
                fernet_crypto::encrypt_bytes(content, key).map_err(map_fernet)
            }
        }
    }

    fn decrypt(
        &self,
        content: &[u8],
        encryption: EncryptionMode<'_>,
    ) -> Result<String, PersistenceError> {
        let bytes = LegacySetsStore::decrypt_bytes(content, encryption)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub fn decrypt_bytes(
        content: &[u8],
        encryption: EncryptionMode<'_>,
    ) -> Result<Vec<u8>, PersistenceError> {
        match encryption {
            EncryptionMode::Plaintext => Ok(content.to_vec()),
            EncryptionMode::Fernet(key) => {
                fernet_crypto::decrypt_bytes(content, key).map_err(map_fernet)
            }
        }
    }

    pub fn list_sets(
        &self,
        username: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<HashMap<String, SetMetadata>, PersistenceError> {
        let mut sets = self.normalised_sets(username, encryption)?.sets;
        // Strip data before returning metadata
        for meta in sets.values_mut() {
            meta.data = None;
        }
        Ok(sets)
    }

    pub fn create_set(
        &self,
        username: &str,
        set_name: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<(), PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let set_name = LegacySetsStore::normalise_custom_set_name(set_name)?;

        let mut sets = self.read_sets(&username, encryption)?;
        if sets.contains_key(&set_name) {
            return Err(PersistenceError::InvalidSetName);
        }
        let encrypted_flag = encryption.map(|e| matches!(e, EncryptionMode::Fernet(_))).unwrap_or(false);
        sets.insert(set_name.clone(), SetMetadata::new(encrypted_flag));
        self.write_sets(&username, &sets, encryption)
    }

    pub fn delete_set(
        &self,
        username: &str,
        set_name: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<(), PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let set_name = LegacySetsStore::normalise_set_name(Some(set_name))?;
        if set_name == DEFAULT_SET_NAME {
            return Err(PersistenceError::InvalidSetName);
        }

        let mut sets = self.read_sets(&username, encryption)?;
        if sets.remove(&set_name).is_none() {
            return Err(PersistenceError::InvalidSetName);
        }
        self.write_sets(&username, &sets, encryption)
    }

    pub fn rename_set(
        &self,
        username: &str,
        old_name: &str,
        new_name: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<(), PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let old_name = LegacySetsStore::normalise_set_name(Some(old_name))?;
        let new_name = LegacySetsStore::normalise_custom_set_name(new_name)?;

        if old_name == DEFAULT_SET_NAME {
            return Err(PersistenceError::InvalidSetName);
        }

        let mut sets = self.read_sets(&username, encryption)?;
        if !sets.contains_key(&old_name) || sets.contains_key(&new_name) {
            return Err(PersistenceError::InvalidSetName);
        }

        let mut metadata = sets.remove(&old_name).unwrap();
        metadata.modified = current_timestamp();
        sets.insert(new_name.clone(), metadata);
        self.write_sets(&username, &sets, encryption)
    }

    pub fn store_memory(
        &self,
        username: &str,
        set_name: &str,
        memory: &str,
        encryption: EncryptionMode<'_>,
    ) -> Result<(), PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let set_name = LegacySetsStore::normalise_set_name(Some(set_name))?;
        let encrypted_flag = matches!(encryption, EncryptionMode::Fernet(_));

        let mut sets = self.read_sets(&username, Some(encryption))?;
        let mut metadata = sets.get(&set_name).cloned().unwrap_or_else(|| SetMetadata::new(encrypted_flag));
        let mut data = metadata.data.unwrap_or_else(|| SetData {
            memory: String::new(),
            system_prompt: self.default_system_prompt.clone(),
            history: Vec::new(),
        });
        data.memory = memory.to_string();
        metadata.data = Some(data);
        metadata.encrypted = encrypted_flag;
        metadata.modified = current_timestamp();
        
        sets.insert(set_name, metadata);
        self.write_sets(&username, &sets, Some(encryption))
    }

    pub fn store_system_prompt(
        &self,
        username: &str,
        set_name: &str,
        prompt: &str,
        encryption: EncryptionMode<'_>,
    ) -> Result<(), PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let set_name = LegacySetsStore::normalise_set_name(Some(set_name))?;
        let encrypted_flag = matches!(encryption, EncryptionMode::Fernet(_));

        let mut sets = self.read_sets(&username, Some(encryption))?;
        let mut metadata = sets.get(&set_name).cloned().unwrap_or_else(|| SetMetadata::new(encrypted_flag));
        let mut data = metadata.data.unwrap_or_else(|| SetData {
            memory: String::new(),
            system_prompt: self.default_system_prompt.clone(),
            history: Vec::new(),
        });
        data.system_prompt = prompt.to_string();
        metadata.data = Some(data);
        metadata.encrypted = encrypted_flag;
        metadata.modified = current_timestamp();
        
        sets.insert(set_name, metadata);
        self.write_sets(&username, &sets, Some(encryption))
    }

    pub fn store_history(
        &self,
        username: &str,
        set_name: &str,
        history: &[(String, String)],
        encryption: EncryptionMode<'_>,
    ) -> Result<(), PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let set_name = LegacySetsStore::normalise_set_name(Some(set_name))?;
        let encrypted_flag = matches!(encryption, EncryptionMode::Fernet(_));

        let mut sets = self.read_sets(&username, Some(encryption))?;
        let mut metadata = sets.get(&set_name).cloned().unwrap_or_else(|| SetMetadata::new(encrypted_flag));
        let mut data = metadata.data.unwrap_or_else(|| SetData {
            memory: String::new(),
            system_prompt: self.default_system_prompt.clone(),
            history: Vec::new(),
        });
        data.history = history.to_vec();
        metadata.data = Some(data);
        metadata.encrypted = encrypted_flag;
        metadata.modified = current_timestamp();
        
        sets.insert(set_name, metadata);
        self.write_sets(&username, &sets, Some(encryption))
    }

    pub fn load_set(
        &self,
        username: &str,
        set_name: &str,
        encryption: Option<EncryptionMode<'_>>,
    ) -> Result<LoadedSet, PersistenceError> {
        let username = LegacySetsStore::normalise_username(username)?;
        let set_name = LegacySetsStore::normalise_set_name(Some(set_name))?;
        let sets = self.normalised_sets(&username, encryption)?.sets;
        let metadata = sets.get(&set_name).ok_or(PersistenceError::InvalidSetName)?;
        
        let encrypted = metadata.encrypted;
        let data = metadata.data.as_ref().cloned().unwrap_or_else(|| SetData {
            memory: String::new(),
            system_prompt: self.default_system_prompt.clone(),
            history: Vec::new(),
        });

        Ok(LoadedSet {
            memory: data.memory,
            system_prompt: data.system_prompt,
            history: data.history,
            encrypted,
        })
    }

    fn parse_history(raw: &str) -> Result<Vec<(String, String)>, PersistenceError> {
        let value: serde_json::Value = serde_json::from_str(raw)?;
        let mut pairs = Vec::new();
        if let Some(items) = value.as_array() {
            for item in items.iter() {
                if let Some(arr) = item.as_array() {
                    if arr.len() == 2 {
                        let user = arr[0].as_str().unwrap_or_default().to_string();
                        let assistant = arr[1].as_str().unwrap_or_default().to_string();
                        pairs.push((user, assistant));
                    }
                }
            }
        }
        Ok(pairs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enc_key::EncryptionKey;
    use std::collections::BTreeMap;
    use std::path::Path;

    fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn audit_stores_migration_reads_do_not_mutate_legacy_files() {
        let data = tempfile::tempdir().unwrap();
        let user = "splitreader";
        let user_dir = data.path().join("user_sets").join(user);
        fs::create_dir_all(&user_dir).unwrap();
        fs::write(
            user_dir.join("sets.json"),
            serde_json::to_vec(&serde_json::json!({
                "work": { "created": 1.0, "modified": 2.0, "encrypted": false }
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(user_dir.join("work_memory.txt"), b"mem-from-file").unwrap();
        fs::write(user_dir.join("work_prompt.txt"), b"prompt-from-file").unwrap();
        fs::write(
            user_dir.join("work_history.json"),
            serde_json::to_vec(&serde_json::json!([["u", "a"]])).unwrap(),
        )
        .unwrap();
        let before = snapshot(&user_dir);

        let key = EncryptionKey::from_header_value(&fernet::Fernet::generate_key()).unwrap();
        let mode = EncryptionMode::Fernet(key.as_bytes());
        let store = LegacySetsStore::with_data_dir(data.path(), "fallback").unwrap();
        let listed = store.list_sets(user, Some(mode)).unwrap();
        assert!(listed.contains_key("work"));
        assert!(listed.contains_key(DEFAULT_SET_NAME));
        let work = store.load_set(user, "work", Some(mode)).unwrap();
        assert_eq!(work.memory, "mem-from-file");
        assert_eq!(work.system_prompt, "prompt-from-file");
        assert_eq!(work.history, vec![("u".to_string(), "a".to_string())]);
        let default = store.load_set(user, DEFAULT_SET_NAME, Some(mode)).unwrap();
        assert_eq!(default.system_prompt, "fallback");

        assert_eq!(snapshot(&user_dir), before);
    }
}
