//! Per-user sealed GitHub connection credentials.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadCore, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::account_service::AccountService;
use crate::enc_key::EncryptionKey;
use crate::names::normalise_username;

const META: TableDefinition<'_, &str, u64> = TableDefinition::new("github_connection_schema");
const RECORDS: TableDefinition<'_, &[u8], &[u8]> = TableDefinition::new("github_connections");
const SCHEMA: u64 = 1;
const MAX_CACHE: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum GithubConnectionError {
    #[error("invalid connection input")]
    InvalidInput,
    #[error("encryption key missing or invalid")]
    InvalidKey,
    #[error("connection not found")]
    NotFound,
    #[error("connection version conflict")]
    Conflict { current_revision: u64 },
    #[error("connection limit reached")]
    LimitReached,
    #[error("connection data invalid or authentication failed")]
    Corrupt,
    #[error("unsupported connection schema")]
    UnsupportedSchema,
    #[error("connection storage unavailable")]
    Storage,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum GithubConnectionKind {
    App { installation_id: u64 },
    Token,
}

// Do not derive Debug for plaintext or credential-bearing inputs.
#[derive(Clone)]
pub struct GithubConnectionInput {
    pub name: String,
    pub account_login: String,
    pub kind: GithubConnectionKind,
    pub token: String,
}

impl Drop for GithubConnectionInput {
    fn drop(&mut self) {
        self.name.zeroize();
        self.account_login.zeroize();
        self.token.zeroize();
    }
}

#[derive(Default)]
pub struct GithubConnectionPatch {
    pub name: Option<String>,
    pub account_login: Option<String>,
    pub token: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct GithubConnectionRecord {
    pub id: Uuid,
    pub revision: u64,
    pub name: String,
    pub kind: String,
    pub account_login: String,
    pub installation_id: Option<u64>,
    pub has_token: bool,
}

pub enum GithubCredential {
    Installation(u64),
    Token(Zeroizing<String>),
}

impl std::fmt::Debug for GithubCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Installation(id) => formatter.debug_tuple("Installation").field(id).finish(),
            Self::Token(_) => formatter.write_str("Token([REDACTED])"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LastGithubCheck {
    pub checked_at: u64,
    pub status: String,
    pub login: Option<String>,
}

#[derive(Serialize, Deserialize, Zeroize)]
#[serde(deny_unknown_fields)]
struct SecretRecord {
    name: String,
    account_login: String,
    kind: String,
    installation_id: Option<u64>,
    token: String,
}

impl Drop for SecretRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct Owned {
    db: Database,
    accounts: AccountService,
    checks: Mutex<HashMap<(String, Uuid, u64), LastGithubCheck>>,
}

#[derive(Clone)]
pub struct GithubConnectionService(Arc<Owned>);

fn storage<E>(_: E) -> GithubConnectionError {
    GithubConnectionError::Storage
}

fn owner(username: &str) -> Result<String, GithubConnectionError> {
    normalise_username(username).map_err(|_| GithubConnectionError::InvalidInput)
}

fn aad(owner: &str, id: Uuid, revision: u64) -> Vec<u8> {
    let mut out = b"chatbot-github-connection-aad-v1\0".to_vec();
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
    hk.expand(b"chatbot-github-connection-payload-v1", &mut derived)
        .expect("valid key size");
    let cipher = Aes256Gcm::new_from_slice(&derived).expect("valid AES key size");
    derived.zeroize();
    cipher
}

fn seal(
    owner: &str,
    id: Uuid,
    revision: u64,
    secret: &SecretRecord,
    key: &EncryptionKey,
) -> Result<Vec<u8>, GithubConnectionError> {
    let mut plain = serde_json::to_vec(secret).map_err(storage)?;
    let nonce: Nonce<<Aes256Gcm as AeadCore>::NonceSize> = Nonce::generate();
    let result = cipher(key).encrypt(
        &nonce,
        Payload {
            msg: &plain,
            aad: &aad(owner, id, revision),
        },
    );
    plain.zeroize();
    let encrypted = result.map_err(|_| GithubConnectionError::Corrupt)?;
    let mut output = nonce.to_vec();
    output.extend_from_slice(&encrypted);
    Ok(output)
}

fn unseal(
    owner: &str,
    id: Uuid,
    revision: u64,
    blob: &[u8],
    key: &EncryptionKey,
) -> Result<SecretRecord, GithubConnectionError> {
    if blob.len() < 28 {
        return Err(GithubConnectionError::Corrupt);
    }
    let nonce: [u8; 12] = blob[..12]
        .try_into()
        .map_err(|_| GithubConnectionError::Corrupt)?;
    let mut plain = cipher(key)
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &blob[12..],
                aad: &aad(owner, id, revision),
            },
        )
        .map_err(|_| GithubConnectionError::Corrupt)?;
    let secret = serde_json::from_slice(&plain).map_err(|_| GithubConnectionError::Corrupt);
    plain.zeroize();
    secret
}

// Plain value is owner length + owner + revision + ciphertext.
fn encode(owner: &str, revision: u64, blob: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(2 + owner.len() + 8 + blob.len());
    value.extend_from_slice(&(owner.len() as u16).to_le_bytes());
    value.extend_from_slice(owner.as_bytes());
    value.extend_from_slice(&revision.to_le_bytes());
    value.extend_from_slice(blob);
    value
}

fn decode(value: &[u8]) -> Result<(&str, u64, &[u8]), GithubConnectionError> {
    if value.len() < 2 {
        return Err(GithubConnectionError::Corrupt);
    }
    let len = u16::from_le_bytes([value[0], value[1]]) as usize;
    if value.len() < 2 + len + 8 + 28 {
        return Err(GithubConnectionError::Corrupt);
    }
    let owner =
        std::str::from_utf8(&value[2..2 + len]).map_err(|_| GithubConnectionError::Corrupt)?;
    let revision = u64::from_le_bytes(
        value[2 + len..2 + len + 8]
            .try_into()
            .map_err(|_| GithubConnectionError::Corrupt)?,
    );
    Ok((owner, revision, &value[2 + len + 8..]))
}

fn valid_name(value: &str) -> bool {
    (1..=128).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn valid_login(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 39
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
}

fn validate(secret: &SecretRecord) -> Result<(), GithubConnectionError> {
    if !valid_name(&secret.name) || !valid_login(&secret.account_login) {
        return Err(GithubConnectionError::InvalidInput);
    }
    match secret.kind.as_str() {
        "app" if secret.installation_id.is_some_and(|id| id > 0) && secret.token.is_empty() => {
            Ok(())
        }
        "token"
            if secret.installation_id.is_none()
                && !secret.token.is_empty()
                && secret.token.len() <= 4096
                && !secret
                    .token
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace()) =>
        {
            Ok(())
        }
        _ => Err(GithubConnectionError::InvalidInput),
    }
}

fn projection(id: Uuid, revision: u64, secret: &SecretRecord) -> GithubConnectionRecord {
    GithubConnectionRecord {
        id,
        revision,
        name: secret.name.clone(),
        kind: secret.kind.clone(),
        account_login: secret.account_login.clone(),
        installation_id: secret.installation_id,
        has_token: secret.kind == "token" && !secret.token.is_empty(),
    }
}

impl GithubConnectionService {
    /// `root` is HOST_DATA_DIR; the database is opened only once for all clones.
    pub fn open(
        root: impl AsRef<Path>,
        accounts: AccountService,
    ) -> Result<Self, GithubConnectionError> {
        let dir = root.as_ref().join("github_connections");
        std::fs::create_dir_all(&dir).map_err(storage)?;
        let db = Database::create(dir.join("redb")).map_err(storage)?;
        let tx = db.begin_write().map_err(storage)?;
        {
            let mut meta = tx.open_table(META).map_err(storage)?;
            let current = meta
                .get("schema")
                .map_err(storage)?
                .map(|value| value.value())
                .unwrap_or(0);
            if current > SCHEMA {
                return Err(GithubConnectionError::UnsupportedSchema);
            }
            if current == 0 {
                meta.insert("schema", SCHEMA).map_err(storage)?;
            }
            tx.open_table(RECORDS).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(Self(Arc::new(Owned {
            db,
            accounts,
            checks: Mutex::new(HashMap::new()),
        })))
    }

    fn verify(&self, user: &str, key: &EncryptionKey) -> Result<String, GithubConnectionError> {
        let owner = owner(user)?;
        let users = self.0.accounts.users().map_err(storage)?;
        if !users.has_key_verifier(&owner).map_err(storage)?
            || !users
                .verify_encryption_key(&owner, key.as_bytes())
                .map_err(storage)?
        {
            return Err(GithubConnectionError::InvalidKey);
        }
        Ok(owner)
    }

    pub fn create(
        &self,
        user: &str,
        key: &EncryptionKey,
        input: GithubConnectionInput,
    ) -> Result<GithubConnectionRecord, GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let mut input = input;
        let secret = SecretRecord {
            name: std::mem::take(&mut input.name),
            account_login: std::mem::take(&mut input.account_login),
            kind: match &input.kind {
                GithubConnectionKind::App { .. } => "app".into(),
                GithubConnectionKind::Token => "token".into(),
            },
            installation_id: match &input.kind {
                GithubConnectionKind::App { installation_id } => Some(*installation_id),
                GithubConnectionKind::Token => None,
            },
            token: std::mem::take(&mut input.token),
        };
        validate(&secret)?;
        let id = Uuid::new_v4();
        let revision = 1;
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
            if count >= 16 {
                return Err(GithubConnectionError::LimitReached);
            }
            table
                .insert(
                    id.as_bytes().as_slice(),
                    encode(&owner, revision, &blob).as_slice(),
                )
                .map_err(storage)?;
        }
        let record = projection(id, revision, &secret);
        tx.commit().map_err(storage)?;
        Ok(record)
    }

    pub fn list(
        &self,
        user: &str,
        key: &EncryptionKey,
    ) -> Result<Vec<GithubConnectionRecord>, GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_read().map_err(storage)?;
        let table = tx.open_table(RECORDS).map_err(storage)?;
        let mut results = Vec::new();
        for item in table.iter().map_err(storage)? {
            let (id_bytes, value) = item.map_err(storage)?;
            let (record_owner, revision, blob) = decode(value.value())?;
            if record_owner != owner {
                continue;
            }
            let id =
                Uuid::from_slice(id_bytes.value()).map_err(|_| GithubConnectionError::Corrupt)?;
            results.push(projection(
                id,
                revision,
                &unseal(&owner, id, revision, blob, key)?,
            ));
        }
        Ok(results)
    }

    pub fn credential(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
    ) -> Result<(GithubConnectionRecord, GithubCredential), GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_read().map_err(storage)?;
        let table = tx.open_table(RECORDS).map_err(storage)?;
        let value = table
            .get(id.as_bytes().as_slice())
            .map_err(storage)?
            .ok_or(GithubConnectionError::NotFound)?;
        let (record_owner, revision, blob) = decode(value.value())?;
        if record_owner != owner {
            return Err(GithubConnectionError::NotFound);
        }
        let secret = unseal(&owner, id, revision, blob, key)?;
        let record = projection(id, revision, &secret);
        let credential = match secret.kind.as_str() {
            "app" => GithubCredential::Installation(
                secret
                    .installation_id
                    .ok_or(GithubConnectionError::Corrupt)?,
            ),
            "token" => GithubCredential::Token(Zeroizing::new(secret.token.clone())),
            _ => return Err(GithubConnectionError::Corrupt),
        };
        Ok((record, credential))
    }

    pub fn update(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
        expected_revision: u64,
        patch: GithubConnectionPatch,
    ) -> Result<GithubConnectionRecord, GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_write().map_err(storage)?;
        let (result, invalidate) = {
            let mut table = tx.open_table(RECORDS).map_err(storage)?;
            let old = table
                .get(id.as_bytes().as_slice())
                .map_err(storage)?
                .ok_or(GithubConnectionError::NotFound)?;
            let (record_owner, revision, blob) = decode(old.value())?;
            if record_owner != owner {
                return Err(GithubConnectionError::NotFound);
            }
            if revision != expected_revision {
                return Err(GithubConnectionError::Conflict {
                    current_revision: revision,
                });
            }
            let mut secret = unseal(&owner, id, revision, blob, key)?;
            drop(old);
            if let Some(name) = patch.name {
                secret.name = name;
            }
            if let Some(account_login) = patch.account_login {
                secret.account_login = account_login;
            }
            let mut invalidate = false;
            if let Some(token) = patch.token {
                if secret.kind != "token" {
                    return Err(GithubConnectionError::InvalidInput);
                }
                invalidate |= token != secret.token;
                secret.token = token;
            }
            validate(&secret)?;
            let next = revision
                .checked_add(1)
                .ok_or(GithubConnectionError::Corrupt)?;
            let blob = seal(&owner, id, next, &secret, key)?;
            table
                .insert(
                    id.as_bytes().as_slice(),
                    encode(&owner, next, &blob).as_slice(),
                )
                .map_err(storage)?;
            (projection(id, next, &secret), invalidate)
        };
        tx.commit().map_err(storage)?;
        if invalidate {
            self.clear_check(&owner, id);
        }
        Ok(result)
    }

    pub fn delete(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
        expected_revision: u64,
    ) -> Result<(), GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let tx = self.0.db.begin_write().map_err(storage)?;
        {
            let mut table = tx.open_table(RECORDS).map_err(storage)?;
            let old = table
                .get(id.as_bytes().as_slice())
                .map_err(storage)?
                .ok_or(GithubConnectionError::NotFound)?;
            let (record_owner, revision, blob) = decode(old.value())?;
            if record_owner != owner {
                return Err(GithubConnectionError::NotFound);
            }
            if revision != expected_revision {
                return Err(GithubConnectionError::Conflict {
                    current_revision: revision,
                });
            }
            unseal(&owner, id, revision, blob, key)?;
            drop(old);
            table.remove(id.as_bytes().as_slice()).map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        self.clear_check(&owner, id);
        Ok(())
    }

    fn clear_check(&self, owner: &str, id: Uuid) {
        self.0
            .checks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|(user, connection_id, _), _| user != owner || *connection_id != id);
    }

    /// A caller must perform policy validation before checking; this observation grants no authorization.
    pub fn record_check(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
        expected_revision: u64,
        status: String,
        login: Option<String>,
    ) -> Result<LastGithubCheck, GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let (record, _) = self.credential(user, key, id)?;
        if record.revision != expected_revision {
            return Err(GithubConnectionError::Conflict {
                current_revision: record.revision,
            });
        }
        if status.len() > 64 || login.as_ref().is_some_and(|value| value.len() > 39) {
            return Err(GithubConnectionError::InvalidInput);
        }
        let observation = LastGithubCheck {
            checked_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(storage)?
                .as_secs(),
            status,
            login,
        };
        let mut cache = self
            .0
            .checks
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if cache.len() >= MAX_CACHE {
            cache.clear();
        }
        cache.insert((owner, id, expected_revision), observation.clone());
        Ok(observation)
    }

    pub fn last_check(
        &self,
        user: &str,
        key: &EncryptionKey,
        id: Uuid,
    ) -> Result<Option<LastGithubCheck>, GithubConnectionError> {
        let owner = self.verify(user, key)?;
        let (record, _) = self.credential(user, key, id)?;
        Ok(self
            .0
            .checks
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&(owner, id, record.revision))
            .cloned())
    }
}
