use std::{
    collections::HashMap,
    env, fmt,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bcrypt::verify;
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{config, fernet_crypto::constant_time_eq};

pub const DEFAULT_TIER: &str = "free";
/// Monotonic suffix so concurrent saves never share a temp file.
static SAVE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static USERS_FILE_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const PBKDF2_ITERATIONS: u32 = 100_000;
const KEY_VERIFIER_LABEL: &[u8] = b"chatbot-enc-key-v1";
const DECOY_SALT_LABEL: &[u8] = b"chatbot-client-salt-decoy-v1\0";

#[derive(Serialize, Deserialize)]
struct KeyVerifierRecord {
    verifier: Vec<u8>,
}

pub fn normalise_username(input: &str) -> Result<String, String> {
    crate::names::normalise_username(input).map_err(|err| err.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
struct UserRecord {
    password: String,
    #[serde(default = "default_tier")]
    tier: String,
    #[serde(default)]
    last_set: Option<String>,
    #[serde(default)]
    last_model: Option<String>,
    #[serde(default = "default_render_markdown")]
    render_markdown: bool,
    #[serde(default = "default_autoplay_tts")]
    autoplay_tts: bool,
    #[serde(default = "default_web_search")]
    web_search: bool,
    #[serde(default = "default_voice_mode")]
    voice_mode: bool,
}

fn default_autoplay_tts() -> bool {
    false
}

fn default_web_search() -> bool {
    false
}

fn default_voice_mode() -> bool {
    false
}

fn default_render_markdown() -> bool {
    true
}

fn default_tier() -> String {
    DEFAULT_TIER.to_string()
}

pub struct UserStore {
    base_dir: PathBuf,
    users_file: PathBuf,
    salts_dir: PathBuf,
    key_verifiers_dir: PathBuf,
    verifier_secret: Option<Arc<str>>,
}

pub enum CreateOutcome {
    Created,
    AlreadyExists,
}

#[derive(Debug)]
pub enum UserStoreError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Crypto(String),
}

impl fmt::Display for UserStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UserStoreError::Io(err) => write!(f, "io error: {err}"),
            UserStoreError::Json(err) => write!(f, "json error: {err}"),
            UserStoreError::Crypto(msg) => write!(f, "crypto error: {msg}"),
        }
    }
}

impl std::error::Error for UserStoreError {}

impl From<std::io::Error> for UserStoreError {
    fn from(err: std::io::Error) -> Self {
        UserStoreError::Io(err)
    }
}

impl From<serde_json::Error> for UserStoreError {
    fn from(err: serde_json::Error) -> Self {
        UserStoreError::Json(err)
    }
}

/// Whether `root` holds any account or enrolled key verifier. Creates nothing.
pub(crate) fn has_accounts(root: &Path) -> Result<bool, UserStoreError> {
    match fs::read(root.join("users.json")) {
        Ok(raw) => {
            if !serde_json::from_slice::<serde_json::Map<String, Value>>(&raw)?.is_empty() {
                return Ok(true);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    match fs::read_dir(root.join("key_verifiers")) {
        Ok(mut entries) => Ok(entries.next().transpose()?.is_some()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

impl UserStore {
    pub fn new() -> Result<Self, UserStoreError> {
        let base = env::var("HOST_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("./data"));
        Self::open(&base)
    }

    /// Open (creating) the account file store rooted at `root`.
    ///
    /// Explicit input ownership for composed application services: each
    /// service passes its own root instead of sharing `HOST_DATA_DIR`.
    /// Creates the same paths/defaults as [`UserStore::new`] and performs
    /// no environment reads.
    pub fn open(root: &Path) -> Result<Self, UserStoreError> {
        let base = root.to_path_buf();
        if !base.exists() {
            fs::create_dir_all(&base)?;
        }

        let users_file = base.join("users.json");
        ensure_users_file(&users_file)?;

        let salts_dir = base.join("salts");
        if !salts_dir.exists() {
            fs::create_dir_all(&salts_dir)?;
        }

        let key_verifiers_dir = base.join("key_verifiers");
        if !key_verifiers_dir.exists() {
            fs::create_dir_all(&key_verifiers_dir)?;
        }

        Ok(Self {
            base_dir: base,
            users_file,
            salts_dir,
            key_verifiers_dir,
            verifier_secret: None,
        })
    }

    /// Open (creating) the account file store rooted at `root` with an
    /// explicit HMAC verifier secret.
    ///
    /// Same layout/creation as [`UserStore::open`] with no environment reads.
    /// The ordinary [`UserStore::ensure_key_verifier`] and
    /// [`UserStore::verify_encryption_key`] on this handle use the explicit
    /// secret; the `*_with_secret` variants remain for one-off overrides.
    pub fn open_with_secret(root: &Path, secret: impl Into<Arc<str>>) -> Result<Self, UserStoreError> {
        let mut store = Self::open(root)?;
        store.verifier_secret = Some(secret.into());
        Ok(store)
    }

    fn users_file_lock(&self) -> Arc<Mutex<()>> {
        let path = fs::canonicalize(&self.users_file).unwrap_or_else(|_| self.users_file.clone());
        let locks = USERS_FILE_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
        let mut locks = locks.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(locks.entry(path).or_insert_with(|| Arc::new(Mutex::new(()))))
    }

    pub fn create_user(
        &mut self,
        username: &str,
        hashed_password: &str,
    ) -> Result<CreateOutcome, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let file_lock = self.users_file_lock();
        let _guard = file_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut users = self.load_users_for_write()?;
        if users.contains_key(&normalised) {
            return Ok(CreateOutcome::AlreadyExists);
        }

        users.insert(
            normalised,
            UserRecord {
                password: hashed_password.to_string(),
                tier: DEFAULT_TIER.to_string(),
                last_set: None,
                last_model: None,
                render_markdown: true,
                autoplay_tts: false,
                web_search: false,
                voice_mode: false,
            },
        );

        self.save_users(&users)?;
        Ok(CreateOutcome::Created)
    }

    pub fn user_exists(&self, username: &str) -> Result<bool, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        Ok(self.load_users()?.contains_key(&normalised))
    }

    pub fn validate_user(&self, username: &str, password: &str) -> Result<bool, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let users = self.load_users()?;
        if let Some(record) = users.get(&normalised) {
            verify(password, &record.password)
                .map_err(|err| UserStoreError::Crypto(err.to_string()))
        } else {
            let _ = verify(password, decoy_password_hash());
            Ok(false)
        }
    }

    pub fn derive_encryption_key(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Vec<u8>, UserStoreError> {
        if password.is_empty() {
            return Err(UserStoreError::Crypto("Password required".into()));
        }

        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let salt = self.get_or_create_salt(&normalised)?;

        let mut derived = Zeroizing::new(<[u8; KEY_LEN]>::default());
        pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, PBKDF2_ITERATIONS, &mut derived[..]);
        let encoded = Zeroizing::new(STANDARD.encode(&*derived).into_bytes());
        Ok(encoded.to_vec())
    }

    fn key_verifier_path(&self, normalised_username: &str) -> PathBuf {
        self.key_verifiers_dir
            .join(format!("{normalised_username}_kv.json"))
    }

    fn legacy_key_verifier_path(&self, normalised_username: &str) -> PathBuf {
        self.key_verifiers_dir
            .join(format!("{normalised_username}_kv"))
    }

    fn compute_key_verifier_with_secret(key: &[u8], secret: &[u8]) -> [u8; 32] {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac =
            HmacSha256::new_from_slice(secret).expect("HMAC accepts arbitrary key lengths");
        mac.update(KEY_VERIFIER_LABEL);
        mac.update(key);
        mac.finalize().into_bytes().into()
    }

    fn load_key_verifier_record(
        &self,
        normalised_username: &str,
    ) -> Result<Option<KeyVerifierRecord>, UserStoreError> {
        let path = self.key_verifier_path(normalised_username);
        if path.exists() {
            return read_key_verifier_record(&path).map(Some);
        }

        let legacy = self.legacy_key_verifier_path(normalised_username);
        if !legacy.exists() {
            return Ok(None);
        }
        migrate_legacy_key_verifier(&path, &legacy).map(Some)
    }

    pub fn ensure_key_verifier(&self, username: &str, key: &[u8]) -> Result<(), UserStoreError> {
        // Invalid names report `Crypto` without initializing the global config.
        // An explicitly configured store uses its secret with the same
        // validation precedence; otherwise the global secret resolves lazily.
        if let Some(secret) = self.verifier_secret.clone() {
            return self.ensure_key_verifier_with_secret(username, key, secret.as_bytes());
        }
        normalise_username(username).map_err(UserStoreError::Crypto)?;
        let secret = config::app_config().secret_key.clone();
        self.ensure_key_verifier_with_secret(username, key, secret.as_bytes())
    }

    /// Enroll or check the key verifier using an explicitly provided HMAC
    /// secret. Independently configured application services pass their own
    /// secret so verifier roots stay isolated. Performs no config reads and
    /// shares the on-disk format with [`UserStore::ensure_key_verifier`].
    pub fn ensure_key_verifier_with_secret(
        &self,
        username: &str,
        key: &[u8],
        secret: &[u8],
    ) -> Result<(), UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let expected = Self::compute_key_verifier_with_secret(key, secret);

        if let Some(record) = self.load_key_verifier_record(&normalised)? {
            if !constant_time_eq(&record.verifier, &expected) {
                return Err(UserStoreError::Crypto("Encryption key mismatch".into()));
            }
            return Ok(());
        }

        let record = KeyVerifierRecord { verifier: expected.to_vec() };
        let path = self.key_verifier_path(&normalised);
        if !publish_once(&path, serde_json::to_string(&record)?.as_bytes())? {
            let enrolled = self.load_key_verifier_record(&normalised)?
                .ok_or_else(|| UserStoreError::Crypto("Missing key verifier".into()))?;
            if !constant_time_eq(&enrolled.verifier, &expected) {
                return Err(UserStoreError::Crypto("Encryption key mismatch".into()));
            }
        }
        Ok(())
    }

    pub fn verify_encryption_key(&self, username: &str, key: &[u8]) -> Result<bool, UserStoreError> {
        // Invalid names report `Crypto` and missing verifiers report `false`,
        // both without initializing the global config. The loaded record is
        // compared directly so the verifier is read exactly once. An
        // explicitly configured store compares against its secret with the
        // same validation/record-read precedence.
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let Some(record) = self.load_key_verifier_record(&normalised)? else {
            return Ok(false);
        };
        if let Some(secret) = self.verifier_secret.clone() {
            return Ok(constant_time_eq(
                &record.verifier,
                &Self::compute_key_verifier_with_secret(key, secret.as_bytes()),
            ));
        }
        let secret = config::app_config().secret_key.clone();
        Ok(constant_time_eq(
            &record.verifier,
            &Self::compute_key_verifier_with_secret(key, secret.as_bytes()),
        ))
    }

    /// Check the key verifier against an explicitly provided HMAC secret.
    /// Performs no config reads; returns `false` when no verifier is
    /// enrolled, matching [`UserStore::verify_encryption_key`].
    pub fn verify_encryption_key_with_secret(
        &self,
        username: &str,
        key: &[u8],
        secret: &[u8],
    ) -> Result<bool, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let Some(record) = self.load_key_verifier_record(&normalised)? else {
            return Ok(false);
        };
        Ok(constant_time_eq(
            &record.verifier,
            &Self::compute_key_verifier_with_secret(key, secret),
        ))
    }

    pub fn has_key_verifier(&self, username: &str) -> Result<bool, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        Ok(self.load_key_verifier_record(&normalised)?.is_some())
    }

    pub fn get_client_salt(&self, username: &str) -> Result<String, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let users = self.load_users()?;

        if !users.contains_key(&normalised) {
            // Stable per-name decoy so repeated lookups cannot tell unknown
            // users from real ones. Nothing is written for unknown names.
            let secret = match self.verifier_secret.clone() {
                Some(secret) => secret.to_string(),
                None => config::app_config().secret_key.clone(),
            };
            let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes())
                .expect("HMAC accepts arbitrary key lengths");
            mac.update(DECOY_SALT_LABEL);
            mac.update(normalised.as_bytes());
            let digest = mac.finalize().into_bytes();
            return Ok(STANDARD.encode(&digest[..SALT_LEN]));
        }

        let salt = self.get_or_create_salt(&normalised)?;
        Ok(STANDARD.encode(salt))
    }

    fn get_or_create_salt(&self, normalised_username: &str) -> Result<[u8; SALT_LEN], UserStoreError> {
        let salt_path = self.salts_dir.join(format!("{normalised_username}_salt"));
        let mut salt = <[u8; SALT_LEN]>::default();
        if !salt_path.exists() {
            rand::rng().fill_bytes(&mut salt);
            if publish_once(&salt_path, &salt)? {
                return Ok(salt);
            }
        }
        let mut file = File::open(&salt_path)?;
        file.read_exact(&mut salt)?;
        Ok(salt)
    }

    pub fn user_tier(&self, username: &str) -> Result<String, UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let users = self.load_users()?;
        Ok(users
            .get(&normalised)
            .map(|record| record.tier.clone())
            .unwrap_or_else(|| DEFAULT_TIER.to_string()))
    }

    pub fn update_user_preferences(
        &mut self,
        username: &str,
        last_set: Option<String>,
        last_model: Option<String>,
        render_markdown: Option<bool>,
        autoplay_tts: Option<bool>,
        web_search: Option<bool>,
        voice_mode: Option<bool>,
    ) -> Result<(), UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let file_lock = self.users_file_lock();
        let _guard = file_lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut users = self.load_users_for_write()?;

        if let Some(record) = users.get_mut(&normalised) {
            if let Some(set) = last_set {
                record.last_set = Some(set);
            }
            if let Some(model) = last_model {
                record.last_model = Some(model);
            }
            if let Some(render) = render_markdown {
                record.render_markdown = render;
            }
            if let Some(autoplay) = autoplay_tts {
                record.autoplay_tts = autoplay;
            }
            if let Some(web_search) = web_search {
                record.web_search = web_search;
            }
            if let Some(voice_mode) = voice_mode {
                record.voice_mode = voice_mode;
            }
        } else {
            return Err(UserStoreError::Crypto("User not found".into()));
        }

        self.save_users(&users)?;
        Ok(())
    }

    pub fn user_preferences(
        &self,
        username: &str,
    ) -> Result<(Option<String>, Option<String>, bool, bool, bool, bool), UserStoreError> {
        let normalised = normalise_username(username).map_err(UserStoreError::Crypto)?;
        let users = self.load_users()?;

        if let Some(record) = users.get(&normalised) {
            Ok((
                record.last_set.clone(),
                record.last_model.clone(),
                record.render_markdown,
                record.autoplay_tts,
                record.web_search,
                record.voice_mode,
            ))
        } else {
            Ok((None, None, true, false, false, false))
        }
    }

    pub fn data_dir(&self) -> &PathBuf {
        &self.base_dir
    }

    fn load_users(&self) -> Result<HashMap<String, UserRecord>, UserStoreError> {
        Ok(self.read_users_file()?.0)
    }

    /// Load for a read-modify-save. Saving a map that is missing unreadable
    /// entries would delete those accounts, so refuse instead.
    fn load_users_for_write(&self) -> Result<HashMap<String, UserRecord>, UserStoreError> {
        let (users, complete) = self.read_users_file()?;
        if !complete {
            return Err(UserStoreError::Json(serde::de::Error::custom(
                "users.json has unreadable entries; refusing to rewrite it",
            )));
        }
        Ok(users)
    }

    /// Returns the records that parse and whether every entry did.
    fn read_users_file(&self) -> Result<(HashMap<String, UserRecord>, bool), UserStoreError> {
        let mut file = File::open(&self.users_file)?;
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        if contents.trim().is_empty() {
            return Ok((HashMap::new(), true));
        }

        let raw: Value = serde_json::from_str(&contents)?;
        let Value::Object(map) = raw else {
            tracing::error!("users.json is not a JSON object");
            return Ok((HashMap::new(), false));
        };
        let mut users = HashMap::with_capacity(map.len());
        let mut complete = true;
        for (key, value) in map {
            match serde_json::from_value::<UserRecord>(value) {
                Ok(record) => {
                    users.insert(key, record);
                }
                Err(_) => {
                    tracing::error!(username = %key, "unreadable users.json record");
                    complete = false;
                }
            }
        }
        Ok((users, complete))
    }

    fn save_users(&self, users: &HashMap<String, UserRecord>) -> Result<(), UserStoreError> {
        let json = serde_json::to_string_pretty(users)?;
        // Write to a unique temp file on the same filesystem, fsync it, then
        // atomically rename over users.json. Readers only ever observe the
        // old or the new complete document — never a torn file. Every server
        // handler constructs its own UserStore per request with no mutual
        // exclusion, so the temp name must be unique per save: concurrent
        // writers sharing one temp path (or truncating users.json in place)
        // produced the "trailing characters" corruption seen in the field.
        let tmp_path = self.users_file.with_extension(format!(
            "json.tmp.{}-{}",
            std::process::id(),
            SAVE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> Result<(), UserStoreError> {
            {
                let mut file = File::create(&tmp_path)?;
                file.write_all(json.as_bytes())?;
                file.sync_all()?;
            }
            fs::rename(&tmp_path, &self.users_file)?;
            // Best-effort directory fsync so the rename itself survives a crash.
            if let Some(parent) = self.users_file.parent() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
    }
}

fn migrate_legacy_key_verifier(path: &Path, legacy: &Path) -> Result<KeyVerifierRecord, UserStoreError> {
    let mut stored = <[u8; 32]>::default();
    let mut file = File::open(legacy)?;
    file.read_exact(&mut stored)?;
    let record = KeyVerifierRecord {
        verifier: stored.to_vec(),
    };
    let record = if publish_once(path, serde_json::to_string(&record)?.as_bytes())? {
        record
    } else {
        read_key_verifier_record(path)?
    };
    let _ = fs::remove_file(legacy);
    Ok(record)
}

fn read_key_verifier_record(path: &Path) -> Result<KeyVerifierRecord, UserStoreError> {
    let contents = fs::read_to_string(path)?;
    serde_json::from_str(&contents)
        .map_err(|e| UserStoreError::Crypto(format!("corrupt key verifier: {e}")))
}

// Fixed bcrypt hash at the signup cost, verified for unknown users so their
// login takes as long as a real one.
fn decoy_password_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| {
        bcrypt::hash("chatbot-unknown-user-decoy", bcrypt::DEFAULT_COST).unwrap_or_default()
    })
}

// Publish a complete file without replacing a concurrently enrolled value.
// The temp file and destination share a directory/filesystem for atomic hard-link creation.
fn publish_once(path: &Path, contents: &[u8]) -> Result<bool, UserStoreError> {
    publish_once_with(path, contents, &mut fs::OpenOptions::new())
}

/// Publish like [`publish_once`], readable and writable by the owner only.
pub(crate) fn publish_private_once(path: &Path, contents: &[u8]) -> Result<bool, UserStoreError> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    publish_once_with(path, contents, &mut options)
}

fn publish_once_with(
    path: &Path,
    contents: &[u8],
    options: &mut fs::OpenOptions,
) -> Result<bool, UserStoreError> {
    let temp = path.with_extension(format!(
        "tmp.{}-{}",
        std::process::id(),
        SAVE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| -> Result<bool, UserStoreError> {
        let mut file = options.write(true).create_new(true).open(&temp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        match fs::hard_link(&temp, path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err.into()),
        }
    })();
    let _ = fs::remove_file(&temp);
    result
}

fn ensure_users_file(path: &Path) -> Result<(), UserStoreError> {
    ensure_users_file_with(path, || {})
}

fn ensure_users_file_with(
    path: &Path,
    after_missing_check: impl FnOnce(),
) -> Result<(), UserStoreError> {
    if path.exists() {
        return Ok(());
    }

    // Publishing the empty store through the same non-replacing atomic path
    // used for salts/verifiers means a delayed opener cannot truncate a
    // users.json that another opener has already populated. The callback
    // makes the check/publish interleaving deterministic in the regression;
    // production has no work between the operations.
    after_missing_check();
    publish_once(path, b"{}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_first_open_initialization_does_not_replace_a_signup() {
        let root = tempfile::tempdir().expect("tempdir");
        let users_path = root.path().join("users.json");
        ensure_users_file_with(&users_path, || {
            // Model another opener completing signup after this opener's
            // absence check but before its initialization write.
            let mut writer = UserStore::open(root.path()).expect("open concurrent writer");
            writer
                .create_user("alice", "existing-password-hash")
                .expect("concurrent signup commit");
        })
        .expect("finish delayed initialization");

        let reopened = UserStore::open(root.path()).expect("reopen account store");
        assert!(reopened
            .load_users()
            .expect("load users")
            .contains_key("alice"));
    }

    #[test]
    fn audit_followup_user_exists_reports_normalised_usernames() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = UserStore::open(root.path()).expect("open store");
        assert!(!store.user_exists("alice").expect("lookup before signup"));
        store
            .create_user("alice", "existing-password-hash")
            .expect("create alice");
        assert!(store.user_exists("alice").expect("lookup alice"));
        assert!(store.user_exists("  alice ").expect("lookup trimmed alice"));
        assert!(!store.user_exists("bob").expect("lookup bob"));
        assert!(matches!(
            store
                .create_user(" alice", "other-hash")
                .expect("duplicate signup"),
            CreateOutcome::AlreadyExists
        ));
    }

    #[test]
    fn audit_stores_malformed_user_record_keeps_reads_and_blocks_rewrite() {
        let root = tempfile::tempdir().expect("tempdir");
        let users_path = root.path().join("users.json");
        let alice_hash = bcrypt::hash("alice-pw", 4).expect("hash");
        let original = serde_json::to_vec(&serde_json::json!({
            "alice": { "password": alice_hash },
            "bob": { "tier": "free" },
        }))
        .expect("encode users.json");
        fs::write(&users_path, &original).expect("seed users.json");

        let mut store = UserStore::open(root.path()).expect("open");
        let users = store.load_users().expect("reads stay available");
        assert!(users.contains_key("alice"));
        assert!(!users.contains_key("bob"));
        assert!(store.validate_user("alice", "alice-pw").expect("validate alice"));
        assert!(!store.validate_user("bob", "anything").expect("validate bob"));

        assert!(matches!(
            store.create_user("carol", "hash-c"),
            Err(UserStoreError::Json(_))
        ));
        assert!(matches!(
            store.create_user("bob", "hash-b"),
            Err(UserStoreError::Json(_))
        ));
        assert!(matches!(
            store.update_user_preferences("alice", Some("s".into()), None, None, None, None, None),
            Err(UserStoreError::Json(_))
        ));
        assert_eq!(fs::read(&users_path).expect("read users.json"), original);
    }

    #[test]
    fn audit_stores_non_object_users_file_blocks_rewrite() {
        let root = tempfile::tempdir().expect("tempdir");
        let users_path = root.path().join("users.json");
        fs::write(&users_path, b"[]").expect("seed users.json");

        let mut store = UserStore::open(root.path()).expect("open");
        assert!(store.load_users().expect("reads stay available").is_empty());
        assert!(matches!(
            store.create_user("carol", "hash-c"),
            Err(UserStoreError::Json(_))
        ));
        assert_eq!(fs::read(&users_path).expect("read users.json"), b"[]");
    }

    #[test]
    fn audit_stores_legacy_key_verifier_migrates_to_json() {
        let root = tempfile::tempdir().expect("tempdir");
        let store = UserStore::open(root.path()).expect("open");
        let legacy = store.legacy_key_verifier_path("alice");
        fs::write(&legacy, [7u8; 32]).expect("seed legacy verifier");

        let record = store
            .load_key_verifier_record("alice")
            .expect("load")
            .expect("record");
        assert_eq!(record.verifier, vec![7u8; 32]);
        assert!(!legacy.exists());
        let migrated: KeyVerifierRecord = serde_json::from_slice(
            &fs::read(store.key_verifier_path("alice")).expect("read migrated"),
        )
        .expect("parse migrated");
        assert_eq!(migrated.verifier, vec![7u8; 32]);
    }

    #[test]
    fn audit_stores_legacy_key_verifier_migration_keeps_existing_target() {
        let root = tempfile::tempdir().expect("tempdir");
        let store = UserStore::open(root.path()).expect("open");
        let legacy = store.legacy_key_verifier_path("alice");
        let path = store.key_verifier_path("alice");
        fs::write(&legacy, [7u8; 32]).expect("seed legacy verifier");
        let existing = serde_json::to_vec(&KeyVerifierRecord { verifier: vec![9u8; 32] })
            .expect("encode existing");
        fs::write(&path, &existing).expect("seed concurrently migrated verifier");

        let record = migrate_legacy_key_verifier(&path, &legacy).expect("migrate");
        assert_eq!(record.verifier, vec![9u8; 32]);
        assert_eq!(fs::read(&path).expect("read target"), existing);
        assert!(!legacy.exists());
    }

    #[test]
    fn audit_stores_unknown_user_salt_is_stable_decoy() {
        let root = tempfile::tempdir().expect("tempdir");
        let mut store = UserStore::open_with_secret(root.path(), "test-secret").expect("open");
        store.create_user("alice", "hash-a").expect("create alice");
        let real = store.get_client_salt("alice").expect("real salt");
        assert_eq!(real, store.get_client_salt("alice").expect("real salt again"));

        let salts_before = fs::read_dir(&store.salts_dir).expect("salts dir").count();
        let ghost = store.get_client_salt("ghost").expect("decoy salt");
        assert_eq!(ghost, store.get_client_salt("ghost").expect("decoy salt again"));
        let other = store.get_client_salt("phantom").expect("other decoy salt");
        assert_ne!(ghost, other);
        assert_eq!(ghost.len(), real.len());
        assert_eq!(STANDARD.decode(&ghost).expect("decoy is base64").len(), SALT_LEN);
        assert_eq!(fs::read_dir(&store.salts_dir).expect("salts dir").count(), salts_before);
        assert!(!store.load_users().expect("load").contains_key("ghost"));

        let other_secret =
            UserStore::open_with_secret(root.path(), "other-secret").expect("open other");
        assert_ne!(ghost, other_secret.get_client_salt("ghost").expect("decoy other secret"));
        assert_eq!(real, other_secret.get_client_salt("alice").expect("real other secret"));
    }

    #[test]
    fn audit_stores_unknown_user_validation_is_false() {
        let root = tempfile::tempdir().expect("tempdir");
        let store = UserStore::open_with_secret(root.path(), "test-secret").expect("open");
        assert!(!store.validate_user("ghost", "pw").expect("validate unknown"));
    }
}
