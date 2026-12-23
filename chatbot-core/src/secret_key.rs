//! The server secret, kept in the data directory with the accounts that depend
//! on it.
//!
//! Key verifiers are HMACs under this secret, so starting with a different one
//! locks every enrolled account out. The first start without a saved secret
//! takes `SECRET_KEY` from the environment if it is set there; otherwise it
//! generates one, but only when no account exists.

use std::{
    env, fs,
    io::ErrorKind,
    path::Path,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use rand::Rng;
use tracing::{info, warn};

use crate::user_store;

/// Placeholder secrets, never imported from the environment.
const FORBIDDEN_SECRET_KEYS: &[&str] = &["default_secret_key", "your-secret-key-here"];
const SECRET_KEY_FILE: &str = "secret_key";
const GENERATED_KEY_LEN: usize = 32;

/// Resolve the server secret. Panics rather than starting with a secret that is
/// insecure or that existing accounts were not enrolled with.
pub(crate) fn resolve(data_dir: &Path) -> String {
    let path = data_dir.join(SECRET_KEY_FILE);
    let configured = env::var("SECRET_KEY").unwrap_or_default();
    let trimmed = configured.trim();
    if let Some(saved) = read_saved(&path) {
        if !trimmed.is_empty() && configured != saved {
            warn!(path = %path.display(), "ignoring SECRET_KEY from the environment; the saved key is used");
        }
        return saved;
    }
    if FORBIDDEN_SECRET_KEYS.contains(&trimmed) {
        panic!("SECRET_KEY must not be the insecure default value; remove it from the environment");
    }
    if !trimmed.is_empty() {
        let key = save(data_dir, &path, configured);
        info!(path = %path.display(), "saved SECRET_KEY from the environment; it can be removed there");
        return key;
    }
    match user_store::has_accounts(data_dir) {
        Ok(false) => {
            let key = save(data_dir, &path, random_key());
            info!(path = %path.display(), "generated a new secret key");
            key
        }
        Ok(true) => panic!(
            "{} is missing, but accounts already exist; restore the original key there, because no account can log in with a new one",
            path.display()
        ),
        Err(err) => panic!(
            "{} is missing, and cannot tell whether accounts exist: {err}",
            path.display()
        ),
    }
}

fn read_saved(path: &Path) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(saved) if saved.trim().is_empty() => {
            panic!("saved secret key is empty: {}", path.display())
        }
        Ok(saved) => Some(saved),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("cannot read the saved secret key {}: {err}", path.display()),
    }
}

fn random_key() -> String {
    let mut bytes = [0u8; GENERATED_KEY_LEN];
    rand::rng().fill_bytes(&mut bytes);
    STANDARD.encode(bytes)
}

/// Save `key` unless another process saved one first; returns the saved key.
fn save(data_dir: &Path, path: &Path, key: String) -> String {
    let published = fs::create_dir_all(data_dir)
        .map_err(user_store::UserStoreError::from)
        .and_then(|()| user_store::publish_private_once(path, key.as_bytes()));
    match published {
        Ok(true) => key,
        Ok(false) => read_saved(path).expect("secret key was just published"),
        Err(err) => panic!("cannot save the secret key to {}: {err}", path.display()),
    }
}
