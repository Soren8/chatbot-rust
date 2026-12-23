//! The server secret: `SECRET_KEY` when configured, otherwise one generated on
//! first start and kept in the data directory.
//!
//! Key verifiers are HMACs under this secret, so starting with a different one
//! locks every enrolled account out. A key is generated only when no account
//! exists.

use std::{
    env, fs,
    io::ErrorKind,
    path::Path,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use rand::Rng;
use tracing::info;

use crate::user_store;

/// Reserved placeholder secret keys; never accepted as the configured `SECRET_KEY`.
const FORBIDDEN_SECRET_KEYS: &[&str] = &["default_secret_key", "your-secret-key-here"];
const SECRET_KEY_FILE: &str = "secret_key";
const GENERATED_KEY_LEN: usize = 32;

/// Resolve the server secret. Panics rather than starting with a secret that is
/// insecure or that existing accounts were not enrolled with.
pub(crate) fn resolve(data_dir: &Path) -> String {
    let configured = env::var("SECRET_KEY").unwrap_or_default();
    let trimmed = configured.trim();
    if FORBIDDEN_SECRET_KEYS.contains(&trimmed) {
        panic!(
            "SECRET_KEY must not be the insecure default value; set a unique secret via the environment"
        );
    }
    if !trimmed.is_empty() {
        return configured;
    }

    let path = data_dir.join(SECRET_KEY_FILE);
    if let Some(saved) = read_saved(&path) {
        return saved;
    }
    match user_store::has_accounts(data_dir) {
        Ok(false) => generate(data_dir, &path),
        Ok(true) => panic!(
            "SECRET_KEY is not set, but accounts already exist in {}; set the original SECRET_KEY, because no account can log in with a new one",
            data_dir.display()
        ),
        Err(err) => panic!(
            "SECRET_KEY is not set, and cannot tell whether accounts exist in {}: {err}",
            data_dir.display()
        ),
    }
}

fn read_saved(path: &Path) -> Option<String> {
    match fs::read_to_string(path) {
        Ok(saved) if saved.trim().is_empty() => {
            panic!("saved secret key is empty: {}", path.display())
        }
        Ok(saved) => Some(saved.trim().to_string()),
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => panic!("cannot read the saved secret key {}: {err}", path.display()),
    }
}

fn generate(data_dir: &Path, path: &Path) -> String {
    let mut bytes = [0u8; GENERATED_KEY_LEN];
    rand::rng().fill_bytes(&mut bytes);
    let key = STANDARD.encode(bytes);

    let published = fs::create_dir_all(data_dir)
        .map_err(user_store::UserStoreError::from)
        .and_then(|()| user_store::publish_private_once(path, key.as_bytes()));
    match published {
        Ok(true) => {
            info!(path = %path.display(), "SECRET_KEY is not set; generated and saved a new key");
            key
        }
        // Another process published first; everyone uses that key.
        Ok(false) => read_saved(path).expect("secret key was just published"),
        Err(err) => panic!("cannot save a generated secret key to {}: {err}", path.display()),
    }
}
