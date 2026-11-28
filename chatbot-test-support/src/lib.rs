use chatbot_core::{config, persistence::DataPersistence, rate_limit, user_store::UserStore};
use regex::Regex;
use std::{
    env,
    ffi::OsString,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, Once, OnceLock, PoisonError},
};
use tempfile::TempDir;
use tracing::dispatcher::DefaultGuard;
use tracing_subscriber::{fmt::MakeWriter, EnvFilter};

static TRACING_INIT: Once = Once::new();

/// Initialise tracing once for tests; additional calls become no-ops.
pub fn init_tracing() {
    TRACING_INIT.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

/// Env vars tests set; `test_lock` restores each to its value at first lock.
const BASELINE_ENV: &[&str] = &[
    "SECRET_KEY",
    "HOST_DATA_DIR",
    "OPENAI_API_KEY",
    "XAI_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENROUTER_VOICE_TEST_KEY",
    "REMOTE_STT_TEST_KEY",
    "REMOTE_TTS_TEST_KEY",
    "BRAVE_API_KEY",
    "CSRF",
    "TTS_ACCESS",
    "TTS_CODEC",
    "RATE_LIMIT_PER_USER_PER_MINUTE",
    "RATE_LIMIT_GLOBAL_PER_MINUTE",
];

/// Fake-provider hooks read by shipped code; `test_lock` always clears them.
const CLEARED_ENV: &[&str] = &[
    "CHATBOT_TEST_OPENAI_CHUNKS",
    "CHATBOT_TEST_OPENAI_CHUNK_DELAY_MS",
    "CHATBOT_TEST_OPENAI_TOOL_CALL_QUERY",
    "CHATBOT_TEST_BRAVE_RESULTS",
];

/// Serialises tests that touch process-global state (cwd, env, config).
/// A panicking test does not poison the lock for the tests after it.
///
/// Each acquisition restores the env vars tests set to their values before
/// the first test, clears the fake-provider hooks and resets the global
/// config and rate limiter, so a test sees the state of a fresh process
/// rather than an earlier test's leftovers.
pub fn test_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    static BASELINE: OnceLock<Vec<(&str, Option<OsString>)>> = OnceLock::new();
    let guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let baseline = BASELINE.get_or_init(|| {
        BASELINE_ENV
            .iter()
            .map(|&name| (name, env::var_os(name)))
            .collect()
    });
    for (name, value) in baseline {
        match value {
            Some(value) => env::set_var(name, value),
            None => env::remove_var(name),
        }
    }
    for name in CLEARED_ENV {
        env::remove_var(name);
    }
    config::reset();
    rate_limit::reset();
    guard
}

/// INFO-and-above log output captured from the current thread.
#[derive(Clone, Default)]
pub struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl LogCapture {
    pub fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner)).into_owned()
    }
}

impl Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogCapture {
    type Writer = LogCapture;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Captures INFO+ events emitted on this thread until the guard drops.
/// Callers must hold `test_lock()` so no other test changes callsite interest
/// while the capture is active.
pub fn capture_logs() -> (LogCapture, DefaultGuard) {
    let logs = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    // Callsites first hit under a subscriber that ignored them cache `never`;
    // a thread-local subscriber does not reset that on its own.
    tracing::callsite::rebuild_interest_cache();
    (logs, guard)
}

pub fn extract_csrf_token(html: &str) -> Option<String> {
    let re = Regex::new(r#"name="csrf_token" value="([^"]+)""#).unwrap();
    re.captures(html)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_owned()))
}

/// CSRF token from the home page `<meta name="csrf-token">` tag.
pub fn extract_meta_csrf_token(html: &str) -> Option<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"<meta name="csrf-token" content="([^"]+)""#).unwrap())
        .captures(html)
        .and_then(|caps| caps.get(1).map(|m| m.as_str().to_owned()))
}

pub fn extract_cookie(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap_or(set_cookie)
        .trim()
        .to_owned()
}

pub fn derive_encryption_key_header(username: &str, password: &str) -> String {
    let store = UserStore::new().expect("initialise user store for test key");
    let bytes = store
        .derive_encryption_key(username, password)
        .expect("derive encryption key for tests");
    String::from_utf8(bytes).expect("encryption key should be valid utf8")
}

pub struct TestWorkspace {
    temp_dir: TempDir,
    original_cwd: PathBuf,
    previous_host_data_dir: Option<String>,
    previous_openai_api_key: Option<String>,
}

impl TestWorkspace {
    pub fn with_openai_provider() -> Self {
        const CONFIG: &str = r#"
llms:
  - provider_name: "default"
    type: "openai"
    model_name: "gpt-test"
    base_url: "https://api.openai.com/v1"
    api_key: "${OPENAI_API_KEY}"
    context_size: 4096
    # Test-only classification for stubbed provider streams, not for live OpenAI.
    privacy_level: private
"#;

        Self::with_config(CONFIG)
    }

    pub fn with_config(config: &str) -> Self {
        let original_cwd = env::current_dir().expect("missing current dir");
        let temp_dir = TempDir::new().expect("tempdir");

        let config_path = temp_dir.path().join(".config.yml");
        fs::write(&config_path, config).expect("write config");

        env::set_current_dir(temp_dir.path()).expect("set current dir");
        let previous_host_data_dir = env::var("HOST_DATA_DIR").ok();
        env::set_var("HOST_DATA_DIR", temp_dir.path());

        // Provider API keys must come from the environment (not plaintext YAML).
        let previous_openai_api_key = env::var("OPENAI_API_KEY").ok();
        env::set_var("OPENAI_API_KEY", "test-key");

        config::reset();
        rate_limit::reset();

        // Initialise core data directories so tests can assume they exist.
        UserStore::new().expect("initialise user store");
        DataPersistence::new().expect("initialise data persistence");

        Self {
            temp_dir,
            original_cwd,
            previous_host_data_dir,
            previous_openai_api_key,
        }
    }

    pub fn path(&self) -> &Path {
        self.temp_dir.path()
    }
}

impl Drop for TestWorkspace {
    fn drop(&mut self) {
        let _ = env::set_current_dir(&self.original_cwd);
        if let Some(previous) = &self.previous_host_data_dir {
            env::set_var("HOST_DATA_DIR", previous);
        } else {
            env::remove_var("HOST_DATA_DIR");
        }
        match &self.previous_openai_api_key {
            Some(previous) => env::set_var("OPENAI_API_KEY", previous),
            None => env::remove_var("OPENAI_API_KEY"),
        }
    }
}
