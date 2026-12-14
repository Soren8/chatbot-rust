use std::env;

use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Plain,
    Json,
}

fn parse_log_format() -> LogFormat {
    match env::var("LOG_FORMAT")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "json" => LogFormat::Json,
        _ => LogFormat::Plain,
    }
}

fn parse_ansi_enabled() -> bool {
    !matches!(
        env::var("LOG_ANSI")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "0" | "false" | "no" | "off"
    )
}

fn env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        let level = env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
        EnvFilter::new(level)
    })
}

/// Initialise tracing for server processes. Idempotent only when called once at startup.
pub fn init_logging() {
    let filter = env_filter();
    let format = parse_log_format();
    let ansi = parse_ansi_enabled();
    let registry = tracing_subscriber::registry().with(filter);

    match format {
        LogFormat::Json => {
            registry
                .with(
                    fmt::layer()
                        .json()
                        .with_current_span(false)
                        .with_ansi(ansi),
                )
                .init();
        }
        LogFormat::Plain => registry.with(fmt::layer().with_ansi(ansi)).init(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, MutexGuard};

    use super::*;

    static LOG_FORMAT_LOCK: Mutex<()> = Mutex::new(());

    /// Holds the module lock and restores `LOG_FORMAT` on drop, so parallel
    /// tests never observe each other's value, even after a failed assert.
    struct LogFormatEnv {
        previous: Option<String>,
        _lock: MutexGuard<'static, ()>,
    }

    impl LogFormatEnv {
        fn set(value: Option<&str>) -> Self {
            let lock = LOG_FORMAT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let previous = env::var("LOG_FORMAT").ok();
            match value {
                Some(value) => env::set_var("LOG_FORMAT", value),
                None => env::remove_var("LOG_FORMAT"),
            }
            Self { previous, _lock: lock }
        }
    }

    impl Drop for LogFormatEnv {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => env::set_var("LOG_FORMAT", value),
                None => env::remove_var("LOG_FORMAT"),
            }
        }
    }

    #[test]
    fn parse_log_format_defaults_to_plain() {
        let _env = LogFormatEnv::set(None);
        assert_eq!(parse_log_format(), LogFormat::Plain);
    }

    #[test]
    fn parse_log_format_accepts_json() {
        let _env = LogFormatEnv::set(Some("JSON"));
        assert_eq!(parse_log_format(), LogFormat::Json);
    }
}