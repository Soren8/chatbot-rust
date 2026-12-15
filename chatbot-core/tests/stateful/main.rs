//! Shared test binary for `chatbot-core` tests that change process-global
//! state (`SECRET_KEY`, `HOST_DATA_DIR`, `config::reset`). Every test takes
//! `test_lock()` for its whole body and restores what it changes. Run one
//! module with `--test stateful --filter <module>::`.
//!
//! `http_identity_lazy_init` stays a top-level target: it asserts first
//! initialisation of the global HTTP session store, so it needs a fresh
//! process.

use std::sync::{Mutex, MutexGuard, PoisonError};

mod account_service_isolation;
mod account_store_inputs;
mod user_store_atomicity;

/// Serialises every test in this binary. A panicking test does not poison
/// the lock for the tests after it.
fn test_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}
