//! In-process sliding-window rate limiter (per-key + global).
//!
//! [`RateLimiter`] is owned, config-free state: construct one per router via
//! [`RateLimiter::new`] for isolated counters, or use the process-global
//! [`check`]/[`reset`] free functions for the compatibility path. Limits
//! themselves (`per_user_limit` / `global_limit`) stay live from `app_config`
//! at each call site.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};

const WINDOW: Duration = Duration::from_secs(60);

static LIMITER: Lazy<Mutex<RateLimiter>> = Lazy::new(|| Mutex::new(RateLimiter::new()));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitExceeded {
    pub retry_after_secs: u64,
    pub scope: RateLimitScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitScope {
    PerUser,
    Global,
}

/// Per-key counters are indexed by a SHA-256 digest of the client key, so
/// client-controlled key material never sets the stored size.
type KeyDigest = [u8; 32];

fn key_digest(key: &str) -> KeyDigest {
    Sha256::digest(key.as_bytes()).into()
}

#[derive(Debug, Default)]
pub struct RateLimiter {
    per_key: HashMap<KeyDigest, VecDeque<Instant>>,
    global: VecDeque<Instant>,
    last_sweep: Option<Instant>,
}

impl RateLimiter {
    /// Fresh owned counters, independent of the process-global limiter.
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(queue: &mut VecDeque<Instant>, now: Instant) {
        while queue
            .front()
            .is_some_and(|t| now.duration_since(*t) >= WINDOW)
        {
            queue.pop_front();
        }
    }

    fn retry_after(queue: &VecDeque<Instant>, now: Instant) -> u64 {
        queue
            .front()
            .map(|oldest| {
                WINDOW
                    .checked_sub(now.duration_since(*oldest))
                    .unwrap_or(Duration::from_secs(1))
                    .as_secs()
                    .max(1)
            })
            .unwrap_or(1)
    }

    /// Record a request for `key` if under limits. `0` disables that dimension.
    pub fn check(
        &mut self,
        key: &str,
        per_user_limit: u32,
        global_limit: u32,
    ) -> Result<(), RateLimitExceeded> {
        self.check_at(key, per_user_limit, global_limit, Instant::now())
    }

    fn check_at(
        &mut self,
        key: &str,
        per_user_limit: u32,
        global_limit: u32,
        now: Instant,
    ) -> Result<(), RateLimitExceeded> {
        if per_user_limit == 0 && global_limit == 0 {
            return Ok(());
        }

        // Drop expired per-key queues at most once per window, so memory is
        // bounded by keys seen in the last two windows without an O(n) scan
        // on every request.
        if self
            .last_sweep
            .is_none_or(|last| now.duration_since(last) >= WINDOW)
        {
            self.per_key.retain(|_, q| {
                Self::prune(q, now);
                !q.is_empty()
            });
            self.last_sweep = Some(now);
        }

        if global_limit > 0 {
            Self::prune(&mut self.global, now);
            if self.global.len() as u32 >= global_limit {
                return Err(RateLimitExceeded {
                    retry_after_secs: Self::retry_after(&self.global, now),
                    scope: RateLimitScope::Global,
                });
            }
        }

        if per_user_limit > 0 {
            let queue = self.per_key.entry(key_digest(key)).or_default();
            Self::prune(queue, now);
            if queue.len() as u32 >= per_user_limit {
                return Err(RateLimitExceeded {
                    retry_after_secs: Self::retry_after(queue, now),
                    scope: RateLimitScope::PerUser,
                });
            }
            queue.push_back(now);
        }

        if global_limit > 0 {
            self.global.push_back(now);
        }

        Ok(())
    }

    fn clear(&mut self) {
        self.per_key.clear();
        self.global.clear();
        self.last_sweep = None;
    }

    /// Clear owned counters (tests). The process-global [`reset`] does not
    /// touch owned instances.
    pub fn reset_owned(&mut self) {
        self.clear();
    }
}

/// Check and record against the process-wide limiter.
pub fn check(key: &str, per_user_limit: u32, global_limit: u32) -> Result<(), RateLimitExceeded> {
    LIMITER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .check(key, per_user_limit, global_limit)
}

/// Clear counters (tests).
pub fn reset() {
    LIMITER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_under_per_user_limit() {
        reset();
        for _ in 0..3 {
            assert!(check("user:a", 3, 0).is_ok());
        }
    }

    #[test]
    fn refuses_over_per_user_limit() {
        reset();
        for _ in 0..2 {
            check("user:b", 2, 0).unwrap();
        }
        let err = check("user:b", 2, 0).expect_err("third should fail");
        assert_eq!(err.scope, RateLimitScope::PerUser);
        assert!(err.retry_after_secs >= 1);
    }

    #[test]
    fn isolates_keys() {
        reset();
        check("user:c", 1, 0).unwrap();
        assert!(check("user:d", 1, 0).is_ok());
        assert!(check("user:c", 1, 0).is_err());
    }

    #[test]
    fn refuses_over_global_limit() {
        reset();
        check("user:e", 0, 2).unwrap();
        check("user:f", 0, 2).unwrap();
        let err = check("user:g", 0, 2).expect_err("global should trip");
        assert_eq!(err.scope, RateLimitScope::Global);
    }

    #[test]
    fn expired_keys_are_pruned_once_per_window_below_size_threshold() {
        let mut limiter = RateLimiter::new();
        let start = Instant::now();
        limiter.check_at("ip:stale", 5, 0, start).unwrap();
        limiter
            .check_at("ip:fresh", 5, 0, start + WINDOW / 2)
            .unwrap();
        assert_eq!(limiter.per_key.len(), 2, "no sweep inside one window");

        limiter
            .check_at("ip:fresh", 5, 0, start + WINDOW + Duration::from_secs(1))
            .unwrap();
        assert_eq!(limiter.per_key.len(), 1, "stale key dropped by interval sweep");
        assert!(limiter.per_key.contains_key(&key_digest("ip:fresh")));
    }

    #[test]
    fn stored_keys_are_fixed_size_digests() {
        let mut limiter = RateLimiter::new();
        let long_key = format!("guest:{}", "x".repeat(64 * 1024));
        limiter.check(&long_key, 1, 0).unwrap();
        assert!(limiter.per_key.contains_key(&key_digest(&long_key)));
        assert_eq!(std::mem::size_of::<KeyDigest>(), 32);
        assert!(limiter.check(&long_key, 1, 0).is_err(), "digest key keeps counting");
    }

    #[test]
    fn zero_limits_disable() {
        reset();
        for _ in 0..50 {
            assert!(check("user:h", 0, 0).is_ok());
        }
    }
}
