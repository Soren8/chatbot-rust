use std::{env, time::Duration};
use tracing::{debug, info};

use chatbot_core::operation_receipt::{ReceiptClock, SystemReceiptClock};

use crate::{generations::GenerationRegistry, idempotency::SttReceipts, tts::store::PendingTtsStore};

/// STT receipts hold plaintext transcripts, so their expiry is enforced on
/// this short period instead of the configurable session purge interval.
/// Generation and TTS admission receipts are purged on the same tick.
const STT_RECEIPT_PURGE_SECS: u64 = 60;

/// Background purge for the router's identity: expired records are purged
/// from that same HTTP store instance, plus the shared chat store.
pub fn spawn_session_purge_task_with_identity(
    identity: crate::identity::RequestIdentity,
) {
    let interval_secs = purge_interval_secs();

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await;

        loop {
            ticker.tick().await;
            let (http_sessions_removed, chat_sessions_removed) = identity.purge_for_background();
            let history_cache_removed = chatbot_core::session::ChatService::global()
                .purge_expired_history_cache();
            let remember_removed = chatbot_core::remember_store::RememberStore::new()
                .map(|store| store.purge_expired())
                .unwrap_or(0);
            if http_sessions_removed + chat_sessions_removed > 0
                || remember_removed > 0
                || history_cache_removed > 0
            {
                info!(
                    http_sessions_removed,
                    chat_sessions_removed,
                    history_cache_records_removed = history_cache_removed,
                    remember_tokens_removed = remember_removed,
                    "background session purge completed"
                );
            }
        }
    });
}

/// Background purge for a fully composed router: expired records are purged
/// from that same [`crate::services::AppServices`] identity plus that same
/// chat service plus that same account remember store, so an owned production
/// router never initializes or purges the unrelated global HTTP/chat/remember
/// stores. Compatibility routers carry the global account service and use its
/// live remember-store behavior.
pub fn spawn_session_purge_task_with_services(services: crate::services::AppServices) {
    let interval_secs = purge_interval_secs();
    spawn_receipt_purge_task(services.clone());

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await;

        loop {
            ticker.tick().await;
            let (http_sessions_removed, chat_sessions_removed) =
                services.purge_for_background();
            let history_cache_removed = services.purge_history_cache_for_background();
            let remember_removed = services.purge_remember_for_background();
            if http_sessions_removed + chat_sessions_removed > 0
                || remember_removed > 0
                || history_cache_removed > 0
            {
                info!(
                    http_sessions_removed,
                    chat_sessions_removed,
                    history_cache_records_removed = history_cache_removed,
                    remember_tokens_removed = remember_removed,
                    "background session purge completed"
                );
            }
        }
    });
}

fn spawn_receipt_purge_task(services: crate::services::AppServices) {
    let stt = services.stt_receipts();
    let generations = services.generations();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(STT_RECEIPT_PURGE_SECS));
        ticker.tick().await;

        loop {
            ticker.tick().await;
            purge_receipts(&stt, &generations, services.pending_tts(), SystemReceiptClock.now_secs());
        }
    });
}

/// Purges every RAM receipt store of one router. STT receipts use their own
/// clock; generation and TTS admission receipts are expired at `now`.
fn purge_receipts(
    stt: &SttReceipts,
    generations: &GenerationRegistry,
    tts: &PendingTtsStore,
    now: u64,
) -> usize {
    let stt_removed = purge_stt_receipts(stt);
    let generation_removed = generations.purge_expired_receipts(now);
    let tts_removed = tts.purge_expired_receipts(now);
    if generation_removed + tts_removed > 0 {
        debug!(
            generation_receipts_removed = generation_removed,
            tts_receipts_removed = tts_removed,
            "background receipt purge completed"
        );
    }
    stt_removed + generation_removed + tts_removed
}

fn purge_stt_receipts(receipts: &SttReceipts) -> usize {
    let removed = receipts.purge_expired();
    if removed > 0 {
        debug!(stt_receipts_removed = removed, "background STT receipt purge completed");
    }
    removed
}

fn purge_interval_secs() -> u64 {
    env::var("SESSION_PURGE_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|&secs| secs > 0)
        .unwrap_or(300)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    };

    use axum::http::StatusCode;
    use chatbot_core::operation_receipt::{OperationId, OperationRequest, ReceiptClock};
    use serde_json::json;

    use super::*;
    use crate::idempotency::{SttReceipts, STT_RECEIPT_TTL_SECS};

    struct FakeClock(AtomicU64);
    impl ReceiptClock for FakeClock {
        fn now_secs(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn audit_r2_background_tick_purges_expired_stt_receipts() {
        assert!(STT_RECEIPT_PURGE_SECS <= 60);
        let clock = Arc::new(FakeClock(AtomicU64::new(1_000)));
        let receipts = SttReceipts::with_clock(clock.clone());
        let operation = OperationRequest::new(OperationId::parse("op-0000000000000001").unwrap(), "/stt", &json!({}));
        receipts.record("guest:idle", &operation, StatusCode::OK, json!({"text":"secret"}));

        clock.0.store(1_000 + STT_RECEIPT_TTL_SECS, Ordering::SeqCst);
        assert_eq!(purge_stt_receipts(&receipts), 1);
        assert_eq!(receipts.owner_count(), 0);
    }

    #[test]
    fn audit_r3_purge_background_tick_purges_expired_generation_and_tts_receipts() {
        use chatbot_core::operation_receipt::{SystemReceiptClock, RECEIPT_TTL_SECS};

        let clock = Arc::new(FakeClock(AtomicU64::new(1_000)));
        let stt = SttReceipts::with_clock(clock);
        let generations = crate::generations::GenerationRegistry::default();
        let tts = crate::tts::store::PendingTtsStore::new();
        let operation = |route| OperationRequest::new(OperationId::parse("op-0000000000000001").unwrap(), route, &json!({}));
        generations.record("guest:idle", &operation("/chat"), StatusCode::ACCEPTED, json!({"generation_id":"g"}));
        tts.record_admission("guest:idle", &operation("/tts"), "token");

        let now = SystemReceiptClock.now_secs();
        assert_eq!(purge_receipts(&stt, &generations, &tts, now), 0, "receipts within TTL survive");
        assert_eq!(purge_receipts(&stt, &generations, &tts, now + RECEIPT_TTL_SECS), 2);
    }
}
