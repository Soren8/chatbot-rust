//! HTTP transport for transaction-owned operation receipts.
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, Weak},
};

use axum::{
    body::Body,
    http::{header, HeaderMap, Response, StatusCode},
};
use chatbot_core::operation_receipt::{
    OperationId, OperationRequest, Receipt, ReceiptClock, SystemReceiptClock, RECEIPT_TTL_SECS,
};
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use zeroize::Zeroizing;

use crate::http_error::{api_error, HttpError};

pub fn operation_request(
    headers: &HeaderMap,
    route: &str,
    semantic_body: &Value,
) -> Result<Option<OperationRequest>, HttpError> {
    let values: Vec<_> = headers.get_all("idempotency-key").iter().collect();
    if values.is_empty() {
        return Ok(None);
    }
    if values.len() != 1 {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid_operation_id"));
    }
    let value = values[0]
        .to_str()
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_operation_id"))?;
    let id = OperationId::parse(value)
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_operation_id"))?;
    Ok(Some(OperationRequest::new(id, route, semantic_body)))
}

pub fn reused() -> HttpError {
    api_error(StatusCode::CONFLICT, "operation_id_reused")
}

pub fn replay(receipt: &Receipt) -> Result<Response<Body>, HttpError> {
    let status = StatusCode::from_u16(receipt.status)
        .map_err(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "invalid receipt"))?;
    Ok(Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(receipt.body.clone()))
        .expect("valid receipt response"))
}

/// Receipts kept per owner in each RAM receipt map; the owner's oldest is
/// evicted beyond this. Clients retry an operation within seconds and keep at
/// most a few in flight (generation admission is serialized per owner, voice
/// turns are sequential), so 64 is far above legitimate use while bounding
/// what one owner (including a guest replaying stale `/chat` 409s) can hold.
pub(crate) const MAX_RECEIPTS_PER_OWNER: usize = 64;
/// Minimum spacing of the sweep that drops expired receipts of idle owners.
const IDLE_OWNER_SWEEP_SECS: u64 = 60;
/// STT receipts hold plaintext transcripts and only need to cover a client
/// retrying a lost response, so they expire long before other receipts.
pub(crate) const STT_RECEIPT_TTL_SECS: u64 = 10 * 60;

/// Owner-scoped RAM receipts in insertion order. Each insert prunes that
/// owner's expired receipts and evicts its oldest beyond the cap; idle owners
/// are swept at most once per `IDLE_OWNER_SWEEP_SECS`, so lookups never scan
/// other owners.
pub(crate) struct OwnerReceipts<T> {
    owners: HashMap<String, VecDeque<(Receipt, T)>>,
    next_sweep: u64,
    ttl_secs: u64,
}
impl<T> Default for OwnerReceipts<T> {
    fn default() -> Self {
        Self::with_ttl(RECEIPT_TTL_SECS)
    }
}
impl<T> OwnerReceipts<T> {
    pub(crate) fn with_ttl(ttl_secs: u64) -> Self {
        Self { owners: HashMap::new(), next_sweep: 0, ttl_secs }
    }

    fn expired(ttl_secs: u64, receipt: &Receipt, now: u64) -> bool {
        now.saturating_sub(receipt.created_at) >= ttl_secs
    }

    pub(crate) fn get(&self, owner: &str, id: &OperationId, now: u64) -> Option<&(Receipt, T)> {
        self.owners.get(owner)?.iter().find(|(receipt, _)| {
            &receipt.operation_id == id && !Self::expired(self.ttl_secs, receipt, now)
        })
    }

    pub(crate) fn insert(&mut self, owner: &str, receipt: Receipt, value: T) {
        let now = receipt.created_at;
        let ttl_secs = self.ttl_secs;
        if now >= self.next_sweep {
            self.purge_expired(now);
        }
        let receipts = self.owners.entry(owner.to_owned()).or_default();
        receipts.retain(|(old, _)| {
            old.operation_id != receipt.operation_id && !Self::expired(ttl_secs, old, now)
        });
        receipts.push_back((receipt, value));
        while receipts.len() > MAX_RECEIPTS_PER_OWNER {
            receipts.pop_front();
        }
    }

    /// Drops every owner's expired receipts and returns how many were removed.
    pub(crate) fn purge_expired(&mut self, now: u64) -> usize {
        let ttl_secs = self.ttl_secs;
        let mut removed = 0;
        self.owners.retain(|_, receipts| {
            let before = receipts.len();
            receipts.retain(|(receipt, _)| !Self::expired(ttl_secs, receipt, now));
            removed += before - receipts.len();
            !receipts.is_empty()
        });
        self.next_sweep = now + IDLE_OWNER_SWEEP_SECS;
        removed
    }

    #[cfg(test)]
    pub(crate) fn stored(&self, owner: &str) -> usize {
        self.owners.get(owner).map_or(0, VecDeque::len)
    }

    #[cfg(test)]
    pub(crate) fn owner_count(&self) -> usize {
        self.owners.len()
    }
}

/// RAM-only STT transcripts and per-operation admission serialization.
/// Transcript bodies are kept beside their receipts and zeroized on drop.
pub(crate) struct SttReceipts {
    receipts: Mutex<OwnerReceipts<Zeroizing<Vec<u8>>>>,
    clock: Arc<dyn ReceiptClock>,
    pub(crate) voice_operations: InFlightOperations,
}
impl Default for SttReceipts {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemReceiptClock))
    }
}
impl SttReceipts {
    pub(crate) fn with_clock(clock: Arc<dyn ReceiptClock>) -> Self {
        Self {
            receipts: Mutex::new(OwnerReceipts::with_ttl(STT_RECEIPT_TTL_SECS)),
            clock,
            voice_operations: InFlightOperations::default(),
        }
    }

    pub(crate) fn replay(&self, owner: &str, operation: &OperationRequest) -> Result<Option<Response<Body>>, HttpError> {
        let receipts = self.receipts.lock().unwrap_or_else(|e| e.into_inner());
        match receipts.get(owner, &operation.id, self.clock.now_secs()) {
            Some((receipt, _)) if !receipt.matches(operation) => Err(reused()),
            Some((receipt, body)) => {
                let mut receipt = receipt.clone();
                receipt.body = body.to_vec();
                replay(&receipt).map(Some)
            }
            None => Ok(None),
        }
    }

    pub(crate) fn record(&self, owner: &str, operation: &OperationRequest, status: StatusCode, value: impl serde::Serialize) {
        use chatbot_core::operation_receipt::ReceiptOutcome;
        let outcome = if status.is_success() { ReceiptOutcome::Applied } else { ReceiptOutcome::Rejected };
        let body = Zeroizing::new(serde_json::to_vec(&value).expect("receipt"));
        let receipt = Receipt::new(operation, outcome, status.as_u16(), Vec::new(), self.clock.now_secs());
        self.receipts.lock().unwrap_or_else(|e| e.into_inner()).insert(owner, receipt, body);
    }

    /// Drops expired transcripts now, so they do not wait for the next STT
    /// request's lazy sweep.
    pub(crate) fn purge_expired(&self) -> usize {
        let now = self.clock.now_secs();
        self.receipts.lock().unwrap_or_else(|e| e.into_inner()).purge_expired(now)
    }

    #[cfg(test)]
    fn stored(&self, owner: &str) -> usize {
        self.receipts.lock().unwrap().stored(owner)
    }

    #[cfg(test)]
    pub(crate) fn owner_count(&self) -> usize {
        self.receipts.lock().unwrap().owner_count()
    }
}

/// Per-owned-service serialization, including asynchronous connection checks.
/// Durable stores must still arbitrate using their own write transaction.
#[derive(Default)]
pub struct InFlightOperations {
    locks: Mutex<HashMap<(String, String), Weak<AsyncMutex<()>>>>,
}
impl InFlightOperations {
    pub async fn acquire(&self, owner: &str, id: &OperationId) -> OwnedMutexGuard<()> {
        let lock = {
            let mut locks = self.locks.lock().unwrap_or_else(|e| e.into_inner());
            locks.retain(|_, value| value.strong_count() > 0);
            let key = (owner.to_owned(), id.as_str().to_owned());
            match locks.get(&key).and_then(Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(AsyncMutex::new(()));
                    locks.insert(key, Arc::downgrade(&lock));
                    lock
                }
            }
        };
        lock.lock_owned().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chatbot_core::operation_receipt::OperationId;
    use serde_json::json;

    fn op(i: usize) -> OperationRequest {
        OperationRequest::new(OperationId::parse(&format!("op-{i:016}")).unwrap(), "/stt", &json!({}))
    }

    struct FakeClock(std::sync::atomic::AtomicU64);
    impl ReceiptClock for FakeClock {
        fn now_secs(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn audit_voice_stt_receipts_expire_after_ten_minutes() {
        let clock = Arc::new(FakeClock(1_000.into()));
        let receipts = SttReceipts::with_clock(clock.clone());
        receipts.record("guest:a", &op(1), StatusCode::OK, json!({"text":"hello there"}));

        clock.0.store(1_000 + STT_RECEIPT_TTL_SECS - 1, std::sync::atomic::Ordering::SeqCst);
        let replayed = receipts.replay("guest:a", &op(1)).unwrap().expect("within TTL");
        let body = axum::body::to_bytes(replayed.into_body(), 1024).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({"text":"hello there"}));

        clock.0.store(1_000 + STT_RECEIPT_TTL_SECS, std::sync::atomic::Ordering::SeqCst);
        assert!(receipts.replay("guest:a", &op(1)).unwrap().is_none(), "expired STT receipt must not replay");
        assert_eq!(STT_RECEIPT_TTL_SECS, 10 * 60);
    }

    #[test]
    fn audit_voice_default_owner_receipts_keep_the_shared_ttl() {
        let mut receipts = OwnerReceipts::<()>::default();
        receipts.insert("user:a", Receipt::new(&op(1), chatbot_core::operation_receipt::ReceiptOutcome::Applied, 200, Vec::new(), 0), ());
        assert!(receipts.get("user:a", &op(1).id, STT_RECEIPT_TTL_SECS).is_some());
        assert!(receipts.get("user:a", &op(1).id, RECEIPT_TTL_SECS - 1).is_some());
        assert!(receipts.get("user:a", &op(1).id, RECEIPT_TTL_SECS).is_none());
    }

    #[test]
    fn stt_receipts_are_capped_per_owner_without_touching_other_owners() {
        let receipts = SttReceipts::default();
        receipts.record("guest:other", &op(0), StatusCode::OK, json!({"text":"kept"}));
        for i in 0..10_000 {
            receipts.record("guest:flood", &op(i), StatusCode::OK, json!({"text":i}));
        }
        assert!(receipts.stored("guest:flood") <= MAX_RECEIPTS_PER_OWNER);
        assert_eq!(receipts.stored("guest:other"), 1);
        assert!(receipts.replay("guest:other", &op(0)).unwrap().is_some());
        let latest = receipts.replay("guest:flood", &op(9_999)).unwrap().expect("latest replays");
        assert_eq!(latest.status(), StatusCode::OK);
        assert!(receipts.replay("guest:flood", &op(0)).unwrap().is_none(), "oldest was evicted");
    }

    #[test]
    fn audit_r2_purge_expired_drops_expired_stt_transcripts_without_further_traffic() {
        let clock = Arc::new(FakeClock(1_000.into()));
        let receipts = SttReceipts::with_clock(clock.clone());
        receipts.record("guest:idle", &op(1), StatusCode::OK, json!({"text":"secret words"}));
        assert_eq!(receipts.owner_count(), 1);

        clock.0.store(1_000 + STT_RECEIPT_TTL_SECS, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(receipts.purge_expired(), 1);
        assert_eq!(receipts.stored("guest:idle"), 0);
        assert_eq!(receipts.owner_count(), 0, "idle owner's expired transcript must leave memory");
    }

    #[tokio::test]
    async fn audit_r2_purge_expired_keeps_unexpired_stt_receipts_replayable() {
        let clock = Arc::new(FakeClock(1_000.into()));
        let receipts = SttReceipts::with_clock(clock.clone());
        receipts.record("guest:old", &op(1), StatusCode::OK, json!({"text":"old"}));
        clock.0.store(1_000 + 60, std::sync::atomic::Ordering::SeqCst);
        receipts.record("guest:new", &op(2), StatusCode::OK, json!({"text":"fresh"}));

        clock.0.store(1_000 + STT_RECEIPT_TTL_SECS, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(receipts.purge_expired(), 1);
        assert_eq!(receipts.owner_count(), 1);
        assert_eq!(receipts.stored("guest:old"), 0);
        assert_eq!(receipts.stored("guest:new"), 1);
        let replayed = receipts.replay("guest:new", &op(2)).unwrap().expect("unexpired receipt replays");
        let body = axum::body::to_bytes(replayed.into_body(), 1024).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({"text":"fresh"}));
    }

    #[test]
    fn audit_r2_owner_receipts_purge_expired_uses_the_shared_sweep() {
        let mut receipts = OwnerReceipts::<()>::default();
        let receipt = |i, at| Receipt::new(&op(i), chatbot_core::operation_receipt::ReceiptOutcome::Applied, 200, Vec::new(), at);
        receipts.insert("user:a", receipt(1, 0), ());
        receipts.insert("user:b", receipt(2, 10), ());
        assert_eq!(receipts.purge_expired(RECEIPT_TTL_SECS), 1);
        assert_eq!(receipts.stored("user:a"), 0);
        assert!(receipts.get("user:b", &op(2).id, RECEIPT_TTL_SECS).is_some());
    }
}
