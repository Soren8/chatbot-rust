//! Owned TTS token-session lifecycle.
//!
//! The parent module keeps token minting, access policy, codec conversion,
//! the encoded-size cap and HTTP rendering. This module owns admission,
//! replay/busy/missing arbitration, cancellation and the generation lease
//! that releases the generating flag on success, failure or drop.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use chatbot_core::{config::PrivacyLevel, history::SetId};

use crate::policy::TtsSynthesis;

const MAX_PENDING_TTS: usize = 128;
/// Unsynthesized tokens one owner may hold. Voice mode keeps at most four
/// sentences in flight per device, so this leaves room for several devices
/// while stopping one owner from filling the shared store.
const MAX_PENDING_TTS_PER_OWNER: usize = 16;
/// Age after which an unstarted token may be evicted to admit a new one.
const STALE_UNGENERATED_AFTER: Duration = Duration::from_secs(60);
const TTS_TOKEN_TTL: Duration = Duration::from_secs(10 * 60);
// Initial transfer plus three retries, matching NativeVoiceTts MAX_CLIP_ATTEMPTS.
const MAX_TTS_REPLAYS: u8 = 3;
/// Failed or abandoned syntheses after which a token is removed. Like the
/// replay budget, this is the initial attempt plus three retries, so the
/// native client's retries all reach the backend.
const MAX_TTS_FAILED_SYNTHESES: u8 = MAX_TTS_REPLAYS + 1;
const TTS_CLIP_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const TTS_CLIP_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Final wire bytes for one TTS clip, in whatever codec the config selects.
/// Cached verbatim for replays so synthesis and encoding both happen once.
#[derive(Debug, Clone)]
pub(crate) struct TtsWireAudio {
    pub(crate) bytes: Vec<u8>,
    pub(crate) content_type: String,
    pub(crate) filename: String,
}

struct PendingTts {
    text: String,
    audio: Option<TtsWireAudio>,
    created_at: Instant,
    replay_count: u8,
    generating: bool,
    binding: TtsBinding,
    destination: TtsDestination,
    owner: String,
    failed_attempts: u8,
}

/// Who a pending TTS token may synthesize for. The decryption key is never
/// stored; the binding carries only ownership and the required privacy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TtsBinding {
    /// Authenticated set-bound request.
    Set {
        owner: String,
        set_id: SetId,
        required: PrivacyLevel,
    },
    /// Authenticated request without a set identity: immutable Private.
    LegacyPrivate { owner: String },
    /// Guest request without a set identity: existing access, no guarantee.
    Guest,
}

/// Synthesis inputs captured at POST so delayed GET synthesizes the admitted
/// destination instead of a newly selected backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TtsDestination {
    pub(crate) synthesis: TtsSynthesis,
    pub(crate) codec: String,
    pub(crate) required: PrivacyLevel,
}

impl TtsDestination {
    pub(crate) fn fallback() -> Self {
        Self {
            synthesis: TtsSynthesis {
                base_url: String::new(),
                api_key: None,
                model: String::new(),
                voice: None,
                sample_rate: 0,
                allowed_providers: Vec::new(),
            },
            codec: "opus".to_string(),
            required: PrivacyLevel::NonPrivate,
        }
    }
}

pub(crate) fn normalise_tts_owner(owner: &str) -> String {
    owner.trim().to_lowercase()
}

/// Arbitration of one GET /tts_stream/{token} against the store.
pub(crate) enum BeginOutcome<'a> {
    /// Cached wire audio; the store already counted this replay.
    Cached(TtsWireAudio),
    /// First generation for this token. The store marked it generating and
    /// hands out a lease that settles the flag after synthesis.
    Begin {
        text: String,
        binding: TtsBinding,
        destination: TtsDestination,
        lease: GenerationLease<'a>,
    },
    /// Another request is already generating this token.
    Busy,
    /// Unknown or expired token.
    Missing,
    /// Replay budget spent; the entry was removed.
    Exhausted,
}

/// One synthesized clip reusable across tokens with an identical binding,
/// destination and cleaned text. Insertion order is oldest first.
struct CachedClip {
    binding: TtsBinding,
    destination: TtsDestination,
    text: String,
    audio: TtsWireAudio,
    created_at: Instant,
}

#[derive(Default)]
struct ClipCache {
    clips: VecDeque<CachedClip>,
    bytes: usize,
}

impl ClipCache {
    fn prune(&mut self) {
        self.clips
            .retain(|clip| clip.created_at.elapsed() <= TTS_CLIP_CACHE_TTL);
        self.recount();
    }

    fn recount(&mut self) {
        self.bytes = self.clips.iter().map(|clip| clip.audio.bytes.len()).sum();
    }
}

/// Token-session map with the admission/eviction policy. Each method takes
/// the lock only for its own arbitration; no lock is held across synthesis.
pub(crate) struct PendingTtsStore {
    map: RwLock<HashMap<String, PendingTts>>,
    clips: Mutex<ClipCache>,
    receipts: RwLock<crate::idempotency::OwnerReceipts<String>>,
    pub(crate) operations: crate::idempotency::InFlightOperations,
}

impl PendingTtsStore {
    pub(crate) fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
            clips: Mutex::default(),
            receipts: RwLock::default(),
            operations: crate::idempotency::InFlightOperations::default(),
        }
    }

    /// Previously synthesized audio for an identical binding, destination and
    /// cleaned text. Guests are never served from this cache.
    pub(crate) fn cached_clip(
        &self,
        binding: &TtsBinding,
        destination: &TtsDestination,
        text: &str,
    ) -> Option<TtsWireAudio> {
        if matches!(binding, TtsBinding::Guest) || text.is_empty() {
            return None;
        }
        let mut cache = self.clips.lock().expect("tts clip cache lock");
        cache.prune();
        cache
            .clips
            .iter()
            .find(|clip| {
                clip.binding == *binding && clip.destination == *destination && clip.text == text
            })
            .map(|clip| clip.audio.clone())
    }

    /// Keep a freshly synthesized clip for later identical requests. Guests,
    /// empty text and clips larger than the whole budget are not cached.
    pub(crate) fn remember_clip(
        &self,
        binding: TtsBinding,
        destination: TtsDestination,
        text: String,
        audio: &TtsWireAudio,
    ) {
        self.remember_clip_at(binding, destination, text, audio, Instant::now());
    }

    fn remember_clip_at(
        &self,
        binding: TtsBinding,
        destination: TtsDestination,
        text: String,
        audio: &TtsWireAudio,
        created_at: Instant,
    ) {
        if matches!(binding, TtsBinding::Guest)
            || text.is_empty()
            || audio.bytes.len() > TTS_CLIP_CACHE_MAX_BYTES
        {
            return;
        }
        let mut cache = self.clips.lock().expect("tts clip cache lock");
        cache.prune();
        cache.clips.retain(|clip| {
            clip.binding != binding || clip.destination != destination || clip.text != text
        });
        cache.recount();
        while cache.bytes + audio.bytes.len() > TTS_CLIP_CACHE_MAX_BYTES {
            let Some(oldest) = cache.clips.pop_front() else {
                break;
            };
            cache.bytes -= oldest.audio.bytes.len();
        }
        cache.bytes += audio.bytes.len();
        cache.clips.push_back(CachedClip {
            binding,
            destination,
            text,
            audio: audio.clone(),
            created_at,
        });
    }

    pub(crate) fn replay_admission(
        &self,
        owner: &str,
        operation: &chatbot_core::operation_receipt::OperationRequest,
    ) -> Result<Option<String>, crate::http_error::HttpError> {
        use chatbot_core::operation_receipt::{ReceiptClock, SystemReceiptClock};
        let receipts = self.receipts.read().expect("tts receipts");
        let Some((receipt, token)) = receipts.get(owner, &operation.id, SystemReceiptClock.now_secs()) else {
            return Ok(None);
        };
        if !receipt.matches(operation) {
            return Err(crate::idempotency::reused());
        }
        Ok(self.snapshot(token).map(|_| token.clone()))
    }

    pub(crate) fn record_admission(
        &self,
        owner: &str,
        operation: &chatbot_core::operation_receipt::OperationRequest,
        token: &str,
    ) {
        use chatbot_core::operation_receipt::{Receipt, ReceiptClock, ReceiptOutcome, SystemReceiptClock};
        let receipt = Receipt::new(
            operation,
            ReceiptOutcome::Applied,
            200,
            Vec::new(),
            SystemReceiptClock.now_secs(),
        );
        self.receipts
            .write()
            .expect("tts receipts")
            .insert(owner, receipt, token.into());
    }

    /// Drops every owner's admission receipts that are expired at `now`, so
    /// idle owners do not wait for the next admission's sweep.
    pub(crate) fn purge_expired_receipts(&self, now: u64) -> usize {
        self.receipts
            .write()
            .expect("tts receipts")
            .purge_expired(now)
    }

    #[cfg(test)]
    fn stored_receipts(&self, owner: &str) -> usize {
        self.receipts.read().unwrap().stored(owner)
    }

    /// Admit a fresh token. Returns false when full with nothing safe to
    /// evict. Reinserting an existing token overwrites it.
    pub(crate) fn insert(&self, token: String, text: String) -> bool {
        self.insert_bound(
            token,
            String::new(),
            text,
            TtsBinding::Guest,
            TtsDestination::fallback(),
        )
    }

    /// Admit a fresh token with its privacy binding and captured synthesis
    /// destination. Returns false when the store or the owner's share is full
    /// with nothing safe to evict.
    pub(crate) fn insert_bound(
        &self,
        token: String,
        owner: String,
        text: String,
        binding: TtsBinding,
        destination: TtsDestination,
    ) -> bool {
        let mut map = self.map.write().expect("tts lock");
        insert_pending_tts(
            &mut map,
            token,
            PendingTts {
                text,
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding,
                destination,
                owner,
                failed_attempts: 0,
            },
        )
    }

    /// Snapshot a token's binding without arbitrating generation. Callers
    /// acquire the set permit after this snapshot and then call
    /// [`begin`](Self::begin), which re-checks existence.
    pub(crate) fn snapshot(&self, token: &str) -> Option<TtsBinding> {
        let mut map = self.map.write().expect("tts lock");
        prune_pending_tts(&mut map);
        map.get(token).map(|pending| pending.binding.clone())
    }

    /// Remove all pending/cached tokens and reusable clips bound to one owned
    /// set. Called while holding that set's exclusive privacy permit during a
    /// successful mode
    /// change so stale tokens cannot synthesize under a new mode.
    pub(crate) fn invalidate_owner_set(&self, owner: &str, set_id: SetId) {
        let owner = normalise_tts_owner(owner);
        let mut map = self.map.write().expect("tts lock");
        map.retain(|_, pending| match &pending.binding {
            TtsBinding::Set {
                owner: bound,
                set_id: bound_id,
                ..
            } => bound != &owner || *bound_id != set_id,
            _ => true,
        });
        let mut cache = self.clips.lock().expect("tts clip cache lock");
        cache.clips.retain(|clip| match &clip.binding {
            TtsBinding::Set {
                owner: bound,
                set_id: bound_id,
                ..
            } => bound != &owner || *bound_id != set_id,
            _ => true,
        });
        cache.recount();
    }

    /// Arbitrate one stream request: cached audio, first generation with a
    /// lease, busy, missing or exhausted.
    pub(crate) fn begin(&self, token: &str) -> BeginOutcome<'_> {
        let mut map = self.map.write().expect("tts lock");
        prune_pending_tts(&mut map);
        let pending = match map.get_mut(token) {
            Some(pending) => pending,
            None => return BeginOutcome::Missing,
        };
        if let Some(audio) = pending.audio.clone() {
            if pending.replay_count >= MAX_TTS_REPLAYS {
                map.remove(token);
                return BeginOutcome::Exhausted;
            }
            pending.replay_count += 1;
            BeginOutcome::Cached(audio)
        } else if pending.generating {
            BeginOutcome::Busy
        } else {
            pending.generating = true;
            BeginOutcome::Begin {
                text: pending.text.clone(),
                binding: pending.binding.clone(),
                destination: pending.destination.clone(),
                lease: GenerationLease {
                    store: self,
                    token: token.to_string(),
                    active: true,
                },
            }
        }
    }

    /// Drop a token. Missing tokens are harmless; the handler still answers
    /// 204.
    pub(crate) fn cancel(&self, token: &str) {
        let mut map = self.map.write().expect("tts lock");
        map.remove(token);
    }

    fn record_failed_synthesis(&self, token: &str) {
        let mut map = self.map.write().expect("tts lock");
        settle_failed_synthesis(&mut map, token);
    }
}

/// Release the generating flag after a synthesis that cached nothing and
/// remove the token once its failure budget is spent.
fn settle_failed_synthesis(map: &mut HashMap<String, PendingTts>, token: &str) {
    if let Some(pending) = map.get_mut(token) {
        pending.generating = false;
        pending.failed_attempts = pending.failed_attempts.saturating_add(1);
        if pending.failed_attempts >= MAX_TTS_FAILED_SYNTHESES {
            map.remove(token);
        }
    }
}

/// Releases the generating flag for one in-flight synthesis. Holds only a
/// store reference and the token, never the lock, so it is safe across await.
pub(crate) struct GenerationLease<'a> {
    store: &'a PendingTtsStore,
    token: String,
    active: bool,
}

impl GenerationLease<'_> {
    /// Cache freshly encoded audio and release the flag. A token cancelled
    /// mid-generation stays gone: this never reinserts.
    pub(crate) fn complete(mut self, audio: TtsWireAudio) -> TtsWireAudio {
        self.active = false;
        let mut map = self.store.map.write().expect("tts lock");
        if let Some(pending) = map.get_mut(&self.token) {
            pending.text.clear();
            pending.audio = Some(audio.clone());
            pending.replay_count = 0;
            pending.generating = false;
        }
        audio
    }

    /// Release the flag without caching. The token stays retryable until
    /// its failure budget is spent.
    pub(crate) fn fail(mut self) {
        self.active = false;
        self.store.record_failed_synthesis(&self.token);
    }
}

impl Drop for GenerationLease<'_> {
    fn drop(&mut self) {
        if self.active {
            // A poisoned lock must not panic in Drop.
            if let Ok(mut map) = self.store.map.write() {
                settle_failed_synthesis(&mut map, &self.token);
            }
        }
    }
}

fn prune_pending_tts(map: &mut HashMap<String, PendingTts>) {
    map.retain(|_, pending| pending.created_at.elapsed() <= TTS_TOKEN_TTL);
}

fn insert_pending_tts(
    map: &mut HashMap<String, PendingTts>,
    token: String,
    pending: PendingTts,
) -> bool {
    prune_pending_tts(map);
    if !map.contains_key(&token) && !admit_for_owner(map, &pending.owner) {
        return false;
    }
    if !map.contains_key(&token) && map.len() >= MAX_PENDING_TTS {
        let oldest_cached = map
            .iter()
            .filter(|(_, pending)| pending.audio.is_some() && !pending.generating)
            .min_by_key(|(_, pending)| pending.created_at)
            .map(|(token, _)| token.clone());
        if let Some(oldest) = oldest_cached {
            map.remove(&oldest);
        } else {
            let stale_ungenerated = map
                .iter()
                .filter(|(_, pending)| {
                    pending.audio.is_none()
                        && !pending.generating
                        && pending.created_at.elapsed() >= STALE_UNGENERATED_AFTER
                })
                .min_by_key(|(_, pending)| pending.created_at)
                .map(|(token, _)| token.clone());
            if let Some(stale) = stale_ungenerated {
                map.remove(&stale);
            } else {
                return false;
            }
        }
    }
    map.insert(token, pending);
    true
}

/// Make room under the owner's share of unsynthesized tokens by evicting
/// that owner's oldest stale unstarted token. Returns false when the share is
/// full with nothing safe to evict.
fn admit_for_owner(map: &mut HashMap<String, PendingTts>, owner: &str) -> bool {
    let unsynthesized = |pending: &PendingTts| pending.owner == owner && pending.audio.is_none();
    if map.values().filter(|pending| unsynthesized(pending)).count() < MAX_PENDING_TTS_PER_OWNER {
        return true;
    }
    let stale = map
        .iter()
        .filter(|(_, pending)| {
            unsynthesized(pending)
                && !pending.generating
                && pending.created_at.elapsed() >= STALE_UNGENERATED_AFTER
        })
        .min_by_key(|(_, pending)| pending.created_at)
        .map(|(token, _)| token.clone());
    match stale {
        Some(stale) => {
            map.remove(&stale);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A distinct owner per entry, so capacity tests exercise only the
    /// global cap.
    fn unique_owner() -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        format!("owner-{}", NEXT.fetch_add(1, Ordering::Relaxed))
    }

    fn insert_owned(store: &PendingTtsStore, token: &str, owner: &str) -> bool {
        store.insert_bound(
            token.to_string(),
            owner.to_string(),
            "queued".to_string(),
            TtsBinding::Guest,
            TtsDestination::fallback(),
        )
    }

    #[test]
    fn audit_voice_failed_synthesis_budget_removes_token() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");

        for attempt in 1..=MAX_TTS_FAILED_SYNTHESES {
            let BeginOutcome::Begin { lease, .. } = store.begin("token") else {
                panic!("failed attempt {attempt} must stay retryable");
            };
            lease.fail();
        }
        assert!(
            matches!(store.begin("token"), BeginOutcome::Missing),
            "a token whose syntheses keep failing must be removed"
        );
    }

    #[test]
    fn audit_voice_abandoned_syntheses_count_toward_failure_budget() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");

        for attempt in 1..=MAX_TTS_FAILED_SYNTHESES {
            let begun = store.begin("token");
            assert!(
                matches!(begun, BeginOutcome::Begin { .. }),
                "abandoned attempt {attempt} must stay retryable"
            );
            drop(begun);
        }
        assert!(matches!(store.begin("token"), BeginOutcome::Missing));
    }

    #[test]
    fn audit_voice_success_after_failures_keeps_replay_budget() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");
        for _ in 1..MAX_TTS_FAILED_SYNTHESES {
            let BeginOutcome::Begin { lease, .. } = store.begin("token") else {
                panic!("token must stay retryable within the failure budget");
            };
            lease.fail();
        }
        let BeginOutcome::Begin { lease, .. } = store.begin("token") else {
            panic!("last attempt within the budget must begin");
        };
        lease.complete(test_audio(&[1]));
        for replay in 1..=MAX_TTS_REPLAYS {
            assert!(
                matches!(store.begin("token"), BeginOutcome::Cached(_)),
                "replay {replay} must serve cached audio"
            );
        }
    }

    #[test]
    fn audit_voice_per_owner_cap_rejects_without_affecting_other_owners() {
        let store = PendingTtsStore::new();
        for index in 0..MAX_PENDING_TTS_PER_OWNER {
            assert!(insert_owned(&store, &format!("flood-{index}"), "guest:flood"));
        }
        assert!(
            !insert_owned(&store, "flood-over", "guest:flood"),
            "an owner past its share must be rejected"
        );
        for index in 0..MAX_PENDING_TTS_PER_OWNER {
            assert!(
                store.snapshot(&format!("flood-{index}")).is_some(),
                "the owner's queued tokens must not be evicted"
            );
        }
        assert!(
            insert_owned(&store, "other", "user:other"),
            "another owner must still be admitted"
        );
    }

    #[test]
    fn audit_voice_per_owner_cap_ignores_synthesized_tokens() {
        let store = PendingTtsStore::new();
        for index in 0..MAX_PENDING_TTS_PER_OWNER {
            let token = format!("done-{index}");
            assert!(insert_owned(&store, &token, "user:voice"));
            let BeginOutcome::Begin { lease, .. } = store.begin(&token) else {
                panic!("first stream must start generation");
            };
            lease.complete(test_audio(&[1]));
        }
        assert!(
            insert_owned(&store, "next", "user:voice"),
            "played sentences must not count toward the owner's queue"
        );
    }

    #[test]
    fn audit_voice_per_owner_cap_evicts_owner_stale_unstarted_token() {
        let mut map = HashMap::new();
        let pending = |owner: &str, age: Duration| PendingTts {
            text: "queued".to_string(),
            audio: None,
            created_at: Instant::now() - age,
            replay_count: 0,
            generating: false,
            binding: TtsBinding::Guest,
            destination: TtsDestination::fallback(),
            owner: owner.to_string(),
            failed_attempts: 0,
        };
        map.insert("other-stale".to_string(), pending("guest:other", Duration::from_secs(5 * 60)));
        map.insert("stale".to_string(), pending("guest:flood", Duration::from_secs(2 * 60)));
        for index in 1..MAX_PENDING_TTS_PER_OWNER {
            map.insert(format!("fresh-{index}"), pending("guest:flood", Duration::ZERO));
        }

        assert!(insert_pending_tts(&mut map, "new".to_string(), pending("guest:flood", Duration::ZERO)));
        assert!(!map.contains_key("stale"), "the owner's stale token makes room");
        assert!(map.contains_key("other-stale"), "other owners' tokens are untouched");
        assert!(map.contains_key("new"));
    }

    #[test]
    fn pending_tts_capacity_does_not_evict_oldest_pending_entry() {
        let mut map = HashMap::new();
        for index in 0..MAX_PENDING_TTS {
            let token = format!("token-{index}");
            map.insert(
                token,
                PendingTts {
                    text: "queued".to_string(),
                    audio: None,
                    created_at: Instant::now(),
                    replay_count: 0,
                    generating: false,
                    binding: TtsBinding::Guest,
                    destination: TtsDestination::fallback(),
                    owner: unique_owner(),
                    failed_attempts: 0,
                },
            );
        }
        let oldest = map
            .iter()
            .min_by_key(|(_, pending)| pending.created_at)
            .map(|(token, _)| token.clone())
            .expect("full map has an oldest entry");

        let inserted = insert_pending_tts(
            &mut map,
            "new-token".to_string(),
            PendingTts {
                text: "new".to_string(),
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        assert_eq!(map.len(), MAX_PENDING_TTS);
        assert!(!inserted);
        assert!(
            map.contains_key(&oldest),
            "a queued token must not be silently evicted when the cap is full"
        );
        assert!(
            !map.contains_key("new-token"),
            "a new token must be rejected when no safe cache entry can be evicted"
        );
    }

    #[test]
    fn prune_pending_tts_removes_only_expired_entries() {
        let now = Instant::now();
        let mut map = HashMap::new();
        map.insert(
            "expired".to_string(),
            PendingTts {
                text: "old".to_string(),
                audio: None,
                created_at: now - Duration::from_secs(11 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        map.insert(
            "fresh".to_string(),
            PendingTts {
                text: "fresh".to_string(),
                audio: None,
                created_at: now - Duration::from_secs(9 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        map.insert(
            "recent".to_string(),
            PendingTts {
                text: "recent".to_string(),
                audio: None,
                created_at: now,
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        prune_pending_tts(&mut map);

        assert!(
            !map.contains_key("expired"),
            "entry older than the 10m TTL must be pruned"
        );
        assert!(
            map.contains_key("fresh"),
            "entry within the 10m TTL must be kept"
        );
        assert!(map.contains_key("recent"), "recent entry must be kept");
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn insert_pending_tts_prunes_expired_to_make_room() {
        let now = Instant::now();
        let mut map = HashMap::new();
        for index in 0..(MAX_PENDING_TTS - 1) {
            map.insert(
                format!("fresh-{index}"),
                PendingTts {
                    text: "queued".to_string(),
                    audio: None,
                    created_at: Instant::now(),
                    replay_count: 0,
                    generating: false,
                    binding: TtsBinding::Guest,
                    destination: TtsDestination::fallback(),
                    owner: unique_owner(),
                    failed_attempts: 0,
                },
            );
        }
        map.insert(
            "expired-slot".to_string(),
            PendingTts {
                text: "old".to_string(),
                audio: None,
                created_at: now - Duration::from_secs(11 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);

        let inserted = insert_pending_tts(
            &mut map,
            "new-token".to_string(),
            PendingTts {
                text: "new".to_string(),
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        assert!(
            inserted,
            "an expired entry must be pruned to admit the new token"
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);
        assert!(!map.contains_key("expired-slot"));
        assert!(map.contains_key("new-token"));
    }

    #[test]
    fn insert_pending_tts_evicts_oldest_cached_before_stale_ungenerated() {
        let now = Instant::now();
        let mut map = HashMap::new();
        for index in 0..(MAX_PENDING_TTS - 3) {
            map.insert(
                format!("fresh-{index}"),
                PendingTts {
                    text: "queued".to_string(),
                    audio: None,
                    created_at: Instant::now(),
                    replay_count: 0,
                    generating: false,
                    binding: TtsBinding::Guest,
                    destination: TtsDestination::fallback(),
                    owner: unique_owner(),
                    failed_attempts: 0,
                },
            );
        }
        map.insert(
            "cached-old".to_string(),
            PendingTts {
                text: String::new(),
                audio: Some(TtsWireAudio {
                    bytes: vec![1, 2, 3],
                    content_type: "audio/wav".to_string(),
                    filename: "tts.wav".to_string(),
                }),
                created_at: now - Duration::from_secs(5 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        map.insert(
            "cached-new".to_string(),
            PendingTts {
                text: String::new(),
                audio: Some(TtsWireAudio {
                    bytes: vec![4, 5, 6],
                    content_type: "audio/wav".to_string(),
                    filename: "tts.wav".to_string(),
                }),
                created_at: now - Duration::from_secs(4 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        map.insert(
            "stale-queued".to_string(),
            PendingTts {
                text: "queued".to_string(),
                audio: None,
                created_at: now - Duration::from_secs(2 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);

        let inserted = insert_pending_tts(
            &mut map,
            "new-token".to_string(),
            PendingTts {
                text: "new".to_string(),
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        assert!(inserted);
        assert!(
            !map.contains_key("cached-old"),
            "oldest cached clip must be evicted first"
        );
        assert!(
            map.contains_key("cached-new"),
            "newer cached clip must be retained"
        );
        assert!(
            map.contains_key("stale-queued"),
            "stale ungenerated entry must be retained when a cached clip is evictable"
        );
        assert!(map.contains_key("new-token"));
        assert_eq!(map.len(), MAX_PENDING_TTS);
    }

    #[test]
    fn insert_pending_tts_evicts_stale_ungenerated_when_no_cached_available() {
        let now = Instant::now();
        let mut map = HashMap::new();
        for index in 0..(MAX_PENDING_TTS - 1) {
            map.insert(
                format!("fresh-{index}"),
                PendingTts {
                    text: "queued".to_string(),
                    audio: None,
                    created_at: Instant::now(),
                    replay_count: 0,
                    generating: false,
                    binding: TtsBinding::Guest,
                    destination: TtsDestination::fallback(),
                    owner: unique_owner(),
                    failed_attempts: 0,
                },
            );
        }
        map.insert(
            "stale-queued".to_string(),
            PendingTts {
                text: "queued".to_string(),
                audio: None,
                created_at: now - Duration::from_secs(2 * 60),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);

        let inserted = insert_pending_tts(
            &mut map,
            "new-token".to_string(),
            PendingTts {
                text: "new".to_string(),
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        assert!(
            inserted,
            "stale ungenerated entry must be evicted when no cached clip exists"
        );
        assert!(!map.contains_key("stale-queued"));
        assert!(map.contains_key("new-token"));
        assert_eq!(map.len(), MAX_PENDING_TTS);
    }

    #[test]
    fn insert_pending_tts_never_evicts_generating_entries() {
        let now = Instant::now();
        let mut map = HashMap::new();
        for index in 0..(MAX_PENDING_TTS - 2) {
            map.insert(
                format!("fresh-{index}"),
                PendingTts {
                    text: "queued".to_string(),
                    audio: None,
                    created_at: Instant::now(),
                    replay_count: 0,
                    generating: false,
                    binding: TtsBinding::Guest,
                    destination: TtsDestination::fallback(),
                    owner: unique_owner(),
                    failed_attempts: 0,
                },
            );
        }
        map.insert(
            "generating-old".to_string(),
            PendingTts {
                text: "queued".to_string(),
                audio: None,
                created_at: now - Duration::from_secs(5 * 60),
                replay_count: 0,
                generating: true,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        map.insert(
            "generating-cached".to_string(),
            PendingTts {
                text: String::new(),
                audio: Some(TtsWireAudio {
                    bytes: vec![1, 2, 3],
                    content_type: "audio/wav".to_string(),
                    filename: "tts.wav".to_string(),
                }),
                created_at: now - Duration::from_secs(5 * 60),
                replay_count: 0,
                generating: true,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);

        let inserted = insert_pending_tts(
            &mut map,
            "new-token".to_string(),
            PendingTts {
                text: "new".to_string(),
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        assert!(
            !inserted,
            "generating entries must never be evicted to make room"
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);
        assert!(map.contains_key("generating-old"));
        assert!(map.contains_key("generating-cached"));
        assert!(!map.contains_key("new-token"));
    }

    #[test]
    fn insert_pending_tts_overwrites_existing_token_when_full() {
        let mut map = HashMap::new();
        for index in 0..MAX_PENDING_TTS {
            map.insert(
                format!("token-{index}"),
                PendingTts {
                    text: "queued".to_string(),
                    audio: None,
                    created_at: Instant::now(),
                    replay_count: 0,
                    generating: false,
                    binding: TtsBinding::Guest,
                    destination: TtsDestination::fallback(),
                    owner: unique_owner(),
                    failed_attempts: 0,
                },
            );
        }
        assert_eq!(map.len(), MAX_PENDING_TTS);

        let inserted = insert_pending_tts(
            &mut map,
            "token-0".to_string(),
            PendingTts {
                text: "replaced".to_string(),
                audio: None,
                created_at: Instant::now(),
                replay_count: 0,
                generating: false,
                binding: TtsBinding::Guest,
                destination: TtsDestination::fallback(),
                owner: unique_owner(),
                failed_attempts: 0,
            },
        );

        assert!(
            inserted,
            "reinserting an existing token must succeed even when full"
        );
        assert_eq!(map.len(), MAX_PENDING_TTS);
        assert_eq!(
            map.get("token-0").expect("overwritten token present").text,
            "replaced"
        );
    }

    fn insert_text(store: &PendingTtsStore, token: &str, text: &str) {
        assert!(
            store.insert(token.to_string(), text.to_string()),
            "admission must succeed in test setup"
        );
    }

    fn test_audio(bytes: &[u8]) -> TtsWireAudio {
        TtsWireAudio {
            bytes: bytes.to_vec(),
            content_type: "audio/wav".to_string(),
            filename: "tts.wav".to_string(),
        }
    }

    #[test]
    fn second_begin_while_generating_is_busy() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");

        let first = store.begin("token");
        assert!(
            matches!(first, BeginOutcome::Begin { .. }),
            "first stream must start generation"
        );

        assert!(
            matches!(store.begin("token"), BeginOutcome::Busy),
            "concurrent stream must be rejected while generation is in flight"
        );
    }

    #[test]
    fn dropped_lease_resets_generating_without_caching() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");

        let first = store.begin("token");
        assert!(
            matches!(first, BeginOutcome::Begin { .. }),
            "first stream must start generation"
        );
        drop(first);

        let retry = store.begin("token");
        if let BeginOutcome::Begin { text, .. } = retry {
            assert_eq!(text, "hello", "dropped generation must stay retryable");
        } else {
            panic!("dropped lease must release the token for a new generation");
        }
    }

    #[test]
    fn completed_lease_caches_audio_for_replay() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");

        let first = store.begin("token");
        let BeginOutcome::Begin { text, lease, .. } = first else {
            panic!("first stream must start generation");
        };
        assert_eq!(text, "hello");
        let audio = lease.complete(test_audio(&[1, 2, 3]));

        let outcome = store.begin("token");
        if let BeginOutcome::Cached(replayed) = outcome {
            assert_eq!(replayed.bytes, audio.bytes);
            assert_eq!(replayed.content_type, audio.content_type);
            assert_eq!(replayed.filename, audio.filename);
        } else {
            panic!("completed generation must serve cached audio");
        }
    }

    #[test]
    fn cached_clip_replays_three_times_then_expires() {
        let store = PendingTtsStore::new();
        insert_text(&store, "token", "hello");

        let first = store.begin("token");
        let BeginOutcome::Begin { lease, .. } = first else {
            panic!("first stream must start generation");
        };
        lease.complete(test_audio(&[9]));

        for replay in 1..=3 {
            assert!(
                matches!(store.begin("token"), BeginOutcome::Cached(_)),
                "replay {replay} of 3 must serve cached audio"
            );
        }
        assert!(
            matches!(store.begin("token"), BeginOutcome::Exhausted),
            "fourth replay must exhaust the budget"
        );
        assert!(
            matches!(store.begin("token"), BeginOutcome::Missing),
            "exhausted token must be gone"
        );
    }

    #[test]
    fn leases_settled_after_cancel_never_reinsert_the_token() {
        let store = PendingTtsStore::new();
        insert_text(&store, "completed", "hello");
        insert_text(&store, "dropped", "hello");

        let first = store.begin("completed");
        let BeginOutcome::Begin { lease, .. } = first else {
            panic!("first stream must start generation");
        };
        let second = store.begin("dropped");
        assert!(
            matches!(second, BeginOutcome::Begin { .. }),
            "second stream must start generation"
        );

        store.cancel("completed");
        store.cancel("dropped");

        lease.complete(test_audio(&[1]));
        drop(second);

        assert!(
            matches!(store.begin("completed"), BeginOutcome::Missing),
            "completing a cancelled token must not reinsert it"
        );
        assert!(
            matches!(store.begin("dropped"), BeginOutcome::Missing),
            "dropping a cancelled lease must not reinsert it"
        );
        store.cancel("completed");
    }

    #[test]
    fn independent_stores_do_not_share_tokens() {
        let first = PendingTtsStore::new();
        let second = PendingTtsStore::new();
        insert_text(&first, "token", "hello");

        assert!(
            matches!(second.begin("token"), BeginOutcome::Missing),
            "a token admitted elsewhere must be unknown here"
        );
        assert!(
            matches!(first.begin("token"), BeginOutcome::Begin { .. }),
            "admission must stay visible in its own store"
        );
    }

    fn op(i: usize) -> chatbot_core::operation_receipt::OperationRequest {
        chatbot_core::operation_receipt::OperationRequest::new(
            chatbot_core::operation_receipt::OperationId::parse(&format!("op-{i:016}")).unwrap(),
            "/tts",
            &serde_json::json!({}),
        )
    }

    #[test]
    fn audit_r3_purge_drops_expired_tts_receipts_of_absent_owners() {
        use chatbot_core::operation_receipt::{Receipt, ReceiptClock, ReceiptOutcome, SystemReceiptClock, RECEIPT_TTL_SECS};
        let store = PendingTtsStore::new();
        let now = SystemReceiptClock.now_secs();
        insert_text(&store, "live-token", "kept");
        store.record_admission("user:live", &op(1), "live-token");
        let expired = Receipt::new(&op(2), ReceiptOutcome::Applied, 200, Vec::new(), now - RECEIPT_TTL_SECS);
        store.receipts.write().unwrap().insert("guest:gone", expired, "gone-token".into());
        assert_eq!(store.stored_receipts("guest:gone"), 1);

        assert_eq!(store.purge_expired_receipts(now), 1);
        assert_eq!(store.stored_receipts("guest:gone"), 0);
        assert_eq!(store.receipts.read().unwrap().owner_count(), 1, "absent owner must leave memory");
        assert_eq!(store.replay_admission("user:live", &op(1)).unwrap().as_deref(), Some("live-token"));
    }

    #[test]
    fn tts_receipts_are_capped_per_owner_without_touching_other_owners() {
        let store = PendingTtsStore::new();
        insert_text(&store, "other-token", "kept");
        store.record_admission("user:other", &op(0), "other-token");
        for i in 0..10_000 {
            store.record_admission("guest:flood", &op(i), &format!("flood-{i}"));
        }
        insert_text(&store, "flood-9999", "latest");
        assert!(store.stored_receipts("guest:flood") <= crate::idempotency::MAX_RECEIPTS_PER_OWNER);
        assert_eq!(store.stored_receipts("user:other"), 1);
        assert_eq!(store.replay_admission("user:other", &op(0)).unwrap().as_deref(), Some("other-token"));
        assert_eq!(store.replay_admission("guest:flood", &op(9_999)).unwrap().as_deref(), Some("flood-9999"));
    }

    fn set_binding(owner: &str, set_id: SetId, required: PrivacyLevel) -> TtsBinding {
        TtsBinding::Set {
            owner: owner.to_string(),
            set_id,
            required,
        }
    }

    fn clip_destination(voice: &str) -> TtsDestination {
        let mut destination = TtsDestination::fallback();
        destination.synthesis.base_url = "http://voice.test/v1".to_string();
        destination.synthesis.voice = Some(voice.to_string());
        destination.required = PrivacyLevel::Standard;
        destination
    }

    #[test]
    fn clip_cache_hits_only_identical_binding_destination_and_text() {
        let store = PendingTtsStore::new();
        let set = SetId::new();
        let binding = set_binding("alice", set, PrivacyLevel::Standard);
        let destination = clip_destination("af_heart");
        store.remember_clip(binding.clone(), destination.clone(), "Hello.".to_string(), &test_audio(&[7, 8]));

        let hit = store
            .cached_clip(&binding, &destination, "Hello.")
            .expect("identical request must hit");
        assert_eq!(hit.bytes, vec![7, 8]);

        assert!(store.cached_clip(&binding, &destination, "Hello!").is_none(), "different text");
        for other in [
            set_binding("bob", set, PrivacyLevel::Standard),
            set_binding("alice", SetId::new(), PrivacyLevel::Standard),
            set_binding("alice", set, PrivacyLevel::NonPrivate),
            TtsBinding::LegacyPrivate { owner: "alice".to_string() },
        ] {
            assert!(store.cached_clip(&other, &destination, "Hello.").is_none(), "{other:?}");
        }
        let mut other_codec = destination.clone();
        other_codec.codec = "wav".to_string();
        let mut other_required = destination.clone();
        other_required.required = PrivacyLevel::Private;
        for other in [clip_destination("alloy"), other_codec, other_required] {
            assert!(store.cached_clip(&binding, &other, "Hello.").is_none(), "different destination");
        }
    }

    #[test]
    fn clip_cache_never_stores_or_serves_guests_or_empty_text() {
        let store = PendingTtsStore::new();
        let destination = clip_destination("af_heart");
        store.remember_clip(TtsBinding::Guest, destination.clone(), "Hello.".to_string(), &test_audio(&[1]));
        assert!(store.cached_clip(&TtsBinding::Guest, &destination, "Hello.").is_none());
        assert!(store.clips.lock().unwrap().clips.is_empty(), "guest clip must not be stored");

        let binding = TtsBinding::LegacyPrivate { owner: "alice".to_string() };
        store.remember_clip(binding.clone(), destination.clone(), String::new(), &test_audio(&[0]));
        assert!(store.cached_clip(&binding, &destination, "").is_none());
        assert!(store.clips.lock().unwrap().clips.is_empty(), "silence clip must not be stored");
    }

    #[test]
    fn clip_cache_expires_after_ttl_from_insertion() {
        let store = PendingTtsStore::new();
        let binding = TtsBinding::LegacyPrivate { owner: "alice".to_string() };
        let destination = clip_destination("af_heart");
        let now = Instant::now();
        store.remember_clip_at(binding.clone(), destination.clone(), "old".to_string(), &test_audio(&[1]), now - Duration::from_secs(31 * 60));
        store.remember_clip_at(binding.clone(), destination.clone(), "fresh".to_string(), &test_audio(&[2]), now - Duration::from_secs(29 * 60));

        assert!(store.cached_clip(&binding, &destination, "old").is_none(), "expired clip must miss");
        assert!(store.cached_clip(&binding, &destination, "fresh").is_some(), "clip within TTL must hit");
        let cache = store.clips.lock().unwrap();
        assert_eq!(cache.clips.len(), 1, "expired clip must be pruned");
        assert_eq!(cache.bytes, 1);
    }

    #[test]
    fn clip_cache_evicts_oldest_first_and_skips_oversize_clips() {
        let store = PendingTtsStore::new();
        let binding = TtsBinding::LegacyPrivate { owner: "alice".to_string() };
        let destination = clip_destination("af_heart");
        let quarter = vec![0_u8; TTS_CLIP_CACHE_MAX_BYTES / 4];
        for text in ["one", "two", "three", "four"] {
            store.remember_clip(binding.clone(), destination.clone(), text.to_string(), &test_audio(&quarter));
        }
        assert_eq!(store.clips.lock().unwrap().bytes, TTS_CLIP_CACHE_MAX_BYTES);

        store.remember_clip(binding.clone(), destination.clone(), "five".to_string(), &test_audio(&[1]));
        assert!(store.cached_clip(&binding, &destination, "one").is_none(), "oldest clip must be evicted");
        for text in ["two", "three", "four", "five"] {
            assert!(store.cached_clip(&binding, &destination, text).is_some(), "{text} must be retained");
        }

        let oversize = vec![0_u8; TTS_CLIP_CACHE_MAX_BYTES + 1];
        store.remember_clip(binding.clone(), destination.clone(), "huge".to_string(), &test_audio(&oversize));
        assert!(store.cached_clip(&binding, &destination, "huge").is_none(), "oversize clip must not be cached");
        for text in ["two", "three", "four", "five"] {
            assert!(store.cached_clip(&binding, &destination, text).is_some(), "oversize clip must not evict {text}");
        }
        assert!(store.clips.lock().unwrap().bytes <= TTS_CLIP_CACHE_MAX_BYTES);
    }

    #[test]
    fn invalidate_owner_set_clears_only_matching_clips() {
        let store = PendingTtsStore::new();
        let destination = clip_destination("af_heart");
        let set = SetId::new();
        let other_set = SetId::new();
        let target = set_binding("alice", set, PrivacyLevel::Standard);
        let target_other_level = set_binding("alice", set, PrivacyLevel::NonPrivate);
        let kept = [
            set_binding("alice", other_set, PrivacyLevel::Standard),
            set_binding("bob", set, PrivacyLevel::Standard),
            TtsBinding::LegacyPrivate { owner: "alice".to_string() },
        ];
        for binding in [&target, &target_other_level].into_iter().chain(kept.iter()) {
            store.remember_clip(binding.clone(), destination.clone(), "Hello.".to_string(), &test_audio(&[3]));
        }

        store.invalidate_owner_set(" Alice ", set);

        assert!(store.cached_clip(&target, &destination, "Hello.").is_none());
        assert!(store.cached_clip(&target_other_level, &destination, "Hello.").is_none());
        for binding in &kept {
            assert!(store.cached_clip(binding, &destination, "Hello.").is_some(), "{binding:?}");
        }
        assert_eq!(store.clips.lock().unwrap().bytes, kept.len());
    }
}
