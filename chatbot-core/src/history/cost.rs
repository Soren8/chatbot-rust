//! Per-thread counts of sealed history blobs opened, for cost-bound tests.
//!
//! Counters are thread-local so concurrently running tests do not observe
//! each other; a `current_thread` runtime keeps a request on one thread.
//! Work moved to another thread (such as `spawn_blocking`) runs under
//! [`carry`] and its counts are added back with [`absorb`] on the awaiting
//! thread.

use std::cell::Cell;

thread_local! {
    static PAIRS: Cell<u64> = const { Cell::new(0) };
    static IMAGES: Cell<u64> = const { Cell::new(0) };
    static THUMBS: Cell<u64> = const { Cell::new(0) };
    static POLICIES: Cell<u64> = const { Cell::new(0) };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobOpens {
    pub pairs: u64,
    pub images: u64,
    pub thumbs: u64,
}

/// Return this thread's counts since the last call and reset them.
pub fn take_blob_opens() -> BlobOpens {
    BlobOpens {
        pairs: PAIRS.with(|c| c.replace(0)),
        images: IMAGES.with(|c| c.replace(0)),
        thumbs: THUMBS.with(|c| c.replace(0)),
    }
}

/// Return this thread's sealed set-policy opens since the last call and reset.
pub fn take_policy_opens() -> u64 {
    POLICIES.with(|c| c.replace(0))
}

/// Every counter, carried from a worker thread back to the awaiting thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct Carried {
    opens: BlobOpens,
    policies: u64,
}

fn take_all() -> Carried {
    Carried { opens: take_blob_opens(), policies: take_policy_opens() }
}

fn add(carried: Carried) {
    PAIRS.with(|c| c.set(c.get() + carried.opens.pairs));
    IMAGES.with(|c| c.set(c.get() + carried.opens.images));
    THUMBS.with(|c| c.set(c.get() + carried.opens.thumbs));
    POLICIES.with(|c| c.set(c.get() + carried.policies));
}

/// Run `f` and return only the opens it made on this thread. Counts already
/// on the thread are neither included nor lost.
pub fn carry<T>(f: impl FnOnce() -> T) -> (T, Carried) {
    let before = take_all();
    let value = f();
    let during = take_all();
    add(before);
    (value, during)
}

/// Add opens counted on another thread to this thread's counters.
pub fn absorb(carried: Carried) {
    add(carried);
}

pub(crate) fn pair_opened() {
    PAIRS.with(|c| c.set(c.get() + 1));
}

pub(crate) fn image_opened() {
    IMAGES.with(|c| c.set(c.get() + 1));
}

pub(crate) fn thumb_opened() {
    THUMBS.with(|c| c.set(c.get() + 1));
}

pub(crate) fn policy_opened() {
    POLICIES.with(|c| c.set(c.get() + 1));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carry_moves_only_the_closures_opens_to_the_awaiting_thread() {
        let _ = take_all();
        let (_, carried) = std::thread::spawn(|| {
            image_opened();
            carry(|| {
                pair_opened();
                thumb_opened();
                policy_opened();
            })
        })
        .join()
        .unwrap();
        pair_opened();
        absorb(carried);
        assert_eq!(take_blob_opens(), BlobOpens { pairs: 2, images: 0, thumbs: 1 });
        assert_eq!(take_policy_opens(), 1);
    }

    #[test]
    fn carry_keeps_counts_already_on_the_thread() {
        let _ = take_all();
        image_opened();
        let (_, carried) = carry(thumb_opened);
        assert_eq!(take_blob_opens(), BlobOpens { pairs: 0, images: 1, thumbs: 0 });
        absorb(carried);
        assert_eq!(take_blob_opens(), BlobOpens { pairs: 0, images: 0, thumbs: 1 });
    }
}
