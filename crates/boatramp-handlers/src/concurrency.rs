//! `KeyedSemaphores` — the one audited home for the "lazily-created per-key concurrency semaphore"
//! pattern that recurs across the serve / stream / consumer paths.
//!
//! Before this type, `Mutex<HashMap<String, Arc<Semaphore>>>` was open-coded in several places
//! (per-site, per-scope, per-consumer gates). Each copy re-implemented the same discipline, which is
//! exactly the kind of thing that rots when the next copy drops a subtlety. Folding them onto one type
//! puts the invariant in a single reviewable place:
//!
//! 1. **The `std::sync::Mutex` is NEVER held across an `.await`.** [`gate`](KeyedSemaphores::gate) is
//!    synchronous: it takes the map lock only for a get/insert (microseconds), clones out the
//!    `Arc<Semaphore>`, and drops the guard. The caller then `try_acquire`s or `acquire().await`s on
//!    the returned `Arc` OUTSIDE the lock. `std::sync::Mutex` (not `tokio::sync::Mutex`) is therefore
//!    the correct choice — there is no guard-across-await to reason about, and it is faster.
//! 2. **The entry is rebuilt when the effective cap changes**, so a config reload that changes a
//!    `max_concurrency`-style knob actually takes effect (the older open-coded `or_insert_with` gates
//!    silently ignored cap changes until a restart — this type fixes that uniformly).
//! 3. **Growth is bounded by the KEY SET, and entries are never evicted.** That is safe ONLY for keys
//!    drawn from a bounded, trusted space (a site / scope / consumer name / component hash — all
//!    config- or deploy-derived). Do **not** key this on untrusted/unbounded input (a client IP, a
//!    guest-supplied name): it would grow without bound. For an untrusted key, use a self-cleaning
//!    counter that removes its entry at zero (see the server's per-IP stream counter) or a
//!    capacity-bounded `LruCache`. For a bounded-but-CHURNING key (a component content hash, which
//!    changes on every deploy), use [`ReapingKeyedSemaphores`], which removes a key once its last
//!    permit/waiter is gone.
//!
//! A rebuild on cap-change leaves any permits already handed out against the OLD semaphore
//! outstanding, so the effective concurrency can transiently exceed the new cap until those drop —
//! bounded and self-correcting, matching the prior `ConsumerGates` behavior.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::sync::Semaphore;

/// A set of lazily-created per-key concurrency semaphores. See the module docs for the invariant.
///
/// Keys MUST come from a bounded, trusted space (never a client IP or guest-supplied string) — the
/// map does not evict.
#[derive(Default)]
pub struct KeyedSemaphores(Mutex<HashMap<String, (usize, Arc<Semaphore>)>>);

impl KeyedSemaphores {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// The `Arc<Semaphore>` for `key`, sized `cap` (floored at 1). If an entry exists with the same
    /// effective cap it is reused; if the cap changed (a config reload) the entry is rebuilt at the
    /// new size. Synchronous and cheap — the lock is held only for the map get/insert, never across an
    /// `.await`. The caller decides the acquire discipline:
    ///
    /// - non-blocking shed (a hard cap → 503): `gate(..).try_acquire_owned()`;
    /// - blocking admission (queue the excess cheaply): `gate(..).acquire_owned().await`.
    pub fn gate(&self, key: &str, cap: usize) -> Arc<Semaphore> {
        let cap = cap.max(1);
        let mut map = self.0.lock().unwrap();
        match map.get(key) {
            Some((c, s)) if *c == cap => Arc::clone(s),
            _ => {
                let s = Arc::new(Semaphore::new(cap));
                map.insert(key.to_string(), (cap, Arc::clone(&s)));
                s
            }
        }
    }

    /// Number of distinct keys currently tracked (for observability / tests).
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// Whether no keys are tracked yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

type ReapingMap = HashMap<String, ReapingEntry>;

struct ReapingEntry {
    cap: usize,
    sem: Arc<Semaphore>,
    /// Live [`KeyedPermit`]s for this key — holding a permit OR still waiting for one. Mutated only
    /// under the map lock, so "remove at zero" is race-free.
    tickets: usize,
}

/// A **self-cleaning** set of per-key semaphores for keys whose population CHURNS (a component
/// content hash changes on every deploy), where [`KeyedSemaphores`]' never-evict rule would grow the
/// map without bound across deploys.
///
/// The only way in is [`acquire_owned`](Self::acquire_owned), which registers a ticket under the map
/// lock BEFORE awaiting; the returned [`KeyedPermit`] deregisters on drop and removes the key once
/// its last ticket (holder or waiter) is gone — also when a WAITING future is cancelled, since the
/// ticket lives in that future. Because tickets are counted under the lock (never inferred from an
/// `Arc` strong count), a concurrent acquirer either sees the live entry (and shares its semaphore)
/// or finds it removed and creates a fresh one with no other ticket — two live semaphores for one
/// key exist only across a cap change, exactly as in [`KeyedSemaphores`].
///
/// Deliberately a separate type with no `gate()` escape hatch: handing out a bare `Arc<Semaphore>`
/// that is not ticket-counted would let a reap strand it.
#[derive(Default, Clone)]
pub struct ReapingKeyedSemaphores(Arc<Mutex<ReapingMap>>);

/// A permit from [`ReapingKeyedSemaphores::acquire_owned`]. Releases the permit and deregisters its
/// ticket (removing the key at zero) on drop.
#[must_use = "the permit is released as soon as it is dropped"]
pub struct KeyedPermit {
    map: Arc<Mutex<ReapingMap>>,
    key: String,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl ReapingKeyedSemaphores {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Wait for a permit on `key`'s semaphore, sized `cap` (floored at 1; rebuilt if the cap
    /// changed). The map lock is held only for the synchronous register step, never across the await.
    pub async fn acquire_owned(&self, key: &str, cap: usize) -> KeyedPermit {
        let cap = cap.max(1);
        let sem = {
            let mut map = self.0.lock().unwrap();
            let entry = map.entry(key.to_string()).or_insert_with(|| ReapingEntry {
                cap,
                sem: Arc::new(Semaphore::new(cap)),
                tickets: 0,
            });
            if entry.cap != cap {
                entry.cap = cap;
                entry.sem = Arc::new(Semaphore::new(cap));
            }
            entry.tickets += 1;
            Arc::clone(&entry.sem)
        };
        // Registered before the await: if this future is dropped while waiting, `ticket` drops with it
        // and deregisters, so a cancelled waiter can never strand an entry.
        let mut ticket = KeyedPermit {
            map: Arc::clone(&self.0),
            key: key.to_string(),
            permit: None,
        };
        ticket.permit = Some(
            sem.acquire_owned()
                .await
                .expect("a keyed semaphore is never closed"),
        );
        ticket
    }

    /// Number of distinct keys currently tracked (each has at least one live ticket).
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// Whether no key is tracked (no live permit or waiter anywhere).
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Drop for KeyedPermit {
    fn drop(&mut self) {
        // Release the permit first so a queued waiter on the same entry is admitted.
        drop(self.permit.take());
        let mut map = self.map.lock().unwrap();
        if let Some(entry) = map.get_mut(&self.key) {
            entry.tickets -= 1;
            if entry.tickets == 0 {
                map.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reaping_removes_the_key_when_the_last_permit_drops() {
        let gates = ReapingKeyedSemaphores::new();
        let a = gates.acquire_owned("k", 2).await;
        let b = gates.acquire_owned("k", 2).await;
        assert_eq!(gates.len(), 1);
        drop(a);
        assert_eq!(gates.len(), 1, "a live holder keeps the key");
        drop(b);
        assert!(gates.is_empty(), "the key is reaped once no ticket remains");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reaping_still_bounds_concurrency_and_ends_empty() {
        let gates = ReapingKeyedSemaphores::new();
        let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let peak = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..64 {
            let (gates, live, peak) = (gates.clone(), live.clone(), peak.clone());
            tasks.push(tokio::spawn(async move {
                let _p = gates
                    .acquire_owned(if i % 2 == 0 { "a" } else { "b" }, 1)
                    .await;
                let now = live.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                peak.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                tokio::task::yield_now().await;
                live.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert!(
            peak.load(std::sync::atomic::Ordering::SeqCst) <= 2,
            "cap 1 per key, two keys"
        );
        assert!(gates.is_empty(), "every key reaped after its flights end");
    }

    #[tokio::test]
    async fn a_cancelled_waiter_does_not_strand_the_key() {
        let gates = ReapingKeyedSemaphores::new();
        let held = gates.acquire_owned("k", 1).await;
        // A waiter that is cancelled (timed out) while queued behind `held`.
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(20),
            gates.acquire_owned("k", 1),
        )
        .await;
        assert!(waited.is_err(), "the waiter was still queued");
        drop(held);
        assert!(
            gates.is_empty(),
            "the cancelled waiter deregistered its ticket"
        );
    }

    #[test]
    fn same_key_same_cap_reuses_the_semaphore() {
        let gates = KeyedSemaphores::new();
        let a = gates.gate("k", 4);
        let b = gates.gate("k", 4);
        assert!(Arc::ptr_eq(&a, &b), "same (key, cap) must reuse the Arc");
        assert_eq!(a.available_permits(), 4);
        assert_eq!(gates.len(), 1);
    }

    #[test]
    fn distinct_keys_are_independent() {
        let gates = KeyedSemaphores::new();
        let a = gates.gate("a", 2);
        let b = gates.gate("b", 2);
        assert!(!Arc::ptr_eq(&a, &b));
        assert_eq!(gates.len(), 2);
    }

    #[test]
    fn cap_change_rebuilds_the_entry() {
        let gates = KeyedSemaphores::new();
        let a = gates.gate("k", 2);
        let b = gates.gate("k", 5);
        assert!(
            !Arc::ptr_eq(&a, &b),
            "a changed cap must rebuild the semaphore"
        );
        assert_eq!(b.available_permits(), 5);
        // The old Arc still reflects its own (old) size — outstanding permits against it stay valid.
        assert_eq!(a.available_permits(), 2);
        assert_eq!(gates.len(), 1);
    }

    #[test]
    fn cap_is_floored_at_one() {
        let gates = KeyedSemaphores::new();
        assert_eq!(gates.gate("k", 0).available_permits(), 1);
    }

    #[tokio::test]
    async fn gate_result_is_acquirable_without_holding_the_map_lock() {
        // The returned Arc is awaited OUTSIDE gate(), so acquiring never touches the map lock.
        let gates = KeyedSemaphores::new();
        let sem = gates.gate("k", 1);
        let _permit = sem.clone().acquire_owned().await.unwrap();
        // A second gate() call for the same key still returns promptly (lock is free).
        assert!(Arc::ptr_eq(&gates.gate("k", 1), &sem));
    }
}
