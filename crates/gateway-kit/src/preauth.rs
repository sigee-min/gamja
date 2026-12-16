//! Lock-free process-wide memory budget for unauthenticated pre-auth connection buffers.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Lock-free aggregate memory budget shared across concurrent unauthenticated connections.
///
/// Paired with RAII [`PreAuthLease`] reservations so cancellations, timeouts, errors, and
/// disconnects always release every reserved byte.
#[derive(Debug)]
pub struct PreAuthMemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl PreAuthMemoryBudget {
    /// Construct an aggregate pre-auth byte budget capped at `limit` bytes.
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    /// Configured aggregate limit in bytes.
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes currently reserved across active leases.
    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    /// Create an empty RAII lease bound to this budget.
    pub fn lease(self: &Arc<Self>) -> PreAuthLease {
        PreAuthLease {
            budget: Arc::clone(self),
            reserved: 0,
        }
    }
}

/// Owned RAII reservation against a [`PreAuthMemoryBudget`]; releases all remaining
/// reserved bytes on drop.
#[derive(Debug)]
pub struct PreAuthLease {
    budget: Arc<PreAuthMemoryBudget>,
    reserved: usize,
}

impl PreAuthLease {
    /// Bytes currently held by this lease.
    pub const fn reserved(&self) -> usize {
        self.reserved
    }

    /// Atomically reserve `bytes` more from the shared budget. Fails closed (returning
    /// `false`, reservation unchanged) on overflow or when `used + bytes > limit`.
    #[must_use]
    pub fn try_reserve(&mut self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let updated = self
            .budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(bytes)
                    .filter(|&next| next <= self.budget.limit)
            });
        if updated.is_ok() {
            self.reserved += bytes;
            true
        } else {
            false
        }
    }

    /// Resize this lease's reservation to exactly `target` bytes. Growth fails closed
    /// (returning `false`, reservation unchanged) if it would exceed the shared limit;
    /// shrinking always succeeds.
    #[must_use]
    pub fn try_resize(&mut self, target: usize) -> bool {
        if target <= self.reserved {
            self.shrink_to(target);
            true
        } else {
            self.try_reserve(target - self.reserved)
        }
    }

    /// Release up to `bytes` from this lease (clamped to [`Self::reserved`]).
    pub fn release(&mut self, bytes: usize) {
        let to_release = bytes.min(self.reserved);
        if to_release > 0 {
            self.reserved -= to_release;
            self.budget.used.fetch_sub(to_release, Ordering::AcqRel);
        }
    }

    /// Release reservation down to `target` bytes (no-op if already at or below it).
    pub fn shrink_to(&mut self, target: usize) {
        if target < self.reserved {
            self.release(self.reserved - target);
        }
    }

    /// Release every byte currently held by this lease.
    pub fn release_all(&mut self) {
        self.shrink_to(0);
    }
}

impl Drop for PreAuthLease {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::PreAuthMemoryBudget;
    use std::{
        sync::{
            Arc, Barrier,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[test]
    fn reserve_resize_shrink_overflow_and_drop_accounting() {
        let budget = Arc::new(PreAuthMemoryBudget::new(1024));
        assert_eq!(budget.limit(), 1024);
        assert_eq!(budget.used(), 0);

        let mut lease_a = budget.lease();
        assert!(lease_a.try_reserve(0));
        assert_eq!(lease_a.reserved(), 0);
        assert!(lease_a.try_reserve(600));
        assert_eq!(lease_a.reserved(), 600);
        assert_eq!(budget.used(), 600);

        // Overflow and over-limit fail closed without mutating state.
        assert!(!lease_a.try_reserve(usize::MAX));
        assert!(!lease_a.try_reserve(425));
        assert_eq!(lease_a.reserved(), 600);
        assert_eq!(budget.used(), 600);

        // Resize up within limit and down below current reservation.
        assert!(lease_a.try_resize(900));
        assert_eq!(lease_a.reserved(), 900);
        assert_eq!(budget.used(), 900);
        assert!(!lease_a.try_resize(1025));
        assert_eq!(lease_a.reserved(), 900);
        assert!(lease_a.try_resize(300));
        assert_eq!(lease_a.reserved(), 300);
        assert_eq!(budget.used(), 300);

        // Partial release and clamped over-release.
        lease_a.release(100);
        assert_eq!(lease_a.reserved(), 200);
        assert_eq!(budget.used(), 200);
        lease_a.release(500);
        assert_eq!(lease_a.reserved(), 0);
        assert_eq!(budget.used(), 0);

        assert!(lease_a.try_resize(1024));
        drop(lease_a);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn concurrent_threads_respect_limit_and_drain_to_zero() {
        const THREADS: usize = 8;
        const LIMIT: usize = 1024;
        const CHUNK: usize = 256;

        let budget = Arc::new(PreAuthMemoryBudget::new(LIMIT));
        let barrier = Arc::new(Barrier::new(THREADS));
        let live_grants = Arc::new(AtomicUsize::new(0));
        let peak_grants = Arc::new(AtomicUsize::new(0));

        std::thread::scope(|scope| {
            for _ in 0..THREADS {
                let budget = Arc::clone(&budget);
                let barrier = Arc::clone(&barrier);
                let live_grants = Arc::clone(&live_grants);
                let peak_grants = Arc::clone(&peak_grants);
                scope.spawn(move || {
                    barrier.wait();
                    for round in 0..200 {
                        let mut lease = budget.lease();
                        if lease.try_reserve(CHUNK) {
                            let cur = live_grants.fetch_add(CHUNK, Ordering::SeqCst) + CHUNK;
                            peak_grants.fetch_max(cur, Ordering::SeqCst);
                            assert!(budget.used() <= LIMIT);
                            if round % 2 == 0 {
                                let grew = lease.try_resize(CHUNK * 2);
                                if grew {
                                    let cur2 =
                                        live_grants.fetch_add(CHUNK, Ordering::SeqCst) + CHUNK;
                                    peak_grants.fetch_max(cur2, Ordering::SeqCst);
                                    assert!(budget.used() <= LIMIT);
                                    live_grants.fetch_sub(CHUNK, Ordering::SeqCst);
                                    lease.shrink_to(CHUNK);
                                }
                            }
                            live_grants.fetch_sub(CHUNK, Ordering::SeqCst);
                            lease.release_all();
                        }
                    }
                });
            }
        });

        assert!(peak_grants.load(Ordering::SeqCst) <= LIMIT);
        assert!(peak_grants.load(Ordering::SeqCst) > 0);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn releases_budget_on_future_cancellation_and_errors() {
        let budget = Arc::new(PreAuthMemoryBudget::new(512));

        // 1. Cancellation (timeout dropping an in-flight future holding a lease).
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let cancel_budget = Arc::clone(&budget);
        let cancelled = tokio::time::timeout(Duration::from_millis(25), async move {
            let mut lease = cancel_budget.lease();
            assert!(lease.try_reserve(512));
            let _ = entered_tx.send(());
            std::future::pending::<()>().await;
            drop(lease);
        });
        let (res, entered) = tokio::join!(cancelled, entered_rx);
        assert!(entered.is_ok());
        assert!(res.is_err(), "future must time out and be cancelled");
        assert_eq!(
            budget.used(),
            0,
            "cancelled future must release its pre-auth lease"
        );

        // 2. Error return via `?` after partial reservation.
        let failing = |budget: &Arc<PreAuthMemoryBudget>| -> Result<(), &'static str> {
            let mut lease = budget.lease();
            assert!(lease.try_reserve(384));
            assert_eq!(budget.used(), 384);
            if !lease.try_reserve(256) {
                return Err("budget exhausted");
            }
            Ok(())
        };
        assert_eq!(failing(&budget), Err("budget exhausted"));
        assert_eq!(
            budget.used(),
            0,
            "error path must release partial reservation"
        );

        // 3. Full budget is immediately reusable by subsequent callers.
        let mut next = budget.lease();
        assert!(next.try_reserve(512));
        assert_eq!(budget.used(), 512);
    }
}
