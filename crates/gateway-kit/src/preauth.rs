//! Lock-free process-wide byte budget and RAII lease shared by pre-auth buffers,
//! HTTP body budgeting, and gateway staging memory reserves.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Lock-free aggregate byte budget paired with RAII [`PreAuthLease`] reservations so
/// cancellations, timeouts, errors, and disconnects always release every reserved byte.
#[derive(Debug)]
pub struct PreAuthMemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl PreAuthMemoryBudget {
    /// Construct an aggregate byte budget capped at `limit` bytes.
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

    /// Alias of [`Self::used`] for HTTP body budget callers.
    pub fn in_use(&self) -> usize {
        self.used()
    }

    /// Remaining unreserved bytes currently available.
    pub fn available(&self) -> usize {
        self.limit.saturating_sub(self.used())
    }

    /// Create an empty RAII lease bound to this budget.
    pub fn lease(self: &Arc<Self>) -> PreAuthLease {
        PreAuthLease {
            budget: Arc::clone(self),
            reserved: 0,
        }
    }

    /// Alias of [`Self::lease`] for HTTP body budget callers.
    pub fn empty_guard(self: &Arc<Self>) -> PreAuthLease {
        self.lease()
    }

    /// Atomically reserve `bytes` from the aggregate budget, returning an RAII lease.
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<PreAuthLease> {
        let mut lease = self.lease();
        lease.try_reserve(bytes).then_some(lease)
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

    /// Alias of [`Self::try_reserve`] for HTTP body budget guards.
    pub fn try_grow(&mut self, additional: usize) -> bool {
        self.try_reserve(additional)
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
            let prev = self.budget.used.fetch_sub(to_release, Ordering::AcqRel);
            debug_assert!(prev >= to_release, "byte budget underflow");
        }
    }

    /// Release reservation down to `target` bytes (no-op if already at or below it).
    pub fn shrink_to(&mut self, target: usize) {
        if target < self.reserved {
            self.release(self.reserved - target);
        }
    }
}

impl Drop for PreAuthLease {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}
