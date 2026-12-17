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

