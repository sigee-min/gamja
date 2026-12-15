//! Pure in-memory byte quota separating local in-flight staging from reconciled durable stripes.
//!
//! Keeping `inflight` (uncommitted local staging/reservations on this gateway) strictly separate
//! from `durable` (cluster-wide bytes committed on `quota#00..63` stripes) — and ordering
//! periodic durable stripe reconciliation against local durable commits/refunds via
//! `durable_epoch` + `pending_durable_ops` — guarantees that:
//! - Durable refunds and cross-gateway stripe reconciliations never subtract from live local
//!   in-flight staging bytes.
//! - A stale `read_quota` snapshot taken before a local commit cannot overwrite the newer
//!   `durable` counter (no lost increment).
//! - A `read_quota` snapshot taken while a local commit has updated stripes but not yet run
//!   `commit_durable` cannot apply and cause a double count.

use parking_lot::Mutex;
use s3s::S3Result;

#[derive(Default)]
struct QuotaCounters {
    durable: u64,
    inflight: u64,
    /// Monotonically incremented whenever a local durable commit/refund begins or ends.
    durable_epoch: u64,
    /// Number of in-progress local durable stripe mutations awaiting local counter handoff.
    pending_durable_ops: usize,
}

/// RAII guard marking a local durable stripe mutation + counter handoff window.
///
/// While any `DurableOpGuard` is live, periodic `reconcile_durable` snapshots are fenced
/// from overwriting `durable`, preventing both lost increments and double-counting.
pub(crate) struct DurableOpGuard<'a> {
    quota: &'a Quota,
}

impl Drop for DurableOpGuard<'_> {
    fn drop(&mut self) {
        let mut c = self.quota.counters.lock();
        c.pending_durable_ops = c.pending_durable_ops.saturating_sub(1);
        c.durable_epoch = c.durable_epoch.wrapping_add(1);
    }
}

pub(crate) struct Quota {
    counters: Mutex<QuotaCounters>,
    limit: u64,
}

impl Quota {
    pub(crate) fn with_used(durable_bytes: u64, limit: u64) -> model::Result<Self> {
        if durable_bytes > limit {
            return Err(model::Error::ResourceExhausted(
                "S3 staging quota already exceeds configured limit"
                    .to_owned()
                    .into(),
            ));
        }
        Ok(Self {
            counters: Mutex::new(QuotaCounters {
                durable: durable_bytes,
                inflight: 0,
                durable_epoch: 0,
                pending_durable_ops: 0,
            }),
            limit,
        })
    }

    #[cfg(test)]
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            counters: Mutex::new(QuotaCounters::default()),
            limit,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn used(&self) -> u64 {
        let c = self.counters.lock();
        c.durable.saturating_add(c.inflight)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn inflight(&self) -> u64 {
        self.counters.lock().inflight
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn durable(&self) -> u64 {
        self.counters.lock().durable
    }

    /// Reserve local in-flight staging bytes before committing to durable quota stripes.
    pub(crate) fn reserve(&self, bytes: u64) -> S3Result<()> {
        let mut c = self.counters.lock();
        let next = c
            .durable
            .checked_add(c.inflight)
            .and_then(|total| total.checked_add(bytes))
            .filter(|total| *total <= self.limit)
            .ok_or_else(|| s3s::s3_error!(SlowDown, "Staging quota exhausted"))?;
        let _ = next;
        c.inflight = c.inflight.saturating_add(bytes);
        Ok(())
    }

    /// Release local in-flight staging bytes (never touches `durable`).
    pub(crate) fn release(&self, bytes: u64) {
        let mut c = self.counters.lock();
        c.inflight = c.inflight.saturating_sub(bytes);
    }

    /// Begin a local durable stripe mutation + handoff window.
    pub(crate) fn begin_durable_op(&self) -> DurableOpGuard<'_> {
        let mut c = self.counters.lock();
        c.pending_durable_ops += 1;
        c.durable_epoch = c.durable_epoch.wrapping_add(1);
        DurableOpGuard { quota: self }
    }

    /// Atomically transfer `from_inflight` caller-owned bytes out of `inflight` and add
    /// `total_durable` bytes (`>= from_inflight`) to `durable`, without ever touching
    /// `inflight` bytes owned by other live requests.
    pub(crate) fn commit_durable(&self, from_inflight: u64, total_durable: u64) {
        let mut c = self.counters.lock();
        debug_assert!(from_inflight <= total_durable);
        debug_assert!(from_inflight <= c.inflight);
        c.inflight = c.inflight.saturating_sub(from_inflight);
        c.durable = c.durable.saturating_add(total_durable);
        c.durable_epoch = c.durable_epoch.wrapping_add(1);
    }

    /// Release durable bytes after a committed stripe decrement (never touches `inflight`).
    pub(crate) fn release_durable(&self, bytes: u64) {
        let mut c = self.counters.lock();
        c.durable = c.durable.saturating_sub(bytes);
        c.durable_epoch = c.durable_epoch.wrapping_add(1);
    }

    /// Capture the current `durable_epoch` before reading durable stripes, or return `None`
    /// if a local durable mutation is currently in progress.
    pub(crate) fn begin_reconcile(&self) -> Option<u64> {
        let c = self.counters.lock();
        (c.pending_durable_ops == 0).then_some(c.durable_epoch)
    }

    /// Apply an authoritative `read_quota` snapshot ONLY if no local durable mutation ran
    /// since `begin_reconcile()` captured `start_epoch` (never touches `inflight`).
    pub(crate) fn finish_reconcile(&self, start_epoch: u64, observed_durable: u64) -> bool {
        let mut c = self.counters.lock();
        if c.pending_durable_ops == 0 && c.durable_epoch == start_epoch {
            c.durable = observed_durable;
            true
        } else {
            false
        }
    }
}
