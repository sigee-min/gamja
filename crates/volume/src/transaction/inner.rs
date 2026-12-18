//! `Store::Inner`, verified lock-order hierarchy, admission state, and RAII permits.

use std::{
    collections::BTreeSet,
    sync::{
        Arc, Condvar, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use arc_swap::{ArcSwap, ArcSwapOption};
use model::{OrderedMutex, OrderedMutexGuard};

use crate::{
    Error, Result,
    budget::{Budget, Class},
    device::{Group, SnapshotReader},
};

use super::{
    admission::{self, NodeJournalAdmission},
    cache, delta_overlay,
    epoch::{EPOCH_SHARDS, PaddedEpochShard, ReadViewRegistry},
    pins::{PinHandle, SnapshotPinPolicy},
    queue,
    reclaim::PendingFreeQueue,
};

/// Verified strictly-ascending lock-order hierarchy for `Store::Inner`.
pub(crate) const LOCK_LEVEL_DELTA_OVERLAY: u8 = 5;
pub(crate) const LOCK_LEVEL_GROUP: u8 = 10;
pub(crate) const LOCK_LEVEL_ADMISSION: u8 = 20;
pub(crate) const LOCK_LEVEL_PENDING_FREE: u8 = 30;
pub(crate) const LOCK_LEVEL_PIN_POLICY: u8 = 40;

pub(crate) struct PublishedView {
    pub(crate) reader: SnapshotReader,
    pub(crate) filter: Arc<crate::tree::filter::PrefixFilter>,
}

#[cfg(test)]
pub(crate) type EmbeddedInitHook = Arc<dyn Fn(u16) + Send + Sync>;

pub(crate) struct JournalBackings {
    pub segments: [OnceLock<Arc<crate::journal::Segments>>; crate::journal::DEVICES],
    /// Per-shard serialization locks acquired in strictly ascending shard order
    /// across embedded shard binding checks, lane header initialization, and
    /// checkpoint publication. Always acquired outside `Store::Inner` ordered locks.
    pub(crate) init_locks: [parking_lot::Mutex<()>; crate::journal::DEVICES],
    #[cfg(test)]
    pub(crate) init_after_prepare: parking_lot::Mutex<Option<EmbeddedInitHook>>,
    #[cfg(test)]
    pub(crate) init_lock_contended: parking_lot::Mutex<Option<EmbeddedInitHook>>,
    pub(crate) approved_backings: OnceLock<BTreeSet<String>>,
    pub(super) node_admission: OnceLock<Arc<NodeJournalAdmission>>,
}

#[cfg(test)]
#[allow(dead_code)]
impl JournalBackings {
    pub(crate) fn set_init_after_prepare(&self, hook: Option<EmbeddedInitHook>) {
        *self.init_after_prepare.lock() = hook;
    }

    pub(crate) fn run_init_after_prepare(&self, shard: u16) {
        let hook = self.init_after_prepare.lock().clone();
        if let Some(hook) = hook {
            hook(shard);
        }
    }

    pub(crate) fn set_init_lock_contended(&self, hook: Option<EmbeddedInitHook>) {
        *self.init_lock_contended.lock() = hook;
    }

    pub(crate) fn run_init_lock_contended(&self, shard: u16) {
        let hook = self.init_lock_contended.lock().clone();
        if let Some(hook) = hook {
            hook(shard);
        }
    }
}

pub(crate) struct ReadState {
    pub(crate) published: ArcSwapOption<PublishedView>,
    pub(crate) filter_state: parking_lot::Mutex<Arc<crate::tree::filter::PrefixFilter>>,
    pub(crate) views: Arc<ReadViewRegistry>,
    /// Sharded EBR epoch read-guard: physical snapshot reads hold their thread's shard read lock
    /// while checking `SnapshotPin::revoked`; pin revocation acquires and releases write locks
    /// across all 64 shards so no revoked snapshot can have an in-flight physical read when
    /// segments are reclaimed.
    pub(crate) epoch: [PaddedEpochShard; EPOCH_SHARDS],
    pub(crate) pin_policy: OrderedMutex<LOCK_LEVEL_PIN_POLICY, SnapshotPinPolicy>,
}

pub(crate) struct ReclaimState {
    /// Closed segments verified unreachable at `retired_at` generation, awaiting epoch advancement.
    pub(crate) pending_free: OrderedMutex<LOCK_LEVEL_PENDING_FREE, PendingFreeQueue>,
    pub(crate) pending_free_count: AtomicU64,
    /// Minimum `retired_at` generation currently present in `pending_free`, or `0` when empty.
    pub(crate) min_retired_at: AtomicU64,
    pub(crate) last_pending_free_segments: AtomicU64,
    #[cfg(test)]
    pub(crate) eligibility_scan_steps: AtomicU64,
}

pub(crate) struct Inner {
    pub(super) decision_clock: std::sync::Arc<dyn model::time::Clock>,
    pub(crate) journal: JournalBackings,
    pub metrics: crate::telemetry::Metrics,
    pub(crate) delta_overlay: delta_overlay::DeltaOverlayManager,
    pub group: OrderedMutex<LOCK_LEVEL_GROUP, Group>,
    pub(crate) cached_stats: ArcSwap<crate::device::Stats>,
    pub(crate) reads: ReadState,
    pub budget: Budget,
    pub cache: Arc<cache::Cache>,
    pub admission: OrderedMutex<LOCK_LEVEL_ADMISSION, Admission>,
    pub(crate) reclaim: ReclaimState,
    pub(crate) logical_key_reads: model::CachePadded<AtomicU64>,
    pub(crate) read_sample_seq: model::CachePadded<AtomicU64>,
    pub changed: Condvar,
    pub fenced: AtomicBool,
    pub(crate) reserve_exhausted: AtomicBool,
    pub id: [u8; 16],
    pub(crate) block_container: Arc<crate::block_container::BlockContainer>,
    pub(super) _metadata_pair_lease: Option<crate::budget::Lease>,
}

impl Inner {
    #[inline]
    pub(crate) fn count_key_reads(&self, count: u64) {
        self.logical_key_reads
            .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn reserve(&self, bytes: usize, class: Class) -> Result<crate::budget::Lease> {
        let effective = if class == Class::General {
            crate::budget::io_budget_class()
        } else {
            class
        };
        self.budget.reserve(bytes, effective)
    }

    pub(crate) fn lock_group(&self) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_GROUP, Group>> {
        self.group.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn try_lock_group(
        &self,
    ) -> Result<Option<OrderedMutexGuard<'_, LOCK_LEVEL_GROUP, Group>>> {
        match self.group.try_lock() {
            Ok(guard) => Ok(Some(guard)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => {
                self.fenced.store(true, Ordering::Release);
                Err(lock_error())
            }
        }
    }

    pub(crate) fn lock_admission(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_ADMISSION, Admission>> {
        self.admission.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn lock_pending_free(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_PENDING_FREE, PendingFreeQueue>> {
        self.reclaim.pending_free.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(crate) fn clear_pending_free(&self) -> Result<()> {
        let mut queue = self.lock_pending_free()?;
        queue.clear();
        self.reclaim.pending_free_count.store(0, Ordering::Release);
        self.reclaim.min_retired_at.store(0, Ordering::Release);
        Ok(())
    }

    pub(crate) fn lock_pin_policy(
        &self,
    ) -> Result<OrderedMutexGuard<'_, LOCK_LEVEL_PIN_POLICY, SnapshotPinPolicy>> {
        self.reads.pin_policy.lock().map_err(|_| {
            self.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }
}

pub(crate) struct Admission {
    pub draining: bool,
    /// Terminal drain settlement (overlay apply + Group commit) completed. The only proof
    /// that offline maintenance may run; `draining` alone means admission is merely closed.
    pub(super) drained: bool,
    pub(super) collecting: bool,
    pub(super) last_capacity_sweep: Option<u64>,
    pub writers: usize,
    pub overlay_writers: usize,
    pub exclusive_cow_writer: bool,
    pub cow_waiters: usize,
    pub overlay_waiters: usize,
    pub journal_appends: usize,
    pub(super) journal_slots: Option<usize>,
    read_views: Arc<ReadViewRegistry>,
    pub waiters: usize,
    pub(super) queue: Box<queue::CommitQueue>,
    pub(super) journal_waiters: usize,
}

impl Admission {
    pub(super) fn new(read_views: Arc<ReadViewRegistry>) -> Self {
        Self {
            draining: false,
            drained: false,
            collecting: false,
            last_capacity_sweep: None,
            writers: 0,
            overlay_writers: 0,
            exclusive_cow_writer: false,
            cow_waiters: 0,
            overlay_waiters: 0,
            journal_appends: 0,
            journal_slots: None,
            read_views,
            waiters: 0,
            queue: Box::new(queue::CommitQueue::new_unleased()),
            journal_waiters: 0,
        }
    }

    pub(crate) fn set_draining(&mut self) {
        self.draining = true;
        self.read_views.set_draining();
    }

    pub(crate) fn try_start_collection(&mut self) -> bool {
        if self.is_closed() || !self.is_idle_non_view() {
            return false;
        }
        if !self.read_views.try_start_collecting() {
            return false;
        }
        self.collecting = true;
        self.writers = 1;
        true
    }

    fn finish_collection(&mut self) {
        self.collecting = false;
        self.writers -= 1;
        self.read_views.finish_collecting();
    }

    pub(super) fn is_closed(&self) -> bool {
        self.draining || self.collecting
    }

    fn is_idle_non_view(&self) -> bool {
        self.writers == 0
            && self.overlay_writers == 0
            && self.journal_appends == 0
            && self.waiters == 0
            && self.cow_waiters == 0
            && self.overlay_waiters == 0
            && self.journal_waiters == 0
            && !self.exclusive_cow_writer
    }

    pub(super) fn is_idle(&self) -> bool {
        self.is_idle_non_view() && self.read_views.active_views() == 0
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Writer,
    Journal,
    View,
    Collection,
}

/// RAII session guard for shared WAL overlay writers, mutually exclusive with external CoW
/// `volume::Transaction` writers (`begin_write` / `begin_write_wait`).
pub struct OverlayWriteGuard<'a> {
    pub(super) store: &'a super::Store,
    pub(super) active: bool,
}

impl Drop for OverlayWriteGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let inner = &self.store.inner;
        if let Ok(mut admission) = inner.lock_admission() {
            admission.overlay_writers -= 1;
            if admission.overlay_writers == 0
                && (admission.draining || admission.cow_waiters != 0 || admission.waiters != 0)
            {
                inner.changed.notify_all();
            }
        } else {
            inner.changed.notify_all();
        }
    }
}

pub(crate) struct Permit {
    // Return the local slot before waking the next user of the node slot.
    pub(super) _local: AdmissionLease,
    pub(super) shared: Option<admission::NodeJournalPermit>,
}

impl Permit {
    pub(super) fn new(inner: Arc<Inner>, kind: Kind) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind,
                exclusive_cow_writer: false,
                noop: false,
                view_pin: None,
                writer: matches!(kind, Kind::Writer)
                    .then(queue::probe::WriterProbe::admitted)
                    .flatten(),
            },
            shared: None,
        }
    }

    pub(super) fn new_cow_writer(inner: Arc<Inner>) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind: Kind::Writer,
                exclusive_cow_writer: true,
                noop: false,
                view_pin: None,
                writer: queue::probe::WriterProbe::admitted(),
            },
            shared: None,
        }
    }

    pub(super) fn new_flush_writer(inner: Arc<Inner>) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind: Kind::Writer,
                exclusive_cow_writer: false,
                noop: false,
                view_pin: None,
                writer: None,
            },
            shared: None,
        }
    }

    pub(super) fn noop(inner: Arc<Inner>) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind: Kind::Writer,
                exclusive_cow_writer: false,
                noop: true,
                view_pin: None,
                writer: None,
            },
            shared: None,
        }
    }

    pub(crate) fn new_view(inner: Arc<Inner>, pin: PinHandle) -> Self {
        Self {
            _local: AdmissionLease {
                inner,
                kind: Kind::View,
                exclusive_cow_writer: false,
                noop: false,
                view_pin: Some(pin),
                writer: None,
            },
            shared: None,
        }
    }
}

pub(super) struct AdmissionLease {
    inner: Arc<Inner>,
    kind: Kind,
    exclusive_cow_writer: bool,
    noop: bool,
    view_pin: Option<PinHandle>,
    pub(super) writer: Option<Box<queue::probe::WriterProbe>>,
}

impl Drop for AdmissionLease {
    fn drop(&mut self) {
        if self.noop {
            return;
        }
        if matches!(self.kind, Kind::View) {
            if let Some(pin) = self.view_pin.take()
                && self.inner.reads.views.release_view(&pin)
            {
                // Drain waits on `changed` while holding the admission mutex; acquire it before notifying.
                let _admission = self.inner.lock_admission();
                self.inner.changed.notify_all();
            }
            return;
        }
        let Ok(mut admission) = self.inner.lock_admission() else {
            self.inner.changed.notify_all();
            if matches!(self.kind, Kind::Collection)
                && let Some(node) = self.inner.journal.node_admission.get()
            {
                node.notify_owner_waiters(&self.inner);
            }
            return;
        };
        match self.kind {
            Kind::Writer => {
                admission.writers -= 1;
                if self.exclusive_cow_writer {
                    admission.exclusive_cow_writer = false;
                }
            }
            Kind::Journal => admission.journal_appends -= 1,
            Kind::View => unreachable!("handled by lock-free ReadViewRegistry fast path"),
            Kind::Collection => admission.finish_collection(),
        };
        let released = self
            .writer
            .as_ref()
            .map(|_| model::io::trace::monotonic_ns());
        // Writers do not wait for views. Drain does, and registers under this same mutex.
        if admission.draining
            || matches!(self.kind, Kind::Collection)
            || (matches!(self.kind, Kind::Writer)
                && (admission.waiters != 0
                    || admission.cow_waiters != 0
                    || admission.overlay_waiters != 0))
            || (matches!(self.kind, Kind::Journal)
                && admission.journal_waiters != 0
                && self.inner.journal.node_admission.get().is_none())
        {
            self.inner.changed.notify_all();
        }
        drop(admission);
        if matches!(self.kind, Kind::Collection)
            && let Some(node) = self.inner.journal.node_admission.get()
        {
            node.notify_owner_waiters(&self.inner);
        }
        if let Some((writer, released)) = self.writer.as_ref().zip(released) {
            writer.released(self.inner.id, released);
        }
    }
}

pub(crate) fn fenced() -> Error {
    Error::outcome_unknown("raw store is fenced; reopen the Group before writing")
}

pub(crate) fn lock_error() -> Error {
    Error::ResourceExhausted("raw store lock is poisoned".into())
}

pub(crate) fn reserve_working(inner: &Inner) -> Result<crate::budget::Lease> {
    reserve_working_in(&inner.budget)
}

/// Lease the fixed tree and backend working allowance every tree write holds.
pub(crate) fn reserve_working_in(budget: &Budget) -> Result<crate::budget::Lease> {
    budget.reserve(
        crate::tree::WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
        crate::budget::io_budget_class(),
    )
}

/// Lease the per-mutation scratch `Tree::apply_batch` requests for `count` mutations
/// above the [`reserve_working_in`] allowance the caller already holds.
///
/// The single authority for batch scratch leasing: every `Tree::apply_batch` caller on
/// a Store (transaction commit, drained overlay flush, startup overlay recovery) holds
/// this lease for the duration of the batch.
pub(crate) fn reserve_batch_scratch(budget: &Budget, count: usize) -> Result<crate::budget::Lease> {
    let additional = crate::tree::Tree::batch_working_bytes(count)?
        .checked_sub(crate::tree::WORKING_BYTES)
        .ok_or_else(crate::budget::exhausted)?;
    budget.reserve(additional, crate::budget::io_budget_class())
}
