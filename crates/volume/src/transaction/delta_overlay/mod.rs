//! Approval-backed sorted write-back delta overlay with lock-free multi-tier reads,
//! `MemoryLease`-bounded buffering, background CoW B+Tree merge, and RPO=0 WAL recovery.

mod bg_flush;
mod claims;
pub use claims::PageReserve;
pub(crate) use claims::{EpochClaim, PageClaims};
mod commit;
mod deadline;
pub use deadline::DeadlineReceipt;
mod flush;
mod group_commit;
mod guard;
mod snapshot;
mod state;
mod writer;

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use model::{LockDomain, OrderedMutex};

use super::{Inner, LOCK_LEVEL_DELTA_OVERLAY, lock_error, overlay_wal::OverlayWal};
use crate::{
    Error, Limits, Result,
    budget::{Budget, Class},
    device::Group,
    tree::{
        self, Tree,
        demand::{Demand, Plan},
    },
};

pub(crate) use bg_flush::BgFlushOwner;
pub(crate) use snapshot::{OverlayExportCursor, OverlaySnapshot};
use state::DeltaOverlayState;

pub const DEFAULT_KV_COMMIT_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const ENTRY_OVERHEAD_BYTES: usize = 64;
pub(super) const HOT_CLONE_CAP: usize = 64;
pub(super) const RUN_FANOUT: usize = 4;
pub(super) const MAX_RUNS: usize = 6;
pub(super) const DEFAULT_FLUSH_WAIT: Duration = Duration::from_secs(30);
const SOFT_WATERMARK_DEN: usize = 4;

pub(super) fn soft_flush_watermark_bytes(threshold: usize) -> usize {
    if threshold == 0 {
        return 0;
    }
    // 75% soft watermark relative to `flush_threshold_bytes`.
    (threshold - (threshold / SOFT_WATERMARK_DEN)).max(1)
}

/// Statistics returned after flushing the sorted write-back delta overlay into the COW B+Tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OverlayFlushStats {
    pub flushed_ops: usize,
    pub flushed_bytes: usize,
    pub generation: u64,
}

/// One KV write submission: its operations and the staged resources that it owns until the
/// commit border.
pub struct KvWrite<'a> {
    pub ops: &'a [KvOp<'a>],
    pub held: crate::CommitGuards,
}

impl<'a, T: AsRef<[KvOp<'a>]> + ?Sized> From<&'a T> for KvWrite<'a> {
    fn from(ops: &'a T) -> Self {
        Self {
            ops: ops.as_ref(),
            held: crate::CommitGuards::new(),
        }
    }
}

/// Durability classification of a failed overlay KV commit for external resource guards.
#[derive(Debug)]
pub enum KvCommitFailure {
    /// Definitely rejected before any byte of this batch reached the WAL or CoW commit.
    /// External staged resources (such as `SlabPort` extents) can be safely rolled back.
    RejectedBeforeDurability(Error),
    /// Failed at or after the durability boundary; recovery may replay this batch.
    /// External staged resources must be retained so replayed metadata remains readable.
    MayBeDurable(Error),
}

impl KvCommitFailure {
    pub fn error(&self) -> &Error {
        match self {
            Self::RejectedBeforeDurability(err) | Self::MayBeDurable(err) => err,
        }
    }

    pub fn into_error(self) -> Error {
        match self {
            Self::RejectedBeforeDurability(err) | Self::MayBeDurable(err) => err,
        }
    }

    pub fn may_be_durable(&self) -> bool {
        matches!(self, Self::MayBeDurable(_))
    }

    pub(super) fn duplicate(&self) -> Self {
        match self {
            Self::RejectedBeforeDurability(err) => Self::RejectedBeforeDurability(err.duplicate()),
            Self::MayBeDurable(err) => Self::MayBeDurable(err.duplicate()),
        }
    }
}

/// Single KV mutation operation admitted via `Store::commit_kv_ops` into the
/// write-back delta overlay or CoW B+Tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvOp<'a> {
    Put(&'a [u8], &'a [u8]),
    Delete(&'a [u8]),
}

/// Atomic precondition checked against committed state before applying [`KvOp`] mutations in
/// [`crate::Store::commit_kv_ops_checked`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvGuard<'a> {
    /// Key must not exist in the committed store.
    Absent(&'a [u8]),
    /// Key's committed value must equal the given bytes.
    Equal(&'a [u8], &'a [u8]),
}

impl<'a> KvGuard<'a> {
    pub(super) fn key(self) -> &'a [u8] {
        match self {
            Self::Absent(key) | Self::Equal(key, _) => key,
        }
    }

    pub(super) fn validate(self) -> Result<()> {
        if self.key().len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("kv key exceeds 8192 bytes".into()));
        }
        if let Self::Equal(_, value) = self
            && value.len() > tree::MAX_VALUE_BYTES
        {
            return Err(Error::InvalidArgument(
                "kv value exceeds 65536 bytes".into(),
            ));
        }
        Ok(())
    }
}

impl<'a> KvOp<'a> {
    pub(super) fn key(self) -> &'a [u8] {
        match self {
            Self::Put(key, _) | Self::Delete(key) => key,
        }
    }

    pub(super) fn value(self) -> Option<&'a [u8]> {
        match self {
            Self::Put(_, value) => Some(value),
            Self::Delete(_) => None,
        }
    }

    pub(super) fn validate(self) -> Result<()> {
        if self.key().len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("kv key exceeds 8192 bytes".into()));
        }
        if let Some(value) = self.value()
            && value.len() > tree::MAX_VALUE_BYTES
        {
            return Err(Error::InvalidArgument(
                "kv value exceeds 65536 bytes".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn default_flush_threshold_bytes(limits: &Limits) -> usize {
    (limits.memory_bytes / 16).clamp(64 * 1024, 16 * 1024 * 1024)
}

/// Canonical per-entry staging charge: key, optional value and map entry overhead.
pub fn staging_entry_bytes(key_len: usize, value_len: Option<usize>) -> Result<usize> {
    checked_entry_charge(key_len, value_len).ok_or_else(crate::budget::exhausted)
}

fn checked_entry_charge(key_len: usize, value_len: Option<usize>) -> Option<usize> {
    ENTRY_OVERHEAD_BYTES
        .checked_add(key_len)?
        .checked_add(value_len.unwrap_or(0))
}

pub(super) fn entry_charge(key_len: usize, value: Option<&[u8]>) -> usize {
    checked_entry_charge(key_len, value.map(<[u8]>::len)).unwrap_or(usize::MAX)
}

pub(super) type OverlayMap = BTreeMap<Arc<[u8]>, Option<Arc<[u8]>>>;
pub(super) type OverlayEntry<'a> = (&'a Arc<[u8]>, &'a Option<Arc<[u8]>>);

/// The recovered set counted against the tree, or None if memory does not allow it.
fn count_recovered(
    group: &Group,
    budget: &Budget,
    recovered: &OverlayMap,
) -> Result<Option<Demand>> {
    let (Ok(plan_memory), Ok(memory)) = (
        budget.reserve(Plan::memory(recovered.len()), Class::General),
        budget.reserve(0, Class::General),
    ) else {
        return Ok(None);
    };
    let edits = recovered
        .iter()
        .map(|(key, value)| (key.as_ref(), value.as_ref().map(|value| value.len())));
    let tree = Tree::new(group.root());
    let walked = Default::default();
    let mut plan =
        match Plan::read::<false>(group, tree, group.generation(), walked, edits, plan_memory) {
            Ok(plan) => plan,
            Err(Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
    let mut counted = Demand::new(plan.root(), false, memory);
    if counted.apply(&mut plan).is_err() {
        return Ok(None);
    }
    counted.keep();
    Ok(Some(counted))
}

pub(crate) struct DeltaOverlayManager {
    pub(crate) claims: Arc<PageClaims>,
    state: OrderedMutex<LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>,
    group_committer: group_commit::GroupCommitter,
    pub(crate) bg_flush: Arc<bg_flush::BgFlusher>,
    published: ArcSwap<OverlaySnapshot>,
    pending_count: AtomicUsize,
    pending_bytes: AtomicUsize,
    flush_threshold_bytes: AtomicUsize,
}

impl DeltaOverlayManager {
    pub(crate) fn open(
        group: &mut Group,
        limits: &Limits,
        budget: &Budget,
        lock_domain: LockDomain,
        threshold: usize,
    ) -> Result<Self> {
        let container = Arc::clone(group.block_container());
        let bg_flush = Arc::new(bg_flush::BgFlusher::new());

        let mut recovered = OverlayMap::new();
        let mut charged = 0usize;
        let mut general_lease = budget.reserve(0, Class::General)?;
        let mut flushed_any = false;

        let mut wal = OverlayWal::open_and_replay_each(&container, |key, value| {
            let new_entry_charge = entry_charge(key.len(), value);
            let old_entry_charge = recovered
                .get(key)
                .map_or(0, |old| entry_charge(key.len(), old.as_deref()));
            let next_charged = charged
                .checked_sub(old_entry_charge)
                .and_then(|base| base.checked_add(new_entry_charge))
                .ok_or_else(crate::budget::exhausted)?;

            if next_charged < threshold && general_lease.resize(next_charged).is_ok() {
                if let Some(slot) = recovered.get_mut(key) {
                    *slot = value.map(Arc::from);
                } else {
                    recovered.insert(Arc::from(key), value.map(Arc::from));
                }
                charged = next_charged;
                return Ok(());
            }

            // Threshold reached or MemoryLease budget refused growth: spill the buffered
            // prefix into Group before continuing so recovery memory stays bounded.
            if !recovered.is_empty() {
                flush::flush_recovered_into_group(group, budget, &recovered)?;
                recovered.clear();
                charged = 0;
                general_lease.resize(0)?;
            }
            flushed_any = true;

            if new_entry_charge < threshold && general_lease.resize(new_entry_charge).is_ok() {
                recovered.insert(Arc::from(key), value.map(Arc::from));
                charged = new_entry_charge;
            } else {
                flush::flush_single_recovered_op_into_group(group, budget, key, value)?;
            }
            Ok(())
        })?;

        let mut counted = None;
        if !flushed_any && !recovered.is_empty() {
            counted = count_recovered(group, budget, &recovered)?;
            // With no memory to count the set, the tree takes it now.
            flushed_any = counted.is_none();
        }
        if flushed_any {
            if !recovered.is_empty() {
                flush::flush_recovered_into_group(group, budget, &recovered)?;
                recovered.clear();
                charged = 0;
                general_lease.resize(0)?;
            }
            drop(general_lease);
            if let Err(err) = wal.checkpoint() {
                let _ = crate::fault::must_fence(&err, crate::fault::WritePhase::Published);
                return Err(Error::OutcomeUnknown(
                    format!("recovered overlay WAL checkpoint failed: {err}").into(),
                ));
            }
        } else if let Some(counted) = counted {
            let control_lease = budget.reserve(0, Class::Control)?;
            let pending_count = recovered.len();
            let run_lease = state::OverlayLease::from_leases(general_lease, control_lease);
            // Accepted before this open, so claimed whatever the limit is.
            let claims = Arc::new(PageClaims::default());
            let recovered_pages = counted.pages();
            claims.claim_recovered(recovered_pages);
            let runs = vec![Arc::new(state::OverlayRun::new(
                recovered, charged, run_lease,
            ))];
            let staging_lease = state::OverlayLease::empty(budget)?;
            let snapshot = OverlaySnapshot::from_runs(runs.clone());
            return Ok(Self {
                claims,
                state: OrderedMutex::new_in(
                    lock_domain,
                    DeltaOverlayState {
                        runs,
                        hot: None,
                        active_charged: charged,
                        active_unique_entries: pending_count,
                        flushing: None,
                        claimed_pages: AtomicU64::new(recovered_pages),
                        demand: Some(counted),
                        staging_lease,
                        wal,
                    },
                ),
                group_committer: group_commit::GroupCommitter::new(limits),
                bg_flush,
                published: ArcSwap::from(snapshot),
                pending_count: AtomicUsize::new(pending_count),
                pending_bytes: AtomicUsize::new(charged),
                flush_threshold_bytes: AtomicUsize::new(threshold),
            });
        } else {
            drop(general_lease);
        }
        let staging_lease = state::OverlayLease::empty(budget)?;
        let snapshot = Arc::new(OverlaySnapshot::empty());
        Ok(Self {
            claims: Default::default(),
            state: OrderedMutex::new_in(
                lock_domain,
                DeltaOverlayState {
                    runs: Vec::new(),
                    hot: None,
                    active_charged: charged,
                    active_unique_entries: 0,
                    flushing: None,
                    claimed_pages: AtomicU64::new(0),
                    demand: None,
                    staging_lease,
                    wal,
                },
            ),
            group_committer: group_commit::GroupCommitter::new(limits),
            bg_flush,
            published: ArcSwap::from(snapshot),
            pending_count: AtomicUsize::new(0),
            pending_bytes: AtomicUsize::new(0),
            flush_threshold_bytes: AtomicUsize::new(threshold),
        })
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.pending_count.load(Ordering::Acquire) > 0
    }

    pub(crate) fn load(&self) -> arc_swap::Guard<Arc<OverlaySnapshot>> {
        self.published.load()
    }

    pub(crate) fn snapshot(&self) -> Arc<OverlaySnapshot> {
        Arc::clone(&self.published.load())
    }

    pub(crate) fn shutdown_bg_flush(&self) {
        self.bg_flush.shutdown_and_join();
    }

    fn lock_state(
        &self,
        inner: &Inner,
    ) -> Result<model::OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>> {
        self.state.lock().map_err(|_| {
            inner.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    fn try_lock_state(
        &self,
        inner: &Inner,
    ) -> Result<Option<model::OrderedMutexGuard<'_, LOCK_LEVEL_DELTA_OVERLAY, DeltaOverlayState>>>
    {
        match self.state.try_lock() {
            Ok(guard) => Ok(Some(guard)),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                inner.fenced.store(true, Ordering::Release);
                Err(lock_error())
            }
        }
    }
}
