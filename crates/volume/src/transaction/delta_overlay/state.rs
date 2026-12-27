//! Multi-tier immutable-run overlay state, geometric compaction, and epoch freeze/settle helpers.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use super::claims::EpochClaim;
use super::snapshot::{OverlayRawIter, OverlaySnapshot};
use super::{HOT_CLONE_CAP, KvOp, MAX_RUNS, OverlayMap, RUN_FANOUT, entry_charge};
use crate::{
    Result,
    budget::{Budget, Class, Lease, ReplacementLease, io_budget_class},
    transaction::overlay_wal::OverlayWal,
    tree::demand::Demand,
};

/// Composite overlay budget lease supporting `Class::General` with `Class::Control` spillover.
///
/// Every immutable [`OverlayRun`] owns its own `OverlayLease` so retained snapshots keep their
/// overlay bytes charged in the Store [`Budget`] until the final `Arc<OverlayRun>` drops.
pub(super) struct OverlayLease {
    general: Lease,
    control: Lease,
}

impl std::fmt::Debug for OverlayLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlayLease")
            .field("general_bytes", &self.general.bytes())
            .field("control_bytes", &self.control.bytes())
            .finish()
    }
}

impl OverlayLease {
    pub(super) fn empty(budget: &Budget) -> Result<Self> {
        Ok(Self {
            general: budget.reserve(0, Class::General)?,
            control: budget.reserve(0, Class::Control)?,
        })
    }

    pub(super) fn from_leases(general: Lease, control: Lease) -> Self {
        Self { general, control }
    }

    pub(super) fn bytes(&self) -> usize {
        self.general.bytes() + self.control.bytes()
    }

    pub(super) fn resize(&mut self, bytes: usize) -> Result<()> {
        let io_class = io_budget_class();
        let held_general = self.general.bytes();
        let held_control = self.control.bytes();
        if bytes <= held_general {
            self.control.resize(0)?;
            return self.general.resize(bytes);
        }
        if io_class == Class::Control {
            let general_target = bytes.saturating_sub(held_control);
            if general_target <= held_general || self.general.resize(general_target).is_ok() {
                if general_target <= held_general {
                    self.general.resize(general_target)?;
                }
                return Ok(());
            }
            let needed_control = bytes.saturating_sub(self.general.bytes());
            return self.control.resize(needed_control);
        }
        let target_general = bytes.saturating_sub(held_control);
        self.general.resize(target_general)
    }

    /// Infallibly transfer `bytes` out of `self` into a new `OverlayLease`.
    pub(super) fn split(&mut self, bytes: usize) -> Self {
        assert!(
            bytes <= self.bytes(),
            "cannot split {bytes} bytes from a {}-byte overlay lease",
            self.bytes()
        );
        let from_control = bytes.min(self.control.bytes());
        let from_general = bytes - from_control;
        Self {
            general: self.general.split(from_general),
            control: self.control.split(from_control),
        }
    }

    pub(super) fn merge(&mut self, other: Self) {
        self.general.merge(other.general);
        self.control.merge(other.control);
    }
}

impl ReplacementLease for OverlayLease {
    fn reserve_like(&self, bytes: usize) -> Result<Self> {
        let mut growth =
            Self::from_leases(self.general.reserve_like(0)?, self.control.reserve_like(0)?);
        growth.resize(bytes)?;
        Ok(growth)
    }

    fn split(&mut self, bytes: usize) -> Self {
        OverlayLease::split(self, bytes)
    }

    fn merge(&mut self, other: Self) {
        OverlayLease::merge(self, other);
    }
}

/// Shared immutable overlay run that directly owns the [`OverlayLease`] for its entries.
///
/// Dropping the final `Arc<OverlayRun>` (whether from `DeltaOverlayState`, `published`, or
/// retained `Snapshot`s) automatically and lock-free releases its charged bytes back to `Budget`.
#[derive(Debug)]
pub(super) struct OverlayRun {
    map: OverlayMap,
    charged: usize,
    _lease: OverlayLease,
}

impl OverlayRun {
    pub(super) fn new(map: OverlayMap, charged: usize, lease: OverlayLease) -> Self {
        debug_assert_eq!(lease.bytes(), charged);
        Self {
            map,
            charged,
            _lease: lease,
        }
    }

    pub(super) fn map(&self) -> &OverlayMap {
        &self.map
    }

    pub(super) fn len(&self) -> usize {
        self.map.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(super) fn charged(&self) -> usize {
        self.charged
    }

    fn into_parts(self) -> (OverlayMap, usize, OverlayLease) {
        (self.map, self.charged, self._lease)
    }
}

pub(super) struct FlushingEpoch {
    pub(super) runs: Vec<Arc<OverlayRun>>,
    pub(super) unique_entries: usize,
    pub(super) charged: usize,
    pub(super) claim: EpochClaim,
}

pub(super) struct DeltaOverlayState {
    /// Immutable committed runs ordered oldest (`runs[0]`) to newest (`runs.last()`).
    pub(super) runs: Vec<Arc<OverlayRun>>,
    /// Hot immutable run strictly bounded to `< HOT_CLONE_CAP` entries for `O(1)` updates.
    pub(super) hot: Option<Arc<OverlayRun>>,
    pub(super) active_charged: usize,
    pub(super) active_unique_entries: usize,
    /// Frozen older epoch currently being flushed to the CoW B+Tree by the background flusher.
    pub(super) flushing: Option<Arc<FlushingEpoch>>,
    /// Tree pages claimed by accepted writes that are in no frozen epoch.
    pub(super) claimed_pages: AtomicU64,
    /// The active set counted against one tree. None once the set changes other than by
    /// a new batch.
    pub(super) demand: Option<Demand>,
    /// Pre-WAL staging headroom split into newly created `OverlayRun`s on publish, then shrunk to 0.
    pub(super) staging_lease: OverlayLease,
    pub(super) wal: OverlayWal,
}

fn insert_merged(map: &mut OverlayMap, charged: &mut usize, k: Arc<[u8]>, v: Option<Arc<[u8]>>) {
    let key_len = k.len();
    let new_charge = entry_charge(key_len, v.as_deref());
    if let Some(prev) = map.insert(k, v) {
        let old_charge = entry_charge(key_len, prev.as_deref());
        debug_assert!(*charged >= old_charge);
        *charged = *charged - old_charge + new_charge;
    } else {
        *charged += new_charge;
    }
}

fn insert_older_if_absent(
    map: &mut OverlayMap,
    charged: &mut usize,
    k: Arc<[u8]>,
    v: Option<Arc<[u8]>>,
) {
    if !map.contains_key(k.as_ref()) {
        *charged += entry_charge(k.len(), v.as_deref());
        map.insert(k, v);
    }
}

fn merge_runs(
    older: Arc<OverlayRun>,
    newer: Arc<OverlayRun>,
    staging_lease: &mut OverlayLease,
) -> Arc<OverlayRun> {
    let (merged_map, merged_charged) = match (Arc::try_unwrap(older), Arc::try_unwrap(newer)) {
        (Ok(older), Ok(newer)) => {
            let (mut o_map, mut o_charged, o_lease) = older.into_parts();
            let (mut n_map, mut n_charged, n_lease) = newer.into_parts();
            staging_lease.merge(o_lease);
            staging_lease.merge(n_lease);
            if o_map.len() >= n_map.len() {
                for (k, v) in n_map {
                    insert_merged(&mut o_map, &mut o_charged, k, v);
                }
                (o_map, o_charged)
            } else {
                for (k, v) in o_map {
                    insert_older_if_absent(&mut n_map, &mut n_charged, k, v);
                }
                (n_map, n_charged)
            }
        }
        (Ok(older), Err(newer)) => {
            let (mut o_map, mut o_charged, o_lease) = older.into_parts();
            staging_lease.merge(o_lease);
            for (k, v) in newer.map() {
                insert_merged(&mut o_map, &mut o_charged, Arc::clone(k), v.clone());
            }
            (o_map, o_charged)
        }
        (Err(older), Ok(newer)) => {
            let (mut n_map, mut n_charged, n_lease) = newer.into_parts();
            staging_lease.merge(n_lease);
            for (k, v) in older.map() {
                insert_older_if_absent(&mut n_map, &mut n_charged, Arc::clone(k), v.clone());
            }
            (n_map, n_charged)
        }
        (Err(older), Err(newer)) => {
            let mut merged = older.map().clone();
            let mut charged = older.charged();
            for (k, v) in newer.map() {
                insert_merged(&mut merged, &mut charged, Arc::clone(k), v.clone());
            }
            (merged, charged)
        }
    };
    let lease = staging_lease.split(merged_charged);
    Arc::new(OverlayRun::new(merged_map, merged_charged, lease))
}

impl DeltaOverlayState {
    pub(super) fn active_is_empty(&self) -> bool {
        self.hot.as_ref().is_none_or(|run| run.is_empty())
            && self.runs.iter().all(|run| run.is_empty())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.flushing.is_none() && self.active_is_empty()
    }

    pub(super) fn runs_charged(&self) -> usize {
        self.runs.iter().map(|run| run.charged()).sum()
    }

    pub(super) fn hot_charged(&self) -> usize {
        self.hot.as_ref().map_or(0, |run| run.charged())
    }

    pub(super) fn hot_len(&self) -> usize {
        self.hot.as_ref().map_or(0, |run| run.len())
    }

    pub(super) fn charged(&self) -> usize {
        self.active_charged + self.flushing.as_ref().map_or(0, |f| f.charged)
    }

    pub(super) fn pending_ops(&self) -> usize {
        self.active_unique_entries + self.flushing.as_ref().map_or(0, |f| f.unique_entries)
    }

    /// Upper bound on staging lease bytes needed to apply a batch of `op_count` ops totaling
    /// `added_bytes` and run any triggered `hot` freeze / geometric run compaction without
    /// modifying already-published `Arc<OverlayRun>` leases.
    pub(super) fn staging_bytes_for_batch(
        &self,
        op_count: usize,
        added_bytes: usize,
    ) -> Result<usize> {
        let hot_copy = self
            .hot_charged()
            .checked_add(added_bytes)
            .ok_or_else(crate::budget::exhausted)?;
        let compaction_headroom = if self.hot_len().saturating_add(op_count) >= HOT_CLONE_CAP {
            self.runs_charged()
        } else {
            0
        };
        hot_copy
            .checked_add(compaction_headroom)
            .ok_or_else(crate::budget::exhausted)
    }

    pub(super) fn rebuild_snapshot(&self) -> Arc<OverlaySnapshot> {
        let flushing_len = self.flushing.as_ref().map_or(0, |f| f.runs.len());
        let hot_len = usize::from(self.hot.is_some());
        let mut runs = Vec::with_capacity(flushing_len + self.runs.len() + hot_len);
        if let Some(flushing) = &self.flushing {
            runs.extend(flushing.runs.iter().map(Arc::clone));
        }
        runs.extend(self.runs.iter().map(Arc::clone));
        if let Some(hot) = &self.hot {
            runs.push(Arc::clone(hot));
        }
        OverlaySnapshot::from_runs(runs)
    }

    fn freeze_hot_into_runs(&mut self) {
        let Some(frozen) = self.hot.take() else {
            return;
        };
        if frozen.is_empty() {
            return;
        }
        self.runs.push(frozen);
        self.compact_runs();
    }

    fn compact_runs(&mut self) {
        while self.runs.len() >= 2 {
            let n = self.runs.len();
            if self.runs[n - 2].len() < self.runs[n - 1].len() * RUN_FANOUT {
                let Some(newer) = self.runs.pop() else {
                    break;
                };
                let Some(older) = self.runs.pop() else {
                    self.runs.push(newer);
                    break;
                };
                self.runs
                    .push(merge_runs(older, newer, &mut self.staging_lease));
            } else {
                break;
            }
        }
        while self.runs.len() > MAX_RUNS {
            let best_idx = (0..self.runs.len() - 1)
                .min_by_key(|&i| self.runs[i].len() + self.runs[i + 1].len())
                .unwrap_or(0);
            let newer = self.runs.remove(best_idx + 1);
            let older = self.runs.remove(best_idx);
            self.runs
                .insert(best_idx, merge_runs(older, newer, &mut self.staging_lease));
        }
    }

    fn maybe_compact_hot(&mut self) {
        if self.hot_len() >= HOT_CLONE_CAP {
            self.freeze_hot_into_runs();
        }
    }

    pub(super) fn apply_in_memory(&mut self, ops: &[KvOp<'_>]) {
        self.apply_in_memory_iter(ops.iter().copied());
    }

    /// Apply borrowed `KvOp` slices (e.g. from a `GroupCommitter` contiguous byte arena)
    /// into a new leased `hot` run and compact active runs if needed.
    pub(super) fn apply_in_memory_iter<'a, I>(&mut self, ops: I)
    where
        I: IntoIterator<Item = KvOp<'a>>,
    {
        let mut hot_map = self
            .hot
            .as_ref()
            .map_or_else(OverlayMap::new, |run| run.map().clone());
        let mut hot_charged = self.hot_charged();
        let mut applied = false;
        for op in ops {
            applied = true;
            let key = op.key();
            let value = op.value().map(Arc::from);
            let key_len = key.len();
            let new_charge = entry_charge(key_len, value.as_deref());
            if let Some(slot) = hot_map.get_mut(key) {
                let old_charge = entry_charge(key_len, slot.as_deref());
                *slot = value;
                debug_assert!(hot_charged >= old_charge);
                hot_charged = hot_charged - old_charge + new_charge;
            } else if let Some(existing_key) = self
                .runs
                .iter()
                .rev()
                .find_map(|run| run.map().get_key_value(key).map(|(k, _)| Arc::clone(k)))
            {
                hot_map.insert(existing_key, value);
                hot_charged += new_charge;
            } else {
                hot_map.insert(Arc::from(key), value);
                hot_charged += new_charge;
                self.active_unique_entries += 1;
            }
        }
        if !applied {
            return;
        }
        let run_lease = self.staging_lease.split(hot_charged);
        self.hot = Some(Arc::new(OverlayRun::new(hot_map, hot_charged, run_lease)));
        self.maybe_compact_hot();
        self.active_charged = self.runs_charged() + self.hot_charged();
    }

    pub(super) fn begin_bg_flush(&mut self) -> Option<Arc<FlushingEpoch>> {
        if self.flushing.is_some() || self.active_is_empty() {
            return None;
        }
        if let Some(hot) = self.hot.take()
            && !hot.is_empty()
        {
            self.runs.push(hot);
        }
        self.demand = None;
        let held = std::mem::take(&mut self.claimed_pages);
        let epoch = Arc::new(FlushingEpoch {
            runs: std::mem::take(&mut self.runs),
            unique_entries: std::mem::take(&mut self.active_unique_entries),
            charged: std::mem::take(&mut self.active_charged),
            claim: EpochClaim {
                total: held.load(Ordering::SeqCst),
                held,
            },
        });
        self.flushing = Some(Arc::clone(&epoch));
        Some(epoch)
    }

    /// Clear the completed background-flush epoch and settle any staging lease.
    ///
    /// Callers MUST publish the cleared state before inspecting any error or
    /// running `checkpoint_wal`, and fence the `Store` on any failure.
    pub(super) fn finish_bg_flush_state(&mut self) -> Result<()> {
        self.flushing = None;
        self.resize_post_mutation_lease(0)
    }

    pub(super) fn checkpoint_wal(&mut self) -> Result<()> {
        self.wal.checkpoint()
    }

    pub(super) fn prepare_staging(
        &mut self,
        claims: &super::PageClaims,
        accepted: bool,
        added: usize,
        needed: usize,
    ) -> Result<()> {
        if accepted
            && let Some(staging) = super::PageReserve::with_projection(claims, |credit| {
                credit.map(|c| c.transfer(needed))
            })
        {
            self.staging_lease.general.merge(staging?);
            return Ok(());
        }
        self.wal.pending.lock().preserve(
            self.charged()
                .checked_add(added)
                .ok_or_else(crate::budget::exhausted)?,
        )?;
        self.resize_staging_lease(needed)
    }

    pub(super) fn restore_staging(&mut self, claims: &super::PageClaims, accepted: bool) {
        if accepted {
            super::PageReserve::with_projection(claims, |credit| {
                if let Some(c) = credit {
                    let bytes = self.staging_lease.general.bytes();
                    c.restore(self.staging_lease.general.split(bytes));
                }
            });
        }
        let _ = self.resize_staging_lease(0);
    }
    pub(super) fn resize_staging_lease(&mut self, bytes: usize) -> Result<()> {
        self.staging_lease.resize(bytes)
    }

    pub(super) fn resize_post_mutation_lease(&mut self, bytes: usize) -> Result<()> {
        self.resize_staging_lease(bytes)
    }

    /// Restore an aborted background flush epoch (for example when `Store::drain` closed admission
    /// before the B+Tree commit started) so `state.flushing` never remains orphaned.
    pub(super) fn restore_aborted_bg_flush(&mut self, epoch: &FlushingEpoch) -> Result<()> {
        self.flushing = None;
        self.demand = None;
        *self.claimed_pages.get_mut() += epoch.claim.held.load(Ordering::SeqCst);
        if self.active_is_empty() {
            self.runs = epoch.runs.clone();
            self.active_unique_entries = epoch.unique_entries;
            self.active_charged = epoch.charged;
        } else {
            let mut combined = Vec::with_capacity(epoch.runs.len() + self.runs.len());
            combined.extend(epoch.runs.iter().map(Arc::clone));
            combined.append(&mut self.runs);
            self.runs = combined;
            let compaction_headroom = self.runs_charged();
            if self.staging_lease.resize(compaction_headroom).is_ok() {
                self.compact_runs();
            }
            let unique = OverlayRawIter::from_state(&self.runs, self.hot.as_deref(), None).count();
            self.active_unique_entries = unique;
            self.active_charged = self.runs_charged() + self.hot_charged();
        }
        self.resize_post_mutation_lease(0)
    }

    /// Clear all flushed overlay entries and settle the staging lease.
    ///
    /// Flushed `Arc<OverlayRun>`s retain their own `OverlayLease`s until the final
    /// `OverlaySnapshot` / `Snapshot` referencing them drops.
    ///
    /// Callers MUST publish the cleared state before checkpointing the WAL or
    /// returning any error, and fence the `Store` on any failure.
    pub(super) fn clear_entries_after_flush(&mut self) -> Result<()> {
        self.flushing = None;
        self.demand = None;
        self.runs.clear();
        self.hot = None;
        self.active_charged = 0;
        self.active_unique_entries = 0;
        self.resize_post_mutation_lease(0)
    }
}
