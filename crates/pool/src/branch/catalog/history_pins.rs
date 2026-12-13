//! Dataset-scoped COW pin mutations and durable retirement fences.

use super::{BranchStore, query::read_main_last_write_gen_snap};
use crate::branch::commit::{
    OwnedKvOp, commit_branch_ops, commit_conditional_branch_ops, lock_catalog,
};
use branch::{DEFAULT_PRUNE_BATCH, PruneOwner, codec::decode_ref, keys};
use contracts::{
    branch::{BranchId, BranchScope},
    branch_cow::{
        branch_hist_pair_keys, branch_obj_prefix,
        pins::{self, HistoryPinKind},
    },
    containers::RetireKind,
};
use model::{DatasetId, Error, Result};
use std::ops::ControlFlow;
use volume::{KvGuard, KvOp, Snapshot};

const RETIRE_HISTORY_BATCH: usize = 64;

fn batch_full(keys: &[Vec<u8>]) -> ControlFlow<()> {
    if keys.len() >= RETIRE_HISTORY_BATCH {
        ControlFlow::Break(())
    } else {
        ControlFlow::Continue(())
    }
}

impl BranchStore {
    /// Atomically add a dataset pin if retirement has no shard-local fence.
    pub fn pin_history(
        &self,
        dataset: DatasetId,
        generation: u64,
        kind: HistoryPinKind,
        id: &BranchId,
    ) -> Result<()> {
        let _catalog = lock_catalog();
        let key = pins::key(generation, dataset, kind, id.as_str());
        let value = kind.value();
        self.commit_history_pins(&[dataset], &[KvOp::Put(&key, &value)])
    }

    pub fn unpin_history(
        &self,
        dataset: DatasetId,
        generation: u64,
        kind: HistoryPinKind,
        id: &BranchId,
    ) -> Result<()> {
        let _catalog = lock_catalog();
        let key = pins::key(generation, dataset, kind, id.as_str());
        commit_branch_ops(&self.store, self.bridge(), &[OwnedKvOp::Delete(key)], false)
    }

    pub(super) fn commit_history_pins(
        &self,
        datasets: &[DatasetId],
        ops: &[KvOp<'_>],
    ) -> Result<()> {
        let fences: Vec<_> = datasets
            .iter()
            .copied()
            .flat_map(pins::retire_fence_keys)
            .collect();
        let guards: Vec<_> = fences.iter().map(|key| KvGuard::Absent(key)).collect();
        if !commit_conditional_branch_ops(&self.store, self.bridge(), &guards, ops)? {
            return Err(Error::DatasetRetiring);
        }
        Ok(())
    }

    /// Install the fence before the purge can touch any history or payload on this shard.
    pub fn fence_dataset_history(&self, dataset: DatasetId, kind: RetireKind) -> Result<()> {
        let _catalog = lock_catalog();
        let key = pins::retire_fence_key(dataset, kind);
        if self.store.snapshot()?.get(&key)?.is_some() {
            return Ok(());
        }
        let keys = pins::retire_fence_keys(dataset);
        let guards = keys.each_ref().map(|key| KvGuard::Absent(key.as_slice()));
        if !commit_conditional_branch_ops(
            &self.store,
            self.bridge(),
            &guards,
            &[KvOp::Put(&key, &[])],
        )? {
            return Err(Error::Conflict("dataset retirement fence changed".into()));
        }
        Ok(())
    }

    /// Prevent a time-travel read from opening a view on a retiring dataset.
    pub fn check_dataset_history(&self, dataset: DatasetId) -> Result<()> {
        if branch::history_pins::dataset_is_retiring(&self.store.snapshot()?, dataset)? {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    /// Atomically remove only this dataset's pins.
    /// Shared timestamp rows remain eligible for ordinary history pruning.
    pub fn drop_dataset_history(
        &self,
        dataset: DatasetId,
        kind: RetireKind,
        legacy_scope: Option<&BranchScope>,
    ) -> Result<()> {
        let _catalog = lock_catalog();
        let snap = self.store.snapshot()?;
        let key = pins::retire_fence_key(dataset, kind);
        let mut deletes = Vec::new();
        crate::scan_prefix_paged(&snap, pins::PREFIX).visit(|key, value| {
            if pins::decode(key, value)?.dataset == dataset {
                deletes.push(key.to_vec());
            }
            Ok(())
        })?;
        if let Some(scope) = legacy_scope {
            crate::scan_prefix_paged(&snap, keys::META).visit(|_, value| {
                let branch = decode_ref(value)?;
                if &branch.scope == scope {
                    deletes.push(keys::branch_pin_key(
                        branch.base_generation,
                        &branch.branch_id,
                    ));
                }
                Ok(())
            })?;
        }
        drop(snap);
        self.delete_fenced_keys(&key, &deletes)?;
        self.pin_cache.note_pin_deleted();
        Ok(())
    }

    /// Remove private object roots before the operation and blob purges. Keep COW pairs together.
    pub fn purge_dataset_history_batch(
        &self,
        dataset: DatasetId,
        kind: RetireKind,
    ) -> Result<usize> {
        let _catalog = lock_catalog();
        let snap = self.store.snapshot()?;
        let dataset_prefix = branch_obj_prefix(dataset);
        let history_prefix = [keys::HIST, dataset_prefix.as_slice()].concat();
        let mut deletes = Vec::new();
        let _ = crate::scan_prefix_paged(&snap, &history_prefix).visit_until(|key, _| {
            let (user_key, generation) = keys::decode_branch_hist_key(key)?;
            let (preimage, index) = branch_hist_pair_keys(user_key, generation)?;
            deletes.extend([preimage, index]);
            Ok(batch_full(&deletes))
        })?;
        if deletes.len() < RETIRE_HISTORY_BATCH {
            let _ = crate::scan_prefix_paged(&snap, keys::OVERLAY).visit_until(|key, _| {
                if keys::decode_branch_overlay_key(key)?
                    .1
                    .starts_with(&dataset_prefix)
                {
                    deletes.push(key.to_vec());
                }
                Ok(batch_full(&deletes))
            })?;
        }
        if deletes.len() < RETIRE_HISTORY_BATCH {
            let _ = crate::scan_prefix_paged(&snap, keys::OHIST).visit_until(|key, _| {
                if keys::decode_branch_ohist_key(key)?
                    .1
                    .starts_with(&dataset_prefix)
                {
                    deletes.push(key.to_vec());
                }
                Ok(batch_full(&deletes))
            })?;
        }
        drop(snap);
        self.delete_fenced_keys(&pins::retire_fence_key(dataset, kind), &deletes)?;
        Ok(deletes.len())
    }

    fn delete_fenced_keys(&self, fence: &[u8], deletes: &[Vec<u8>]) -> Result<()> {
        let ops: Vec<_> = deletes.iter().map(|key| KvOp::Delete(key)).collect();
        if !ops.is_empty()
            && !commit_conditional_branch_ops(
                &self.store,
                self.bridge(),
                &[KvGuard::Equal(fence, &[])],
                &ops,
            )?
        {
            return Err(Error::Conflict("dataset retirement fence changed".into()));
        }
        Ok(())
    }

    /// Durably release timestamp cuts through the generation ceiling, then reclaim Pool-owned
    /// history through that ceiling in batches. Repeating the same request after an interruption
    /// safely resumes reclamation.
    ///
    /// Leaves RDB-owned (`\x83rdb/*`, which carries TOAST pointers) and Table-owned (`\x82tbl/*`)
    /// history untouched for their respective owners.
    pub fn prune_history_through(&self, max_gen_inclusive: Option<u64>) -> Result<usize> {
        let _catalog_guard = lock_catalog();
        let snap = self.store.snapshot()?;
        let frontier = snap.generation().max(read_main_last_write_gen_snap(&snap)?);
        let ceiling = max_gen_inclusive.map_or(frontier, |requested| requested.min(frontier));
        self.release_timestamps_through(&snap, ceiling)?;

        // Only reclaim history visible when the timestamp releases were planned. Native writes
        // can publish new cuts and pre-images while the catalog lock is held.
        let batch_limit = DEFAULT_PRUNE_BATCH.min(self.store.limits().max_write_operations / 2);
        let history_lock = branch::history_maintenance_lock(&self.store);
        let mut cursor = None;
        let mut total = 0usize;
        loop {
            let _history_guard = history_lock.lock();
            let plan = branch::plan_prune_history_batch_from(
                &snap,
                PruneOwner::Pool,
                Some(ceiling),
                cursor.as_deref(),
                batch_limit,
            )?;
            self.commit_delete_keys(&plan.delete_keys)?;
            total = total.saturating_add(plan.pruned_entries);
            if !plan.has_more {
                return Ok(total);
            }
            cursor = plan.next_cursor;
        }
    }

    /// Atomically expire lapsed `\x82branch_ts_pin/` rows and prune Pool-owned `\x82branch_hist/`
    /// and `\x82branch_hgen/` entries below both the active pin floor and the recorded
    /// `\x82branch_ts/` timestamp floor.
    ///
    /// Shared `\x82branch_ts/` cuts are never removed by pin expiry or ordinary pruning; only
    /// explicit [`Self::prune_history_through`] releases them.
    ///
    /// Leaves RDB-owned (`\x83rdb/*`, which carries TOAST pointers) and Table-owned (`\x82tbl/*`)
    /// history untouched for their respective owners.
    pub fn prune_unpinned_history(&self) -> Result<usize> {
        let _catalog_guard = lock_catalog();
        self.expire_history_pins()?;
        branch::prune_unretained_history_with(
            &self.store,
            PruneOwner::Pool,
            DEFAULT_PRUNE_BATCH,
            |keys_to_del| self.commit_delete_keys(keys_to_del),
        )
    }

    fn commit_delete_keys(&self, keys_to_del: &[Vec<u8>]) -> Result<()> {
        if keys_to_del.is_empty() {
            return Ok(());
        }
        let owned: Vec<OwnedKvOp> = keys_to_del
            .iter()
            .map(|k| OwnedKvOp::Delete(k.clone()))
            .collect();
        commit_branch_ops(&self.store, self.bridge(), &owned, false)
    }

    fn expire_history_pins(&self) -> Result<()> {
        let snap = self.store.snapshot()?;
        let now = self.now_ms();
        let mut ops = Vec::new();
        crate::scan_prefix_paged(&snap, pins::PREFIX).visit(|key, value| {
            if !pins::decode(key, value)?.kind.active(now) {
                ops.push(OwnedKvOp::Delete(key.to_vec()));
                if ops.len() == RETIRE_HISTORY_BATCH {
                    commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
                    ops.clear();
                }
            }
            Ok(())
        })?;
        if !ops.is_empty() {
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        Ok(())
    }

    fn release_timestamps_through(&self, snap: &Snapshot, ceiling: u64) -> Result<()> {
        let mut ops = Vec::new();
        crate::scan_prefix_paged(snap, keys::TS).visit(|key, _| {
            let (_, generation) = keys::decode_branch_ts_key(key)?;
            if generation <= ceiling {
                ops.push(OwnedKvOp::Delete(key.to_vec()));
                if ops.len() == RETIRE_HISTORY_BATCH {
                    commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
                    ops.clear();
                }
            }
            Ok(())
        })?;
        if !ops.is_empty() {
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        Ok(())
    }

    pub fn clear_dataset_history_fence(&self, dataset: DatasetId, kind: RetireKind) -> Result<()> {
        let _catalog = lock_catalog();
        let key = pins::retire_fence_key(dataset, kind);
        if self.store.snapshot()?.get(&key)?.is_none() {
            return Ok(());
        }
        if !commit_conditional_branch_ops(
            &self.store,
            self.bridge(),
            &[KvGuard::Equal(&key, &[])],
            &[KvOp::Delete(&key)],
        )? {
            return Err(Error::Conflict("dataset retirement fence changed".into()));
        }
        Ok(())
    }
}

pub(super) fn scoped_branch_pin(
    generation: u64,
    id: &BranchId,
    dataset: Option<DatasetId>,
    state: Vec<u8>,
) -> OwnedKvOp {
    match dataset {
        Some(dataset) => history_pin_op(generation, dataset, HistoryPinKind::Branch, id),
        None => OwnedKvOp::Put(keys::branch_pin_key(generation, id), state),
    }
}

pub(super) fn history_pin_op(
    generation: u64,
    dataset: DatasetId,
    kind: HistoryPinKind,
    id: &BranchId,
) -> OwnedKvOp {
    OwnedKvOp::Put(
        pins::key(generation, dataset, kind, id.as_str()),
        kind.value(),
    )
}

pub(in crate::branch) fn matching_history_pin_keys(
    snap: &Snapshot,
    generation: u64,
    branch: &BranchId,
    kind: HistoryPinKind,
) -> Result<Vec<Vec<u8>>> {
    let mut matches = Vec::new();
    crate::scan_prefix_paged(snap, &pins::generation_prefix(generation)).visit(|key, value| {
        let pin = pins::decode(key, value)?;
        if pin.kind == kind && pin.id == branch.as_str() {
            matches.push(key.to_vec());
        }
        Ok(())
    })?;
    Ok(matches)
}
