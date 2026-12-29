//! Dataset-scoped COW pin mutations and durable retirement fences.

use super::{BranchStore, read_main_last_write_gen_snap};
use crate::branch::commit::{
    OwnedKvOp, commit_branch_ops, commit_conditional_branch_ops, commit_kv_ops, lock_catalog,
};
use branch::{DEFAULT_PRUNE_BATCH, PruneOwner, codec::decode_ref, keys};
use contracts::{
    branch::{BranchId, BranchRef},
    branch_cow::{
        branch_hist_pair_keys, branch_obj_prefix,
        pins::{self, HistoryPinKind, HistoryPinScope},
    },
    containers::RetireKind,
};
use model::{DatasetId, Error, Result};
use volume::{KvGuard, KvOp, Snapshot};

const RETIRE_HISTORY_BATCH: usize = 64;

// The fence key binds the operation to this shard, dataset and kind. An empty
// value starts the scan, a full key identifies both phase and exclusive cursor.
const HISTORY_DRAINED: &[u8] = &[0];

pub(super) fn fork_timestamp_op(branch: &BranchRef) -> OwnedKvOp {
    OwnedKvOp::Put(keys::fork_timestamp_key(branch), Vec::new())
}

// A scoped pin can be retired without deleting its branch descriptor.
fn fork_key_for_pin(snap: &Snapshot, pin: pins::HistoryPin<'_>) -> Result<Option<Vec<u8>>> {
    if pin.kind != HistoryPinKind::Branch {
        return Ok(None);
    }
    let id = BranchId::parse(pin.id)?;
    Ok(snap
        .get_with(&keys::branch_meta_key(&id), decode_ref)?
        .filter(|branch| branch.base_generation == pin.generation)
        .map(|branch| keys::fork_timestamp_key(&branch)))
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
        let key = pins::key(generation, HistoryPinScope::Dataset(dataset), kind, id);
        let value = kind.value();
        let mut ops = vec![KvOp::Put(&key, &value)];
        if branch::should_stamp_ready_marker(&self.store.snapshot()?)? {
            ops.push(KvOp::Put(
                keys::HIST_GEN_MARKER,
                &keys::HIST_GEN_MARKER_VALUE,
            ));
        }
        self.pin_cache.note_pin_created();
        let res = self.commit_catalog_changes(&[dataset], &[], &ops);
        if res.is_err() {
            self.pin_cache.note_pin_deleted();
        }
        res
    }

    pub(super) fn commit_catalog_changes(
        &self,
        datasets: &[DatasetId],
        expected: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
    ) -> Result<()> {
        let fences: Vec<_> = datasets
            .iter()
            .copied()
            .flat_map(pins::retire_fence_keys)
            .collect();
        let mut guards = expected.to_vec();
        guards.extend(fences.iter().map(|key| KvGuard::Absent(key)));
        if !commit_conditional_branch_ops(&self.store, self.bridge(), &guards, ops)? {
            if expected.is_empty() {
                return Err(Error::DatasetRetiring);
            }
            let snap = self.store.snapshot()?;
            for dataset in datasets {
                if branch::history_pins::dataset_is_retiring(&snap, *dataset)? {
                    return Err(Error::DatasetRetiring);
                }
            }
            return Err(Error::conflict("branch catalog changed"));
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

    /// A user fork still owns its history independently of the source container.
    pub fn retains_dataset(&self, dataset: DatasetId) -> Result<bool> {
        let snap = self.store.snapshot()?;
        let mut held = false;
        crate::scan_prefix_paged(&snap, pins::PREFIX).visit(|key, value| {
            let pin = pins::decode(key, value)?;
            if pin.scope == HistoryPinScope::Dataset(dataset) && pin.kind == HistoryPinKind::Branch
            {
                let key = [
                    crate::quota_ilm::publication::BRANCH_OWNER,
                    pin.id.as_bytes(),
                ]
                .concat();
                held |= snap.get(&key)?.is_some();
            }
            Ok(())
        })?;
        Ok(held)
    }

    /// Atomically remove only this dataset's pins.
    /// Shared timestamp rows remain eligible for ordinary history pruning.
    pub fn drop_dataset_history(&self, dataset: DatasetId, kind: RetireKind) -> Result<()> {
        let _catalog = lock_catalog();
        let snap = self.store.snapshot()?;
        branch::should_stamp_ready_marker(&snap)?;
        let key = pins::retire_fence_key(dataset, kind);
        let mut deletes = Vec::new();
        crate::scan_prefix_paged(&snap, pins::PREFIX).visit(|key, value| {
            let pin = pins::decode(key, value)?;
            if pin.scope == HistoryPinScope::Dataset(dataset) {
                deletes.extend(fork_key_for_pin(&snap, pin)?);
                deletes.push(key.to_vec());
            }
            Ok(())
        })?;
        drop(snap);
        self.delete_fenced_keys(&key, &deletes)?;
        self.pin_cache.note_pin_deleted();
        self.cleanup_fork_writes()
    }

    /// Yield after a deletion batch or a full page of unrelated rows. Only
    /// return false when the caller may continue to another shard. Never
    /// publish a cursor separately from its deletes.
    pub fn purge_dataset_history_batch(
        &self,
        dataset: DatasetId,
        kind: RetireKind,
    ) -> Result<bool> {
        let _catalog = lock_catalog();
        let snap = self.store.snapshot()?;
        branch::should_stamp_ready_marker(&snap)?;
        let fence = pins::retire_fence_key(dataset, kind);
        let cursor = snap
            .get(&fence)?
            .ok_or_else(|| Error::Conflict("missing dataset retirement fence".into()))?;
        if cursor.as_slice() == HISTORY_DRAINED {
            return Ok(false);
        }
        let dataset_prefix = branch_obj_prefix(dataset);
        let history = keys::history_namespace(&dataset_prefix);
        let usage =
            keys::branch_hist_prefix(&contracts::storage::quota_dataset_bytes_key(dataset))?;
        let phases = [
            history.as_slice(),
            usage.as_slice(),
            keys::OVERLAY,
            keys::OHIST,
        ];
        let resume = cursor.as_slice();
        let start = phases
            .iter()
            .position(|prefix| resume.is_empty() || resume.starts_with(prefix))
            .ok_or_else(|| Error::corruption("invalid retirement cursor"))?;
        let mut deletes = Vec::new();
        let mut next = HISTORY_DRAINED.to_vec();
        let mut remaining = RETIRE_HISTORY_BATCH;
        for &prefix in &phases[start..] {
            let after = resume.starts_with(prefix).then_some(resume);
            // Each main-history preimage owns a second, generation-ordered index entry.
            let limit = if prefix == history || prefix == usage {
                remaining / 2
            } else {
                remaining
            };
            let page = snap.scan_prefix(prefix, after, limit)?;
            for (key, _) in &page.entries {
                if prefix == history || prefix == usage {
                    let (user_key, generation) = keys::decode_branch_hist_key(key)?;
                    let (preimage, index) = branch_hist_pair_keys(&user_key, generation)?;
                    deletes.extend([preimage, index]);
                    remaining -= 2;
                } else {
                    let user_key = if prefix == keys::OVERLAY {
                        keys::decode_branch_overlay_key(key)?.1
                    } else {
                        &keys::decode_branch_ohist_key(key)?.1[..]
                    };
                    if user_key.starts_with(&dataset_prefix) {
                        deletes.push(key.clone());
                    }
                    remaining -= 1;
                }
            }
            if remaining == 0 || page.next_cursor.is_some() {
                let (last, _) = page
                    .entries
                    .last()
                    .ok_or_else(|| Error::corruption("empty retirement page"))?;
                if after.is_some_and(|key| last.as_slice() <= key) {
                    return Err(Error::corruption("non-advancing retirement cursor"));
                }
                next.clone_from(last);
                break;
            }
        }
        drop(snap);
        let mut ops: Vec<_> = deletes.iter().map(|key| KvOp::Delete(key)).collect();
        ops.push(KvOp::Put(&fence, &next));
        if !commit_conditional_branch_ops(
            &self.store,
            self.bridge(),
            &[KvGuard::Equal(&fence, &cursor)],
            &ops,
        )? {
            return Err(Error::Conflict("dataset retirement fence changed".into()));
        }
        Ok(!deletes.is_empty() || next != HISTORY_DRAINED)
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
        branch::change_index::prune_history_with(
            &self.store,
            PruneOwner::Pool,
            DEFAULT_PRUNE_BATCH,
            |snap| {
                let frontier = snap.generation().max(read_main_last_write_gen_snap(snap)?);
                let requested = max_gen_inclusive.unwrap_or(frontier).min(frontier);
                // A cut at g needs the first preimage strictly after g. Clamp
                // release and reclamation before the first durable mutation.
                let pin = branch::change_index::min_active_pin_generation_at(snap, self.now_ms())?;
                let ceiling = pin.map_or(requested, |base| requested.min(base));
                self.release_timestamps_through(snap, ceiling)?;
                Ok(Some(ceiling))
            },
            |ops| commit_kv_ops(&self.store, self.bridge(), ops),
        )
    }

    /// Atomically expire lapsed `\x82branch_ts_pin/` rows and prune Pool-owned `\x82branch_hi2/`
    /// and `\x82branch_hgen/` entries below both the active pin floor and the recorded
    /// `\x82branch_ts/` timestamp floor.
    ///
    /// Shared `\x82branch_ts/` cuts are never removed by pin expiry or ordinary pruning; only
    /// explicit [`Self::prune_history_through`] releases them.
    ///
    /// Leaves RDB-owned (`\x83rdb/*`, which carries TOAST pointers) and Table-owned (`\x82tbl/*`)
    /// history untouched for their respective owners.
    pub fn prune_unpinned_history(&self) -> Result<usize> {
        branch::change_index::prune_history_with(
            &self.store,
            PruneOwner::Pool,
            DEFAULT_PRUNE_BATCH,
            |snap| self.expire_history_pins(snap),
            |ops| commit_kv_ops(&self.store, self.bridge(), ops),
        )
    }

    fn expire_history_pins(&self, snap: &Snapshot) -> Result<Option<u64>> {
        let mut ops = Vec::new();
        let mut deleted = false;
        let floor = branch::change_index::retained_history_floor(snap, self.now_ms(), |key| {
            deleted = true;
            ops.push(OwnedKvOp::Delete(key.to_vec()));
            if ops.len() == RETIRE_HISTORY_BATCH {
                commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
                ops.clear();
            }
            Ok(())
        })?;
        if !ops.is_empty() {
            commit_branch_ops(&self.store, self.bridge(), &ops, false)?;
        }
        if deleted {
            self.pin_cache.note_pin_deleted();
        }
        Ok(floor)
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
        let Some(cursor) = self.store.snapshot()?.get(&key)? else {
            return Ok(());
        };
        if !commit_conditional_branch_ops(
            &self.store,
            self.bridge(),
            &[KvGuard::Equal(&key, &cursor)],
            &[KvOp::Delete(&key)],
        )? {
            return Err(Error::Conflict("dataset retirement fence changed".into()));
        }
        Ok(())
    }
}

/// Publish the owner and its exact pin scopes in the same batch.
pub(super) fn stage_pins(
    ops: &mut Vec<OwnedKvOp>,
    generation: u64,
    id: &BranchId,
    kind: HistoryPinKind,
    datasets: &[DatasetId],
    include_global: bool,
    member: Option<(&str, &BranchRef)>,
) -> Result<()> {
    let mut owned = pins::encode_scopes(include_global, datasets);
    if include_global {
        ops.push(OwnedKvOp::Put(
            pins::key(generation, HistoryPinScope::Global, kind, id),
            kind.value(),
        ));
    }
    for &dataset in datasets {
        ops.push(OwnedKvOp::Put(
            pins::key(generation, HistoryPinScope::Dataset(dataset), kind, id),
            kind.value(),
        ));
    }
    if let Some((stack, meta)) = member {
        owned = keys::member_identity(stack, meta, &owned)?;
    }
    ops.push(OwnedKvOp::Put(pins::owner_key(generation, kind, id), owned));
    ops.push(OwnedKvOp::Put(
        pins::LAST_MADE.to_vec(),
        crate::blob::mint()?.0.to_be_bytes().to_vec(),
    ));
    Ok(())
}

pub(super) fn release_pins(
    snap: &Snapshot,
    ops: &mut Vec<OwnedKvOp>,
    generation: u64,
    id: &BranchId,
    kind: HistoryPinKind,
) -> Result<()> {
    ops.extend(
        matching_history_pin_keys(snap, generation, id, kind)?
            .into_iter()
            .map(OwnedKvOp::Delete),
    );
    ops.push(OwnedKvOp::Delete(pins::owner_key(generation, kind, id)));
    Ok(())
}

pub(in crate::branch) fn matching_history_pin_keys(
    snap: &Snapshot,
    generation: u64,
    branch: &BranchId,
    kind: HistoryPinKind,
) -> Result<Vec<Vec<u8>>> {
    let owned = snap
        .get(&pins::owner_key(generation, kind, branch))?
        .ok_or_else(|| Error::corruption("missing history pin ownership"))?;
    let raw = if kind == HistoryPinKind::Branch {
        keys::branch_pin_scopes(&owned)?
    } else {
        &owned
    };
    let mut matches = Vec::new();
    for scope in pins::decode_scopes(raw)? {
        let key = pins::key(generation, scope, kind, branch);
        // Retirement may already have removed a dataset-scoped pin.
        if let Some(value) = snap.get(&key)? {
            pins::decode(&key, &value)?;
            matches.push(key);
        }
    }
    Ok(matches)
}
