use super::{
    IndexTarget,
    collect::{CollectedDeltaBatch, Delta, PendingUpsert},
};
use crate::{
    engine::{
        TableEngine, WriteContext,
        codec::{
            SpfreshMapEntry, VecIndexManifest, decode_spfresh_table_key, encode_spfresh_table_key,
            encode_vec_delta_live, encode_vec_delta_tombstone, pk_hash_u64,
            stored_raw_or_slab_bytes,
        },
        store_io,
        vector_tiering::ColdVectorManifest,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::{slab::ExtentPtr, table::TableId};
use model::Error;
use model::Result;
use std::collections::HashMap;
use vector::spfresh::{LireOutcome, PostingListId, VectorRecordId};
use volume::Snapshot;

pub(super) type KvOp = (Vec<u8>, Option<Vec<u8>>);

pub(super) struct KvOpsBatch {
    pub(super) ops: Vec<KvOp>,
    pub(super) max_seen_version: u64,
}

/// Exact logical byte inventory retained by an SPFresh index across hot posting/raw extents,
/// cold `SlabPort` extents referenced by [`ColdVectorManifest`], and the `CentroidDirectory`.
///
/// This is the single authority for `VecIndexManifest::total_bytes` across both reconciliation
/// and incremental transaction persistence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct RetainedLogicalInventory {
    pub(super) hot_extent_bytes: u64,
    pub(super) cold_extent_bytes: u64,
    pub(super) directory_bytes: u64,
}

impl RetainedLogicalInventory {
    fn write_hot_bytes(self, tx: &mut TableWriteTx, target: &IndexTarget) -> Result<()> {
        tx.put(
            &keys::spfresh_hot_bytes_key(target.table_id, target.vidx_id)?,
            &self.hot_extent_bytes.to_be_bytes(),
        )
    }

    pub(super) fn total_bytes(self) -> u64 {
        self.hot_extent_bytes
            .saturating_add(self.cold_extent_bytes)
            .saturating_add(self.directory_bytes)
    }

    pub(super) fn apply_hot_delta(&mut self, removed: u64, added: u64) {
        self.hot_extent_bytes = self
            .hot_extent_bytes
            .saturating_sub(removed)
            .saturating_add(added);
    }

    pub(super) fn apply_directory_delta(&mut self, removed: u64, added: u64) {
        self.directory_bytes = self
            .directory_bytes
            .saturating_sub(removed)
            .saturating_add(added);
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static INVENTORY_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(super) fn load_inventory(
    snap: &Snapshot,
    target: &IndexTarget,
    cold_manifest: Option<&ColdVectorManifest>,
    manifest: &VecIndexManifest,
) -> Result<(RetainedLogicalInventory, bool)> {
    let cold_extent_bytes = cold_manifest.map_or(0, ColdVectorManifest::total_logical_bytes);

    let dir_key = keys::spfresh_dir_key(target.table_id, target.vidx_id)?;
    let directory_bytes = match snap.get(&dir_key)? {
        Some(raw) => stored_raw_or_slab_bytes(&raw)? as u64,
        None => 0,
    };

    let hot_key = keys::spfresh_hot_bytes_key(target.table_id, target.vidx_id)?;
    if let Some(hot_extent_bytes) = snap.get_with(&hot_key, model::binary::read_u64_be)? {
        let inventory = RetainedLogicalInventory {
            hot_extent_bytes,
            cold_extent_bytes,
            directory_bytes,
        };
        if inventory.total_bytes() == manifest.total_bytes {
            return Ok((inventory, false));
        }
    }
    // Rebuild once for an unstamped index or on manifest disagreement.
    Ok((
        RetainedLogicalInventory {
            hot_extent_bytes: measure_hot_bytes(snap, target)?,
            cold_extent_bytes,
            directory_bytes,
        },
        true,
    ))
}

fn measure_hot_bytes(snap: &Snapshot, target: &IndexTarget) -> Result<u64> {
    let mut bytes = 0u64;
    for prefix in [
        keys::vec_list_extent_index_prefix(target.table_id, target.vidx_id)?,
        keys::vec_raw_extent_index_prefix(target.table_id, target.vidx_id)?,
    ] {
        store_io::scan_snapshot_prefix(snap, &prefix, None, true, |_, v| {
            #[cfg(test)]
            INVENTORY_VISITS.set(INVENTORY_VISITS.get() + 1);
            bytes = bytes.saturating_add(stored_raw_or_slab_bytes(v)? as u64);
            Ok(true)
        })?;
    }
    Ok(bytes)
}

#[cfg(test)]
pub(super) fn measure_retained_logical_inventory(
    snap: &Snapshot,
    target: &IndexTarget,
    cold_manifest: Option<&ColdVectorManifest>,
) -> Result<RetainedLogicalInventory> {
    let hot_extent_bytes = measure_hot_bytes(snap, target)?;
    let cold_extent_bytes = cold_manifest.map_or(0, ColdVectorManifest::total_logical_bytes);

    let dir_key = keys::spfresh_dir_key(target.table_id, target.vidx_id)?;
    let directory_bytes = match snap.get(&dir_key)? {
        Some(raw) => stored_raw_or_slab_bytes(&raw)? as u64,
        None => 0,
    };

    Ok(RetainedLogicalInventory {
        hot_extent_bytes,
        cold_extent_bytes,
        directory_bytes,
    })
}

#[derive(Clone, Copy)]
pub(super) struct ManifestReconcile<'a> {
    pub(super) manifest_key: &'a [u8],
    pub(super) old_manifest: &'a VecIndexManifest,
    pub(super) inventory: RetainedLogicalInventory,
    pub(super) target: IndexTarget,
}

pub(super) struct PersistPlan<'a> {
    pub(super) manifest_key: &'a [u8],
    pub(super) outcome: &'a LireOutcome,
    pub(super) kv_ops: &'a [KvOp],
    pub(super) delta_keys_to_clear: &'a [Delta],
    pub(super) vector_count: u64,
    pub(super) list_count: u32,
    pub(super) next_record_id: u64,
    pub(super) max_seen_version: u64,
    pub(super) max_ops: usize,
    pub(super) max_bytes: usize,
}

pub(super) struct PersistState {
    updated_cold_manifest: Option<ColdVectorManifest>,
    removed_cold_ptrs: Vec<ExtentPtr>,
    list_idx: usize,
    pub(super) del_list_idx: usize,
    kv_idx: usize,
    delta_idx: usize,
    deferred: bool,
    pub(super) dir_written: bool,
    pub(super) inventory: RetainedLogicalInventory,
    pub(super) extent_bytes_added: u64,
    pub(super) extent_bytes_removed: u64,
    pub(super) final_total_bytes: u64,
}

impl PersistState {
    pub(super) fn new(
        updated_cold_manifest: Option<ColdVectorManifest>,
        removed_cold_ptrs: Vec<ExtentPtr>,
        initial_inventory: RetainedLogicalInventory,
    ) -> Self {
        Self {
            updated_cold_manifest,
            removed_cold_ptrs,
            list_idx: 0,
            del_list_idx: 0,
            kv_idx: 0,
            delta_idx: 0,
            deferred: false,
            dir_written: false,
            inventory: initial_inventory,
            extent_bytes_added: 0,
            extent_bytes_removed: 0,
            final_total_bytes: initial_inventory.total_bytes(),
        }
    }

    pub(super) fn is_complete(&self, plan: &PersistPlan<'_>) -> bool {
        self.dir_written
            && self.list_idx == plan.outcome.updated_lists.len()
            && self.del_list_idx == plan.outcome.deleted_list_ids.len()
            && self.kv_idx == plan.kv_ops.len()
            && self.delta_idx == plan.delta_keys_to_clear.len()
    }

    fn record_hot_extent_delta(&mut self, removed: u64, added: u64) {
        self.inventory.apply_hot_delta(removed, added);
        self.extent_bytes_removed = self.extent_bytes_removed.saturating_add(removed);
        self.extent_bytes_added = self.extent_bytes_added.saturating_add(added);
    }

    fn record_directory_delta(&mut self, removed: u64, added: u64) {
        self.inventory.apply_directory_delta(removed, added);
    }
}

pub(super) fn build_kv_ops(
    snap: &Snapshot,
    target: &IndexTarget,
    batch: &CollectedDeltaBatch,
    moved_records: &[(VectorRecordId, PostingListId, u64)],
) -> Result<KvOpsBatch> {
    let mut upsert_by_id: HashMap<VectorRecordId, &PendingUpsert> =
        HashMap::with_capacity(batch.pending_upserts.len());
    for u in &batch.pending_upserts {
        upsert_by_id.insert(u.record_id, u);
    }

    let mut ops: Vec<KvOp> =
        Vec::with_capacity(batch.deleted_records.len() * 2 + moved_records.len() * 2);
    for (rec_id, comp_key) in &batch.deleted_records {
        ops.push((
            keys::spfresh_map_key(target.table_id, target.vidx_id, comp_key)?,
            None,
        ));
        ops.push((
            keys::spfresh_id_key(target.table_id, target.vidx_id, *rec_id)?,
            None,
        ));
    }

    let mut max_seen_version = batch.next_record_version;
    for &(rec_id, new_list_id, final_ver) in moved_records {
        max_seen_version = max_seen_version.max(final_ver.saturating_add(1));
        if let Some(u) = upsert_by_id.get(&rec_id) {
            let entry = SpfreshMapEntry {
                record_id: rec_id,
                list_id: new_list_id,
                version: final_ver,
                pk_hash: u.pk_hash,
            };
            ops.push((
                keys::spfresh_map_key(target.table_id, target.vidx_id, &u.comp_key)?,
                Some(entry.encode().to_vec()),
            ));
            if u.is_new {
                ops.push((
                    keys::spfresh_id_key(target.table_id, target.vidx_id, rec_id)?,
                    Some(encode_spfresh_table_key(&u.key)?),
                ));
            }
        } else {
            let id_key = keys::spfresh_id_key(target.table_id, target.vidx_id, rec_id)?;
            let raw_tk = snap
                .get(&id_key)?
                .ok_or_else(|| Error::corruption("spfresh_id missing moved record key"))?;
            let key = decode_spfresh_table_key(&raw_tk)?;
            let comp_key = key.encode_composite_key()?;
            let pk_hash = pk_hash_u64(&key.pk)?;
            let entry = SpfreshMapEntry {
                record_id: rec_id,
                list_id: new_list_id,
                version: final_ver,
                pk_hash,
            };
            ops.push((
                keys::spfresh_map_key(target.table_id, target.vidx_id, &comp_key)?,
                Some(entry.encode().to_vec()),
            ));
        }
    }

    Ok(KvOpsBatch {
        ops,
        max_seen_version,
    })
}

pub(super) fn tx_batch_limits(engine: &TableEngine) -> (usize, usize) {
    let limits = engine.store.limits();
    let max_ops = engine.lire_op_limit((limits.write_limit().operations / 2).max(16));
    let max_bytes = (limits.max_transfer_bytes / 2)
        .min(limits.write_limit().bytes / 2)
        .max(64 * 1024);
    (max_ops, max_bytes)
}

pub(super) fn persist_mutation_batches(
    engine: &TableEngine,
    target: &IndexTarget,
    ctx: &WriteContext,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<()> {
    loop {
        let invalidated_now = engine.execute_write_tx(target.table_id, ctx, |tx| {
            stage_tx_batch(tx, target, plan, state)
        })?;
        if invalidated_now {
            if state.deferred {
                engine.drain_lire(ctx)?;
            } else {
                engine.invalidate_spfresh_index(target.table_id, target.vidx_id);
            }
        }
        if state.is_complete(plan) {
            return Ok(());
        }
    }
}

fn stage_manifest_reconcile(tx: &mut TableWriteTx, reconcile: ManifestReconcile<'_>) -> Result<()> {
    let expected = reconcile.old_manifest.encode();
    if tx.value_equals(reconcile.manifest_key, &expected)? {
        let updated = VecIndexManifest {
            total_bytes: reconcile.inventory.total_bytes(),
            ..*reconcile.old_manifest
        };
        reconcile.inventory.write_hot_bytes(tx, &reconcile.target)?;
        tx.put(reconcile.manifest_key, &updated.encode())?;
    }
    Ok(())
}

pub(super) fn reconcile_manifest_total_bytes(
    engine: &TableEngine,
    table_id: TableId,
    ctx: &WriteContext,
    reconcile: ManifestReconcile<'_>,
) -> Result<()> {
    engine.execute_write_tx(table_id, ctx, |tx| stage_manifest_reconcile(tx, reconcile))
}

fn clear_if_unchanged(tx: &mut TableWriteTx, delta: &Delta) -> Result<()> {
    let expected = match &delta.vector {
        Some(vector) => encode_vec_delta_live(vector)?,
        None => encode_vec_delta_tombstone(),
    };
    if tx.value_equals(&delta.key, &expected)? {
        tx.delete(&delta.key)?;
    }
    Ok(())
}

pub(super) fn clear_delta_keys(
    engine: &TableEngine,
    table_id: TableId,
    ctx: &WriteContext,
    delta_keys: &[Delta],
    mut manifest_reconcile: Option<ManifestReconcile<'_>>,
) -> Result<()> {
    let (max_ops, _) = tx_batch_limits(engine);
    for chunk in delta_keys.chunks(max_ops) {
        let reconcile_now = manifest_reconcile.take();
        engine.execute_write_tx(table_id, ctx, |tx| {
            for delta in chunk {
                clear_if_unchanged(tx, delta)?;
            }
            if let Some(reconcile) = reconcile_now {
                stage_manifest_reconcile(tx, reconcile)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

pub(super) fn stage_tx_batch(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    // Only split publications need staging. A complete first transaction
    // keeps the normal atomic pair + directory write and release path.
    let (defer, invalidated_now) = if stage_updated_lists(tx, target, plan, state)?
        || stage_kv_ops(tx, plan, state)?
        || stage_deleted_lists(tx, target, plan, state)?
    {
        (true, false)
    } else {
        stage_directory(tx, target, plan, state)?
    };
    if defer {
        tx.defer_lire_batch(&keys::LireKeys::new(target.table_id, target.vidx_id)?)?;
        if !state.deferred {
            tx.mark_lire(target.table_id, target.vidx_id, false)?;
            state.deferred = true;
        }
        return Ok(false);
    }
    if invalidated_now {
        // All list changes are now either in this transaction or in the redo
        // log. Publish their final logical inventory with the directory.
        state.inventory.write_hot_bytes(tx, target)?;
        stage_manifest(tx, plan, state)?;
        if state.deferred {
            tx.mark_lire(target.table_id, target.vidx_id, true)?;
            // Keep delta tombstones visible until drain_lire installs the map.
            return Ok(true);
        }
    }
    stage_delta_clears(tx, plan, state)?;
    Ok(invalidated_now)
}

fn stage_updated_lists(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    while state.list_idx < plan.outcome.updated_lists.len() {
        let est_list = plan.outcome.updated_lists[state.list_idx].raw_vecs.len() * 2 + 4096;
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() + 12 >= plan.max_ops
                || tx.estimated_tkv1_bytes() + est_list >= plan.max_bytes)
        {
            return Ok(true);
        }
        let (old_b, new_b) = store_io::write_posting_list(
            tx,
            target.table_id,
            target.vidx_id,
            &plan.outcome.updated_lists[state.list_idx],
        )?;
        state.record_hot_extent_delta(old_b, new_b);
        state.list_idx += 1;
    }
    Ok(false)
}

fn stage_kv_ops(
    tx: &mut TableWriteTx,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    while state.kv_idx < plan.kv_ops.len() {
        let (k, v_opt) = &plan.kv_ops[state.kv_idx];
        let est = k.len() + v_opt.as_ref().map_or(0, Vec::len) + 16;
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() + 4 >= plan.max_ops
                || tx.estimated_tkv1_bytes() + est >= plan.max_bytes)
        {
            return Ok(true);
        }
        match v_opt {
            Some(v) => tx.put(k, v)?,
            None => tx.delete(k)?,
        }
        state.kv_idx += 1;
    }
    Ok(false)
}

fn stage_directory(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<(bool, bool)> {
    if state.dir_written {
        return Ok((false, false));
    }
    if tx.staged_len() > 0
        && (tx.staged_tx_ops() + 8 >= plan.max_ops
            || tx.estimated_tkv1_bytes() + 256 >= plan.max_bytes)
    {
        return Ok((true, false));
    }

    if let Some(cold_m) = state.updated_cold_manifest.take() {
        persist_cold_manifest(tx, target, &cold_m)?;
        tx.retire_manifest(
            target.table_id,
            &ColdVectorManifest::meta_key(target.table_id, target.vidx_id)?,
            std::mem::take(&mut state.removed_cold_ptrs),
        )?;
        state.inventory.cold_extent_bytes = cold_m.total_logical_bytes();
    }

    let (old_dir_b, new_dir_b) = store_io::write_centroid_directory_tx(
        tx,
        target.table_id,
        target.vidx_id,
        &plan.outcome.directory,
    )?;
    state.record_directory_delta(old_dir_b, new_dir_b);
    state.dir_written = true;
    Ok((false, true))
}

fn stage_manifest(
    tx: &mut TableWriteTx,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<()> {
    state.final_total_bytes = state.inventory.total_bytes();

    let manifest = VecIndexManifest {
        vector_count: plan.vector_count,
        list_count: plan.list_count,
        total_bytes: state.final_total_bytes,
        next_record_id: plan.next_record_id,
        next_record_version: plan.max_seen_version,
    };
    tx.put(plan.manifest_key, &manifest.encode())
}

fn persist_cold_manifest(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    cold_m: &ColdVectorManifest,
) -> Result<()> {
    let cold_key = ColdVectorManifest::meta_key(target.table_id, target.vidx_id)?;
    if cold_m.lists.is_empty() {
        if let Some(old_raw) = tx.get(&cold_key)? {
            tx.retire_blob(target.table_id, &cold_key, &old_raw)?;
            tx.delete(&cold_key)?;
        }
    } else {
        tx.put_cold_manifest(
            target.table_id,
            cold_key,
            cold_m.encode()?,
            cold_m.total_logical_bytes(),
        )?;
    }
    Ok(())
}

fn stage_deleted_lists(
    tx: &mut TableWriteTx,
    target: &IndexTarget,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<bool> {
    // Like updated lists, overflow deletes become empty LIRE values. Before
    // publication rollback discards them without retiring the live extents.
    while state.del_list_idx < plan.outcome.deleted_list_ids.len() {
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() + 4 >= plan.max_ops
                || tx.estimated_tkv1_bytes() + 256 >= plan.max_bytes)
        {
            return Ok(true);
        }
        let old_b = store_io::delete_posting_list(
            tx,
            target.table_id,
            target.vidx_id,
            plan.outcome.deleted_list_ids[state.del_list_idx],
        )?;
        state.record_hot_extent_delta(old_b, 0);
        state.del_list_idx += 1;
    }
    Ok(false)
}

fn stage_delta_clears(
    tx: &mut TableWriteTx,
    plan: &PersistPlan<'_>,
    state: &mut PersistState,
) -> Result<()> {
    while state.delta_idx < plan.delta_keys_to_clear.len() {
        let delta = &plan.delta_keys_to_clear[state.delta_idx];
        if tx.staged_len() > 0
            && (tx.staged_tx_ops() >= plan.max_ops
                || tx.estimated_tkv1_bytes() + delta.key.len() + 16 >= plan.max_bytes)
        {
            return Ok(());
        }
        clear_if_unchanged(tx, delta)?;
        state.delta_idx += 1;
    }
    Ok(())
}
