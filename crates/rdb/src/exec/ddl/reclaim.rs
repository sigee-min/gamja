//! Deterministic bounded-batch KV prefix reclamation and branch-pin-aware `SlabPort`
//! TOAST extent release for `DROP TABLE`, `TRUNCATE TABLE`, `DROP SCHEMA CASCADE`,
//! `DROP DATABASE`, and `DROP INDEX`.

use crate::{
    catalog::{DatabaseMeta, IndexMethod, TableMeta},
    exec::RdbEngine,
    storage::{
        branch_io::{LogicalMutation, prune_unpinned_rdb_history_durable, scan_prefix_all},
        commit_rdb_kv_ops_durable,
        keys::{
            db_index_prefix, db_row_prefix, db_sequence_prefix, index_prefix, is_rdb_row_key,
            table_all_indexes_prefix, table_row_prefix, table_sequence_prefix,
        },
        tuple::collect_toast_ptrs_raw,
    },
};
use branch::{keys as bkeys, pin_cache_for_store};
use contracts::{
    rdb::{RdbColumnType, RdbError, RdbResult},
    slab::{ExtentPtr, SlabPort},
    storage::KvDurabilityPort,
};
use std::sync::Arc;
use volume::{KvOp, Store};

const RECLAIM_BATCH_LIMIT: usize = volume::tree::MAX_SCAN;

impl RdbEngine {
    /// Reclaim all storage keys (primary rows, secondary BTree indexes, vector indexes,
    /// sequences, and unpinned history) + unpinned TOAST extents for `tbl`.
    pub(super) fn reclaim_table_storage(
        &self,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        drop_sequences: bool,
        reinit_vector_indexes: bool,
    ) -> RdbResult<()> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_database(root_db_id)?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;

        for ix in &indexes {
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                self.vector_indexes.drop_index(
                    (db.db_id, ix.index_oid),
                    &store,
                    self.slab.as_ref(),
                )?;
                if reinit_vector_indexes {
                    let dim = ix
                        .columns
                        .first()
                        .and_then(|c| tbl.column_index(c))
                        .and_then(|ci| match tbl.columns[ci].col_type {
                            RdbColumnType::Vector(Some(d)) => Some(d as usize),
                            _ => None,
                        })
                        .unwrap_or(0);
                    self.vector_indexes.build_index(
                        ix,
                        dim,
                        &[],
                        None,
                        &store,
                        self.slab.as_ref(),
                    )?;
                }
            }
        }

        let mut prefixes = vec![
            table_row_prefix(root_db_id, tbl.table_oid),
            table_all_indexes_prefix(root_db_id, tbl.table_oid),
        ];
        if drop_sequences {
            prefixes.push(table_sequence_prefix(root_db_id, tbl.table_oid));
        }

        if let Some(branch_name) = db.branch_id.as_deref() {
            self.tombstone_branch_prefixes(&store, branch_name, &prefixes)?;
        } else {
            self.reclaim_main_prefixes(&store, &prefixes)?;
        }
        Ok(())
    }

    /// Reclaim all KV entries belonging to a single BTree secondary index.
    pub(super) fn reclaim_btree_index_storage(
        &self,
        db: &DatabaseMeta,
        table_oid: u32,
        index_oid: u32,
    ) -> RdbResult<()> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_database(root_db_id)?;
        let pfx = index_prefix(root_db_id, table_oid, index_oid);
        if let Some(branch_name) = db.branch_id.as_deref() {
            self.tombstone_branch_prefixes(&store, branch_name, &[pfx])
        } else {
            self.reclaim_main_prefixes(&store, &[pfx])
        }
    }

    /// Reclaim all storage, branches, vector indexes, and catalog metadata for `DROP DATABASE`.
    pub(crate) fn reclaim_database_storage(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
    ) -> RdbResult<()> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let tables = self.catalog.list_tables(db.db_id)?;
        let indexes = self.catalog.list_indexes(db.db_id)?;
        let store = self.store_for_database(root_db_id)?;

        // Drop persisted vector indexes owned by this database first.
        for ix in &indexes {
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                self.vector_indexes.drop_index(
                    (db.db_id, ix.index_oid),
                    &store,
                    self.slab.as_ref(),
                )?;
            }
        }

        if db.branch_id.is_none() {
            // Root/primary database: reclaim all rows, secondary indexes, sequences, and history
            // on the database family's authoritative shard store.
            let db_prefixes = [
                db_row_prefix(root_db_id),
                db_index_prefix(root_db_id),
                db_sequence_prefix(root_db_id),
            ];
            self.reclaim_main_prefixes(&store, &db_prefixes)?;
            self.store_router
                .unpin_shard(&crate::storage::shard_key_for_database(root_db_id))
                .map_err(RdbError::from_model_error)?;
        }

        // Clean up catalog rows belonging to this database.
        for ix in &indexes {
            self.catalog
                .delete_index(cluster, db.db_id, &ix.schema_name, &ix.name)?;
        }
        for tbl in &tables {
            self.catalog
                .delete_table(cluster, db.db_id, &tbl.schema_name, &tbl.name)?;
        }
        for schema in self.catalog.list_schemas(db.db_id)? {
            self.catalog.delete_schema(db.db_id, &schema.name)?;
        }
        Ok(())
    }

    fn reclaim_main_prefixes(&self, store: &Arc<Store>, prefixes: &[Vec<u8>]) -> RdbResult<()> {
        let durability = self
            .store_router
            .durability_for_store(store)
            .map_err(RdbError::from_model_error)?;
        let pin_cache = pin_cache_for_store(store.id());
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        let pins_active = pin_cache
            .has_any_pins_snap(&snap)
            .map_err(RdbError::from_model_error)?;
        drop(snap);

        if pins_active {
            // Active COW branch pin exists: preserve pre-images in `\x82branch_hist/` via
            // `commit_ddl_mutations` and retain TOAST pointers until the branch is dropped!
            for prefix in prefixes {
                loop {
                    let snap = store.snapshot().map_err(RdbError::from_model_error)?;
                    if !snap.may_contain_prefix(prefix) {
                        break;
                    }
                    let page = snap
                        .scan_prefix(prefix, None, RECLAIM_BATCH_LIMIT)
                        .map_err(RdbError::from_model_error)?;
                    if page.entries.is_empty() {
                        break;
                    }
                    let mutations: Vec<LogicalMutation> = page
                        .entries
                        .iter()
                        .map(|(k, _)| LogicalMutation::Delete(k.clone()))
                        .collect();
                    drop(page);
                    drop(snap);
                    let outcome = self.tx_manager.commit_ddl_mutations(
                        store,
                        durability.as_ref(),
                        None,
                        None,
                        &mutations,
                    )?;
                    if !outcome.retired_toast_to_release.is_empty() {
                        let _ = self.slab.release_batch(&outcome.retired_toast_to_release);
                    }
                }
            }
            return Ok(());
        }

        // Zero active branch pins: reclaim keys directly in bounded batches and release every
        // TOAST extent referenced by deleted primary rows.
        for prefix in prefixes {
            delete_main_prefix_and_toast(store, durability.as_ref(), prefix, self.slab.as_ref())?;
        }
        // Also prune any residual unpinned RDB history keys + TOAST extents.
        let _ = prune_unpinned_rdb_history_durable(store, self.slab.as_ref(), durability.as_ref())
            .map_err(RdbError::from_model_error)?;
        Ok(())
    }

    fn tombstone_branch_prefixes(
        &self,
        store: &Arc<Store>,
        branch_name: &str,
        prefixes: &[Vec<u8>],
    ) -> RdbResult<()> {
        let durability = self
            .store_router
            .durability_for_store(store)
            .map_err(RdbError::from_model_error)?;
        for prefix in prefixes {
            let snap = store.snapshot().map_err(RdbError::from_model_error)?;
            let visible = scan_prefix_all(store, &snap, Some(branch_name), None, prefix)
                .map_err(RdbError::from_model_error)?;
            drop(snap);
            for chunk in visible.chunks(RECLAIM_BATCH_LIMIT) {
                let mutations: Vec<LogicalMutation> = chunk
                    .iter()
                    .map(|(k, _)| LogicalMutation::Delete(k.clone()))
                    .collect();
                let outcome = self.tx_manager.commit_ddl_mutations(
                    store,
                    durability.as_ref(),
                    None,
                    Some(branch_name),
                    &mutations,
                )?;
                if !outcome.retired_toast_to_release.is_empty() {
                    let _ = self.slab.release_batch(&outcome.retired_toast_to_release);
                }
            }
        }
        Ok(())
    }
}

fn delete_main_prefix_and_toast(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    prefix: &[u8],
    slab: &dyn SlabPort,
) -> RdbResult<()> {
    loop {
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        if !snap.may_contain_prefix(prefix) {
            break;
        }
        let page = snap
            .scan_prefix(prefix, None, RECLAIM_BATCH_LIMIT)
            .map_err(RdbError::from_model_error)?;
        if page.entries.is_empty() {
            break;
        }
        let mut del_keys: Vec<Vec<u8>> = Vec::with_capacity(page.entries.len());
        let mut freed_toast: Vec<ExtentPtr> = Vec::new();
        for (k, v) in &page.entries {
            if is_rdb_row_key(k) {
                freed_toast.extend(collect_toast_ptrs_raw(v).map_err(RdbError::from_model_error)?);
            }
            del_keys.push(k.clone());
        }
        drop(page);
        drop(snap);

        let ops: Vec<KvOp<'_>> = del_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        commit_rdb_kv_ops_durable(store, durability, 0, &ops)
            .map_err(RdbError::from_model_error)?;
        if !freed_toast.is_empty() {
            let _ = slab.release_batch(&freed_toast);
        }
    }

    // Also delete any `\x82branch_hist/<prefix>*` and matching `\x82branch_hgen/` entries if unpinned.
    let mut hist_prefix = Vec::with_capacity(bkeys::HIST.len() + prefix.len());
    hist_prefix.extend_from_slice(bkeys::HIST);
    hist_prefix.extend_from_slice(prefix);
    let hist_page_limit = (store.limits().max_write_operations / 2).clamp(1, RECLAIM_BATCH_LIMIT);
    let hist_lock = branch::history_maintenance_lock(store);
    loop {
        let hist_guard = hist_lock.lock();
        let snap = store.snapshot().map_err(RdbError::from_model_error)?;
        if !snap.may_contain_prefix(&hist_prefix) {
            break;
        }
        let page = snap
            .scan_prefix(&hist_prefix, None, hist_page_limit)
            .map_err(RdbError::from_model_error)?;
        if page.entries.is_empty() {
            break;
        }
        let mut del_keys: Vec<Vec<u8>> = Vec::with_capacity(page.entries.len() * 2);
        let mut freed_toast: Vec<ExtentPtr> = Vec::new();
        for (hk, hv) in &page.entries {
            if let Ok((uk, write_gen)) = bkeys::decode_branch_hist_key(hk) {
                if is_rdb_row_key(uk)
                    && let Ok(bkeys::OverlayEntry::Live(raw)) = bkeys::decode_overlay_value(hv)
                {
                    freed_toast
                        .extend(collect_toast_ptrs_raw(raw).map_err(RdbError::from_model_error)?);
                }
                del_keys.push(
                    bkeys::branch_hist_gen_key(write_gen, uk)
                        .map_err(RdbError::from_model_error)?,
                );
            }
            del_keys.push(hk.clone());
        }
        drop(page);
        drop(snap);

        let ops: Vec<KvOp<'_>> = del_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        commit_rdb_kv_ops_durable(store, durability, 0, &ops)
            .map_err(RdbError::from_model_error)?;
        drop(hist_guard);
        if !freed_toast.is_empty() {
            let _ = slab.release_batch(&freed_toast);
        }
    }
    Ok(())
}
