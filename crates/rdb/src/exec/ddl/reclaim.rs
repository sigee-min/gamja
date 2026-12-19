//! Deterministic bounded-batch KV prefix reclamation and branch-pin-aware `SlabPort`
//! TOAST extent release for `DROP TABLE`, `TRUNCATE TABLE`, `DROP SCHEMA CASCADE`,
//! `DROP DATABASE`, and `DROP INDEX`.

use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, TableMeta},
    exec::RdbEngine,
    storage::{
        branch_io::{
            LogicalMutation, ReclaimFence, ReclaimPage, Retirement, StoreCommitGuard,
            has_reclaim_page, preflight, prune_unpinned_rdb_history_durable, scan_prefix_all,
            store_commit_lock,
        },
        keys::{
            db_index_prefix, db_row_prefix, db_sequence_prefix, index_prefix, is_rdb_row_key,
            table_all_indexes_prefix, table_row_prefix, table_sequence_prefix,
        },
    },
};
use branch::pin_cache_for_store;
use contracts::{
    rdb::{RdbColumnType, RdbError, RdbResult},
    slab::SlabPort,
    storage::KvDurabilityPort,
    table::TransactWriteAction as Write,
};
use std::sync::Arc;
use volume::{KvOp, Store};

const RECLAIM_BATCH_LIMIT: usize = volume::tree::MAX_SCAN;

impl RdbEngine {
    /// Read-only storage preflight run before atomic catalog mutations so `store_commit_lock`
    /// is never held across `TableEngine::transact_write`.
    pub(super) fn preflight_table_storage(
        &self,
        db: &DatabaseMeta,
        tables: &[TableMeta],
    ) -> RdbResult<()> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_database(root_db_id)?;
        let lock = store_commit_lock(&store);
        let _guard = lock.lock();
        let snap = store.snapshot()?;
        let branch = db.branch_id.as_deref();
        let _ = preflight_main(&store, &snap, branch)?;
        for tbl in tables {
            preflight::rows(&snap, branch, &table_row_prefix(root_db_id, tbl.table_oid))?;
        }
        Ok(())
    }

    /// Reclaim all storage keys (primary rows, secondary BTree indexes, vector indexes,
    /// sequences, and unpinned history) + unpinned TOAST extents for the entire statement.
    pub(super) fn reclaim_table_storage(
        &self,
        db: &DatabaseMeta,
        tables: &[TableMeta],
        drop_sequences: bool,
        reinit_vector_indexes: bool,
        known_indexes: Option<&[IndexMeta]>,
    ) -> RdbResult<()> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let store = self.store_for_database(root_db_id)?;
        let lock = store_commit_lock(&store);
        let guard = lock.lock();
        let snap = store.snapshot()?;
        let branch = db.branch_id.as_deref();
        let pinned = preflight_main(&store, &snap, branch)?;
        for tbl in tables {
            preflight::rows(&snap, branch, &table_row_prefix(root_db_id, tbl.table_oid))?;
        }
        drop(snap);
        let mut prefixes = Vec::new();
        for tbl in tables {
            let fetched;
            let indexes = match known_indexes {
                Some(ixs) => ixs,
                None => {
                    fetched = self
                        .catalog
                        .list_indexes_for_table(db.db_id, tbl.table_oid)?;
                    &fetched
                }
            };

            for ix in indexes {
                if ix.table_oid != tbl.table_oid {
                    continue;
                }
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

            prefixes.extend([
                table_row_prefix(root_db_id, tbl.table_oid),
                table_all_indexes_prefix(root_db_id, tbl.table_oid),
            ]);
            if drop_sequences {
                prefixes.push(table_sequence_prefix(root_db_id, tbl.table_oid));
            }
        }
        if let Some(branch_name) = branch {
            self.tombstone_branch_prefixes(&guard, &store, branch_name, &prefixes)?;
        } else {
            self.reclaim_main_prefixes(
                Some(&guard),
                pinned,
                &store,
                &prefixes,
                &mut ReclaimFence::default(),
            )?;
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
        let lock = store_commit_lock(&store);
        let guard = lock.lock();
        let pinned = preflight_main(&store, &store.snapshot()?, db.branch_id.as_deref())?;
        let pfx = index_prefix(root_db_id, table_oid, index_oid);
        if let Some(branch_name) = db.branch_id.as_deref() {
            self.tombstone_branch_prefixes(&guard, &store, branch_name, &[pfx])
        } else {
            self.reclaim_main_prefixes(
                Some(&guard),
                pinned,
                &store,
                &[pfx],
                &mut ReclaimFence::default(),
            )
        }
    }

    /// Keep the physical owner, ordinary SQL and the signed operation under
    /// one lifecycle. An interrupted close hides the catalog row from SQL;
    /// only the original operation can obtain another matching plan.
    pub fn drop_owned_database(
        &self,
        plan: crate::catalog::publication::DatabaseDrop,
        mut step: impl FnMut(
            bool,
            Vec<Write>,
            &mut dyn FnMut(model::KvCommitDeadline) -> model::Result<()>,
        ) -> model::Result<()>,
        finish: impl FnOnce(Vec<Write>) -> model::Result<()>,
    ) -> model::Result<()> {
        let writers = self.database_lifecycle.write();
        let _schema = self.schema_guard.lock();
        let db = &plan.db;
        let databases = self
            .catalog
            .list_databases(&db.cluster_id)
            .map_err(model::Error::backend)?;
        if !databases.contains(db) || databases.iter().any(|d| d.parent_db_id == Some(db.db_id)) {
            return Err(model::Error::conflict(
                "database changed or has COW children",
            ));
        }
        let store = self
            .store_for_database(db.db_id)
            .map_err(model::Error::backend)?;
        let lock = store_commit_lock(&store);
        if let Some(close) = plan.close {
            let guard = lock.lock();
            let snap = store.snapshot()?;
            super::RdbBranchAdapter::check_no_pending_children(&snap, db)?;
            preflight_main(&store, &snap, None)?;
            preflight::rows(&snap, None, &db_row_prefix(db.db_id))?;
            drop(snap);
            drop(guard);
            step(true, close, &mut |_| Ok(()))?;
        }
        // A pending transaction rechecks the physical ID at commit. Once
        // closed, unrelated databases can immediately continue writing.
        drop(writers);
        let checkpoint = [b"\x83rdb_sys/drop/".as_slice(), plan.incarnation.as_bytes()].concat();
        let mut reserve = |effect: &mut dyn FnMut(model::KvCommitDeadline) -> model::Result<()>| {
            step(false, plan.guards.clone(), effect)
        };
        let mut fence = ReclaimFence {
            checkpoint: Some(checkpoint),
            reserve: Some(&mut reserve),
        };
        self.drain_reclaim(&store, &mut fence)?;
        self.reclaim_database(None, db, &mut fence)
            .map_err(model::Error::backend)?;
        loop {
            let page = self.catalog.drop_children(db.db_id)?;
            if page.is_empty() {
                break;
            }
            let mut writes = plan.guards.clone();
            writes.extend(page);
            step(false, writes, &mut |_| Ok(()))?;
        }
        finish(plan.finish)
    }

    /// Reclaim storage and vector indexes for `DROP DATABASE`.
    pub(crate) fn reclaim_database_storage(
        &self,
        guard: &StoreCommitGuard<'_>,
        db: &DatabaseMeta,
    ) -> RdbResult<Vec<IndexMeta>> {
        self.reclaim_database(Some(guard), db, &mut ReclaimFence::default())
    }

    fn reclaim_database(
        &self,
        guard: Option<&StoreCommitGuard<'_>>,
        db: &DatabaseMeta,
        fence: &mut ReclaimFence<'_>,
    ) -> RdbResult<Vec<IndexMeta>> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        let indexes = self.catalog.list_indexes(db.db_id)?;
        let store = self.store_for_database(root_db_id)?;

        if guard.is_some_and(|g| g.store_id() != store.id()) {
            return Err(model::Error::conflict("wrong database store guard").into());
        }
        let snap = store.snapshot()?;
        let pinned = preflight_main(&store, &snap, db.branch_id.as_deref())?;
        if db.branch_id.is_none() {
            preflight::rows(&snap, None, &db_row_prefix(root_db_id))?;
        }
        drop(snap);
        for ix in &indexes {
            if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
                fence.run(|_| {
                    self.vector_indexes
                        .drop_index((db.db_id, ix.index_oid), &store, self.slab.as_ref())
                        .map_err(model::Error::backend)
                })?;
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
            self.reclaim_main_prefixes(guard, pinned, &store, &db_prefixes, fence)?;
            // The page cursor may already be retired on retry. The parent
            // and operation reservation still gate every remaining effect.
            if let Some(key) = fence.checkpoint.take()
                && let Some(last) = store.snapshot()?.get(&key)?
            {
                let durability = self.store_router.durability_for_store(&store)?;
                fence.run(|deadline| {
                    use contracts::storage::{KvBatchOp, KvCommitStatus, encode_tkv1_ops};
                    let deadline = deadline.ok_or(model::Error::Unauthorized)?;
                    let batch = encode_tkv1_ops(
                        [KvBatchOp::AssertEq(&key, &last), KvBatchOp::Delete(&key)],
                        2,
                    )?;
                    durability.before_write(0)?;
                    if !matches!(
                        durability.commit_conditional_before(0, &batch, deadline)?,
                        KvCommitStatus::Committed
                    ) {
                        return Err(model::Error::conflict(
                            "reclaim checkpoint changed or expired",
                        ));
                    }
                    durability.after_commit(0, store.generation()?)
                })?;
            }
            fence.run(|_| {
                self.store_router
                    .unpin_shard(&crate::storage::shard_key_for_database(root_db_id))
            })?;
        }

        Ok(indexes)
    }

    // Keep the schema guard, but release the history writer first. Catalog
    // writes can share the database shard and take the table side of its cut fence.
    pub(crate) fn delete_database_catalog(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        indexes: &[IndexMeta],
    ) -> RdbResult<()> {
        let tables = self.catalog.list_tables(db.db_id)?;
        for ix in indexes {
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
        self.catalog.delete_database(cluster, &db.name)
    }

    fn drain_reclaim(&self, store: &Store, fence: &mut ReclaimFence<'_>) -> model::Result<()> {
        let prefix = contracts::slab::release_intent::RELEASE_INTENT_PREFIX;
        if has_reclaim_page(store, prefix, None)? {
            fence
                .run(|_| volume::drain_slab_release_intents(store, self.slab.as_ref()).map(drop))?;
        }
        Ok(())
    }

    fn reclaim_main_prefixes(
        &self,
        guard: Option<&StoreCommitGuard<'_>>,
        pins_active: bool,
        store: &Arc<Store>,
        prefixes: &[Vec<u8>],
        fence: &mut ReclaimFence<'_>,
    ) -> RdbResult<()> {
        let durability = self
            .store_router
            .durability_for_store(store)
            .map_err(RdbError::from_model_error)?;
        if pins_active || fence.checkpoint.is_some() {
            // The serialized commit preserves pinned pre-images and can
            // atomically publish signed progress alongside release intents.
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
                    let checkpoint = fence.checkpoint.clone();
                    fence.run(|deadline| {
                        // Table preparation takes the shared side of the cut
                        // fence. Acquire the history writer only inside the vote.
                        let lock = store_commit_lock(store);
                        let held;
                        let writer = if let Some(g) = guard {
                            g
                        } else {
                            held = lock.lock();
                            &held
                        };
                        self.tx_manager
                            .commit_ddl_locked(
                                writer,
                                store,
                                durability.as_ref(),
                                None,
                                &mutations,
                                checkpoint.zip(deadline),
                            )
                            .map(drop)
                            .map_err(model::Error::backend)
                    })?;
                    self.drain_reclaim(store, fence)?;
                }
                if !pins_active {
                    crate::storage::branch_io::prune_history(
                        guard,
                        store,
                        self.slab.as_ref(),
                        durability.as_ref(),
                        None,
                        prefix,
                        fence,
                    )?;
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
        let _ = prune_unpinned_rdb_history_durable(
            guard.ok_or_else(|| model::Error::conflict("missing history guard"))?,
            store,
            self.slab.as_ref(),
            durability.as_ref(),
            None,
        )
        .map_err(RdbError::from_model_error)?;
        Ok(())
    }

    fn tombstone_branch_prefixes(
        &self,
        guard: &StoreCommitGuard<'_>,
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
            let visible = scan_prefix_all(&snap, Some(branch_name), None, prefix)
                .map_err(RdbError::from_model_error)?;
            drop(snap);
            let mut remaining = visible.as_slice();
            while !remaining.is_empty() {
                let chunk = &remaining[..remaining.len().min(RECLAIM_BATCH_LIMIT)];
                let mutations: Vec<LogicalMutation> = chunk
                    .iter()
                    .map(|(k, _)| LogicalMutation::Delete(k.clone()))
                    .collect();
                let count = self.tx_manager.commit_ddl_locked(
                    guard,
                    store,
                    durability.as_ref(),
                    Some(branch_name),
                    &mutations,
                    None,
                )?;
                remaining = &remaining[count..];
                volume::drain_slab_release_intents(store, self.slab.as_ref())?;
            }
        }
        Ok(())
    }
}

// Root DDL also sweeps the store's residual history when no pins remain.
fn preflight_main(
    store: &Store,
    snap: &volume::Snapshot,
    branch: Option<&str>,
) -> model::Result<bool> {
    let pinned = pin_cache_for_store(store.id()).has_any_pins_snap(snap)?;
    if branch.is_none() && !pinned {
        preflight::history(snap, None)?;
    }
    Ok(pinned)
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
        let mut retired = Retirement::default();
        let mut budget = ReclaimPage::default();
        let mut ops = Vec::with_capacity(page.entries.len());
        for (k, v) in &page.entries {
            if is_rdb_row_key(k) {
                retired.collect(&snap, k, v)?;
            }
            if !budget.admit(store, ops.len() + 1, &mut retired)? {
                break;
            }
            ops.push(KvOp::Delete(k));
        }
        if retired.commit(store, durability, 0, &snap, &ops, None)? {
            volume::drain_slab_release_intents(store, slab)?;
        }
    }
    Ok(())
}
