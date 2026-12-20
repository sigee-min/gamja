//! Deterministic bounded-batch KV prefix reclamation and branch-pin-aware `SlabPort`
//! TOAST extent release for `DROP TABLE`, `TRUNCATE TABLE`, `DROP SCHEMA CASCADE`,
//! `DROP DATABASE`, and `DROP INDEX`.

use super::dependencies::{format_table_list, plan_drop_fk_dependents};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, SchemaMeta, TableMeta},
    exec::{RdbEngine, transaction::StatementSession},
    sql::ast::Statement,
    storage::{
        branch_io::{
            LogicalMutation, RdbBranchAdapter, ReclaimFence, ReclaimPage, Retirement,
            StoreCommitGuard, has_reclaim_page, preflight, prune_unpinned_rdb_history_durable,
            scan_prefix_all, store_commit_lock,
        },
        keys::{
            db_index_prefix, db_row_prefix, db_sequence_prefix, index_prefix, is_rdb_row_key,
            table_all_indexes_prefix, table_row_prefix, table_sequence_prefix,
        },
    },
};
use branch::pin_cache_for_store;
use contracts::{
    rdb::{RdbColumnType, RdbCommandTag, RdbError, RdbErrorCode, RdbResult},
    slab::SlabPort,
    storage::KvDurabilityPort,
    table::TransactWriteAction as Write,
};
use std::{collections::HashSet, slice, sync::Arc};
use volume::{KvOp, Store};

const RECLAIM_BATCH_LIMIT: usize = volume::tree::MAX_SCAN;

impl RdbEngine {
    fn database_store(&self, db: &DatabaseMeta) -> RdbResult<(u32, Arc<Store>)> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        Ok((root_db_id, self.store_for_database(root_db_id)?))
    }

    pub(super) fn exec_drop_ddl(
        &self,
        session: &StatementSession<'_>,
        db: &DatabaseMeta,
        stmt: Statement,
    ) -> RdbResult<RdbCommandTag> {
        let cluster = &session.cluster;
        let (tag, schema, name, if_exists, restart_identity, cascade) = match stmt {
            Statement::DropSchema {
                name,
                if_exists,
                cascade,
            } => {
                self.drop_schema(cluster, db, &name, if_exists, cascade)?;
                return Ok(RdbCommandTag::DropSchema);
            }
            Statement::DropTable {
                schema,
                name,
                if_exists,
                cascade,
            } => (
                RdbCommandTag::DropTable,
                schema,
                name,
                if_exists,
                true,
                cascade,
            ),
            Statement::TruncateTable {
                schema,
                name,
                restart_identity,
                cascade,
            } => (
                RdbCommandTag::TruncateTable,
                schema,
                name,
                false,
                restart_identity,
                cascade,
            ),
            _ => return Err(RdbError::internal("non-drop DDL passed to exec_drop_ddl")),
        };
        let s = schema.unwrap_or_else(|| session.schema.clone());
        let Some(tbl) = self.catalog.get_table(db.db_id, &s, &name)? else {
            if !if_exists {
                return Err(RdbError::undefined_table(format!(
                    "table \"{s}.{name}\" does not exist"
                )));
            }
            return Ok(tag);
        };
        let dependents: Vec<_> = self
            .catalog
            .list_inbound_fk_tables(db.db_id, &tbl.schema_name, &tbl.name)?
            .into_iter()
            .filter(|t| t.table_oid != tbl.table_oid)
            .collect();
        let targets = slice::from_ref(&tbl);
        if !dependents.is_empty() {
            let refs = format_table_list(&dependents);
            if tag == RdbCommandTag::TruncateTable {
                return Err(RdbError::feature_not_supported(if cascade {
                    format!(
                        "TRUNCATE ... CASCADE for table \"{s}.{name}\" is not supported because referencing tables ({refs}) cannot be truncated atomically"
                    )
                } else {
                    format!(
                        "cannot truncate a table referenced in a foreign key constraint: table \"{s}.{name}\" is referenced by {refs}"
                    )
                }));
            }
            if !cascade {
                return Err(RdbError::new(
                    RdbErrorCode::DependentObjectsStillExist,
                    format!(
                        "cannot drop table \"{s}.{name}\" because other objects depend on it: {refs}"
                    ),
                ));
            }
        }
        if tag == RdbCommandTag::TruncateTable {
            self.reclaim_table_storage(db, targets, restart_identity, true, None)?;
        } else {
            let dependent_updates = plan_drop_fk_dependents(dependents, targets);
            let indexes = self
                .catalog
                .list_indexes_for_table(db.db_id, tbl.table_oid)?;
            self.drop_tables_and_reclaim(cluster, db, targets, &dependent_updates, &indexes, None)?;
        }
        Ok(tag)
    }

    fn drop_schema(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        name: &str,
        if_exists: bool,
        cascade: bool,
    ) -> RdbResult<()> {
        let Some(schema_meta) = self.catalog.get_schema(db.db_id, name)? else {
            if !if_exists {
                return Err(RdbError::new(
                    RdbErrorCode::InvalidSchemaName,
                    format!("schema \"{name}\" does not exist"),
                ));
            }
            return Ok(());
        };
        let all_tables = self.catalog.list_tables(db.db_id)?;
        let dropped_tables: Vec<_> = all_tables
            .iter()
            .filter(|t| t.schema_name.eq_ignore_ascii_case(name))
            .cloned()
            .collect();
        let all_indexes = self.catalog.list_indexes(db.db_id)?;
        if !cascade {
            if !dropped_tables.is_empty()
                || all_indexes
                    .iter()
                    .any(|ix| ix.schema_name.eq_ignore_ascii_case(name))
            {
                return Err(RdbError::new(
                    RdbErrorCode::DependentObjectsStillExist,
                    format!("cannot drop schema \"{name}\" because other objects depend on it"),
                ));
            }
            return self.drop_tables_and_reclaim(cluster, db, &[], &[], &[], Some(&schema_meta));
        }
        let dropped_oids: HashSet<u32> = dropped_tables.iter().map(|t| t.table_oid).collect();
        let indexes: Vec<_> = all_indexes
            .into_iter()
            .filter(|ix| dropped_oids.contains(&ix.table_oid))
            .collect();
        let dependent_updates = plan_drop_fk_dependents(all_tables, &dropped_tables);
        self.drop_tables_and_reclaim(
            cluster,
            db,
            &dropped_tables,
            &dependent_updates,
            &indexes,
            Some(&schema_meta),
        )
    }

    pub(super) fn drop_root_database(&self, cluster: &str, db: &DatabaseMeta) -> RdbResult<()> {
        if let Some(child) = self
            .catalog
            .list_databases(cluster)?
            .into_iter()
            .find(|d| d.db_id != db.db_id && d.parent_db_id == Some(db.db_id))
        {
            return Err(RdbError::new(
                RdbErrorCode::InvalidCatalogName,
                format!(
                    "cannot drop database \"{}\" while COW child database \"{}\" exists",
                    db.name, child.name
                ),
            ));
        }
        let store = self.store_for_database(db.db_id)?;
        let lock = store_commit_lock(&store);
        let indexes = self.reclaim_database_storage(&lock.lock(), db)?;
        self.delete_database_catalog(cluster, db, &indexes)
    }

    fn drop_tables_and_reclaim(
        &self,
        cluster: &str,
        db: &DatabaseMeta,
        targets: &[TableMeta],
        dependent_updates: &[(TableMeta, TableMeta)],
        indexes: &[IndexMeta],
        schema: Option<&SchemaMeta>,
    ) -> RdbResult<()> {
        let total_writes =
            targets.len() + dependent_updates.len() + indexes.len() + usize::from(schema.is_some());
        if total_writes > contracts::table::MAX_TRANSACT_WRITE_ITEMS {
            return Err(RdbError::feature_not_supported(format!(
                "too many dependent catalog objects ({total_writes} > {})",
                contracts::table::MAX_TRANSACT_WRITE_ITEMS
            )));
        }
        // Validate storage before publishing the atomic catalog deletion so a storage
        // preflight error never leaves catalog metadata mutated, and release the store
        // commit lock before `transact_write`.
        if !targets.is_empty() {
            let (root_db_id, store) = self.database_store(db)?;
            let lock = store_commit_lock(&store);
            let _guard = lock.lock();
            preflight_tables(&store, root_db_id, db.branch_id.as_deref(), targets)?;
        }
        self.catalog.drop_tables_with_dependents(
            cluster,
            targets,
            dependent_updates,
            indexes,
            schema,
        )?;
        if !targets.is_empty() {
            self.reclaim_table_storage(db, targets, true, false, Some(indexes))?;
        }
        Ok(())
    }

    /// Reclaim all storage keys (primary rows, secondary BTree indexes, vector indexes,
    /// sequences, and unpinned history) + unpinned TOAST extents for the entire statement.
    fn reclaim_table_storage(
        &self,
        db: &DatabaseMeta,
        tables: &[TableMeta],
        drop_sequences: bool,
        reinit_vector_indexes: bool,
        known_indexes: Option<&[IndexMeta]>,
    ) -> RdbResult<()> {
        let (root_db_id, store) = self.database_store(db)?;
        let lock = store_commit_lock(&store);
        let guard = lock.lock();
        let branch = db.branch_id.as_deref();
        let pinned = preflight_tables(&store, root_db_id, branch, tables)?;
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

            for ix in indexes.iter().filter(|ix| {
                ix.table_oid == tbl.table_oid
                    && matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh)
            }) {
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

            prefixes.extend([
                table_row_prefix(root_db_id, tbl.table_oid),
                table_all_indexes_prefix(root_db_id, tbl.table_oid),
            ]);
            if drop_sequences {
                prefixes.push(table_sequence_prefix(root_db_id, tbl.table_oid));
            }
        }
        self.reclaim_store_prefixes(&guard, pinned, &store, branch, &prefixes)
    }

    /// Reclaim storage belonging to a single vector or BTree secondary index.
    pub(super) fn reclaim_index_storage(&self, db: &DatabaseMeta, ix: &IndexMeta) -> RdbResult<()> {
        let (root_db_id, store) = self.database_store(db)?;
        if matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
            return self.vector_indexes.drop_index(
                (db.db_id, ix.index_oid),
                &store,
                self.slab.as_ref(),
            );
        }
        let lock = store_commit_lock(&store);
        let guard = lock.lock();
        let branch = db.branch_id.as_deref();
        let pinned = preflight_main(&store, &store.snapshot()?, branch)?;
        let pfx = index_prefix(root_db_id, ix.table_oid, ix.index_oid);
        self.reclaim_store_prefixes(&guard, pinned, &store, branch, &[pfx])
    }

    fn reclaim_store_prefixes(
        &self,
        guard: &StoreCommitGuard<'_>,
        pinned: bool,
        store: &Arc<Store>,
        branch: Option<&str>,
        prefixes: &[Vec<u8>],
    ) -> RdbResult<()> {
        if let Some(branch_name) = branch {
            self.tombstone_branch_prefixes(guard, store, branch_name, prefixes)
        } else {
            self.reclaim_main_prefixes(
                Some(guard),
                pinned,
                store,
                prefixes,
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
            RdbBranchAdapter::check_no_pending_children(&snap, db)?;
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
        let indexes = self.catalog.list_indexes(db.db_id)?;
        let (root_db_id, store) = self.database_store(db)?;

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
        let durability = self.store_router.durability_for_store(store)?;
        if pins_active || fence.checkpoint.is_some() {
            // The serialized commit preserves pinned pre-images and can
            // atomically publish signed progress alongside release intents.
            for prefix in prefixes {
                while let Some(mutations) = next_prefix_page(store, prefix)?.map(|(_, page)| {
                    page.entries
                        .iter()
                        .map(|(k, _)| LogicalMutation::Delete(k.clone()))
                        .collect::<Vec<_>>()
                }) {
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
        )?;
        Ok(())
    }

    fn tombstone_branch_prefixes(
        &self,
        guard: &StoreCommitGuard<'_>,
        store: &Arc<Store>,
        branch_name: &str,
        prefixes: &[Vec<u8>],
    ) -> RdbResult<()> {
        let durability = self.store_router.durability_for_store(store)?;
        for prefix in prefixes {
            let visible = scan_prefix_all(&store.snapshot()?, Some(branch_name), None, prefix)?;
            let mut remaining = visible.as_slice();
            while !remaining.is_empty() {
                let chunk = &remaining[..remaining.len().min(RECLAIM_BATCH_LIMIT)];
                let mutations: Vec<_> = chunk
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

fn next_prefix_page(
    store: &Store,
    prefix: &[u8],
) -> model::Result<Option<(volume::Snapshot, volume::Scan)>> {
    let snap = store.snapshot()?;
    let page = snap
        .may_contain_prefix(prefix)
        .then(|| snap.scan_prefix(prefix, None, RECLAIM_BATCH_LIMIT))
        .transpose()?;
    Ok(page.filter(|p| !p.entries.is_empty()).map(|p| (snap, p)))
}

fn preflight_tables(
    store: &Store,
    root_db_id: u32,
    branch: Option<&str>,
    tables: &[TableMeta],
) -> RdbResult<bool> {
    let snap = store.snapshot()?;
    let pinned = preflight_main(store, &snap, branch)?;
    for tbl in tables {
        preflight::rows(&snap, branch, &table_row_prefix(root_db_id, tbl.table_oid))?;
    }
    Ok(pinned)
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
    while let Some((snap, page)) = next_prefix_page(store, prefix)? {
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
