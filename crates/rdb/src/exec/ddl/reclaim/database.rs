//! Database drop lifecycle, owned deletion fencing, and catalog teardown.

use super::storage::{is_vector_index, preflight_main};
use crate::{
    catalog::{DatabaseMeta, IndexMeta, publication::DatabaseDrop},
    exec::RdbEngine,
    storage::{
        branch_io::{
            RdbBranchAdapter, ReclaimFence, StoreCommitGuard, preflight, store_commit_lock,
        },
        keys::{db_index_prefix, db_row_prefix, db_sequence_prefix},
    },
};
use contracts::{
    rdb::RdbResult,
    storage::{KvBatchOp, KvCommitStatus, encode_tkv1_ops},
    table::TransactWriteAction as Write,
};

impl RdbEngine {
    /// Keep the physical owner, ordinary SQL and the signed operation under
    /// one lifecycle. An interrupted close hides the catalog row from SQL;
    /// only the original operation can obtain another matching plan.
    pub fn drop_owned_database(
        &self,
        plan: DatabaseDrop,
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
        for ix in indexes.iter().filter(|ix| is_vector_index(ix)) {
            fence.run(|_| {
                self.vector_indexes
                    .drop_index((db.db_id, ix.index_oid), &store, self.slab.as_ref())
                    .map_err(model::Error::backend)
            })?;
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
                    let deadline = deadline.ok_or(model::Error::Unauthorized)?;
                    let batch = encode_tkv1_ops(
                        [KvBatchOp::AssertEq(&key, &last), KvBatchOp::Delete(&key)],
                        2,
                    )?;
                    durability.before_write(0)?;
                    if !matches!(
                        durability.commit_conditional_before(
                            0,
                            &batch,
                            deadline,
                            &mut contracts::slab::CommitGuards::new()
                        )?,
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
}
