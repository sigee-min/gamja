//! Bounded-batch KV prefix reclamation, branch tombstoning, and `SlabPort` TOAST extent release.

use crate::{
    catalog::{DatabaseMeta, IndexMeta, IndexMethod, TableMeta},
    exec::RdbEngine,
    storage::{
        branch_io::{
            LogicalMutation, ReclaimFence, ReclaimPage, Retirement, StoreCommitGuard,
            has_reclaim_page, preflight, prune_history, prune_unpinned_rdb_history_durable,
            scan_prefix_all, store_commit_lock,
        },
        keys::{
            index_prefix, is_rdb_row_key, table_all_indexes_prefix, table_row_prefix,
            table_sequence_prefix,
        },
    },
};
use contracts::rdb::{RdbColumnType, RdbResult};
use std::sync::Arc;
use volume::{KvOp, Snapshot, Store};

const RECLAIM_BATCH_LIMIT: usize = volume::tree::MAX_SCAN;

pub(super) fn is_vector_index(ix: &IndexMeta) -> bool {
    matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh)
}

impl RdbEngine {
    pub(super) fn database_store(&self, db: &DatabaseMeta) -> RdbResult<(u32, Arc<Store>)> {
        let root_db_id = db.parent_db_id.unwrap_or(db.db_id);
        Ok((root_db_id, self.store_for_database(root_db_id)?))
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
        let (root_db_id, store) = self.database_store(db)?;
        let lock = store_commit_lock(&store);
        let guard = lock.lock();
        let branch = db.branch_id.as_deref();
        let pinned = preflight_tables(&store, root_db_id, branch, tables)?;
        let slab = self.slab.as_ref();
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
            for ix in indexes
                .iter()
                .filter(|ix| ix.table_oid == tbl.table_oid && is_vector_index(ix))
            {
                self.vector_indexes
                    .drop_index((db.db_id, ix.index_oid), &store, slab)?;
                if reinit_vector_indexes {
                    let dim =
                        ix.columns
                            .first()
                            .and_then(|c| tbl.column_index(c))
                            .map_or(0, |ci| match tbl.columns[ci].col_type {
                                RdbColumnType::Vector(Some(d)) => d as usize,
                                _ => 0,
                            });
                    self.vector_indexes
                        .build_index(ix, dim, &[], None, &store, slab)?;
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
    pub(in crate::exec::ddl) fn reclaim_index_storage(
        &self,
        db: &DatabaseMeta,
        ix: &IndexMeta,
    ) -> RdbResult<()> {
        let (root_db_id, store) = self.database_store(db)?;
        if is_vector_index(ix) {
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

    pub(super) fn drain_reclaim(
        &self,
        store: &Store,
        fence: &mut ReclaimFence<'_>,
    ) -> model::Result<()> {
        if has_reclaim_page(
            store,
            contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
            None,
        )? {
            fence
                .run(|_| volume::drain_slab_release_intents(store, self.slab.as_ref()).map(drop))?;
        }
        Ok(())
    }

    pub(super) fn reclaim_main_prefixes(
        &self,
        guard: Option<&StoreCommitGuard<'_>>,
        pins_active: bool,
        store: &Arc<Store>,
        prefixes: &[Vec<u8>],
        fence: &mut ReclaimFence<'_>,
    ) -> RdbResult<()> {
        let durability = self.store_router.durability_for_store(store)?;
        let (dur, slab) = (durability.as_ref(), self.slab.as_ref());
        if pins_active || fence.checkpoint.is_some() {
            // The serialized commit preserves pinned pre-images and can
            // atomically publish signed progress alongside release intents.
            for prefix in prefixes {
                while let Some((_, page)) = next_prefix_page(store, prefix)? {
                    let mutations: Vec<_> = page
                        .entries
                        .iter()
                        .map(|(k, _)| LogicalMutation::Delete(k.clone()))
                        .collect();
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
                                dur,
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
                    prune_history(guard, store, slab, dur, None, prefix, fence)?;
                }
            }
            return Ok(());
        }
        // Zero active branch pins: reclaim keys directly in bounded batches and release every
        // TOAST extent referenced by deleted primary rows.
        for prefix in prefixes {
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
                if retired.commit(store, dur, 0, &snap, &ops, None)? {
                    volume::drain_slab_release_intents(store, slab)?;
                }
            }
        }
        // Also prune any residual unpinned RDB history keys + TOAST extents.
        let guard = guard.ok_or_else(|| model::Error::conflict("missing history guard"))?;
        prune_unpinned_rdb_history_durable(guard, store, slab, dur, None)?;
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
) -> model::Result<Option<(Snapshot, volume::Scan)>> {
    let snap = store.snapshot()?;
    let page = snap
        .may_contain_prefix(prefix)
        .then(|| snap.scan_prefix(prefix, None, RECLAIM_BATCH_LIMIT))
        .transpose()?;
    Ok(page.filter(|p| !p.entries.is_empty()).map(|p| (snap, p)))
}

pub(super) fn preflight_tables(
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
pub(super) fn preflight_main(
    store: &Store,
    snap: &Snapshot,
    branch: Option<&str>,
) -> model::Result<bool> {
    let pinned = branch::pin_cache_for_store(store.id()).has_any_pins_snap(snap)?;
    if branch.is_none() && !pinned {
        preflight::history(snap, None)?;
    }
    Ok(pinned)
}
