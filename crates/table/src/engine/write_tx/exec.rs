//! Sharded write-transaction execution and commit orchestration for [`TableEngine`].

use super::{
    StagedValue, TableWriteTx,
    combiner::{CombinableOpResult, QueuedWriteTask},
};
use crate::{
    engine::{TableEngine, WriteContext, WriteOpKind, cold_runtime::cold_manifest_bytes},
    keys::ColdManifestKind,
};
use contracts::{
    slab::{ExtentPtr, SlabPort},
    table::TableId,
};
use model::{Error, Result};
use std::sync::Arc;

pub(crate) struct PendingSlabRelease {
    slab: Arc<dyn SlabPort>,
    ptrs: Vec<ExtentPtr>,
    pub(in crate::engine) generation: Option<u64>,
}

impl PendingSlabRelease {
    pub(crate) fn flush(self) {
        if !self.ptrs.is_empty() {
            let _ = self.slab.release_batch(&self.ptrs);
        }
    }
}

impl TableEngine {
    pub(crate) fn execute_write_tx<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let (out, pending) = {
            let _guard = self.lock_write_shard(table_id);
            self.run_write_tx_locked_deferred(table_id, ctx, f)?
        };
        pending.flush();
        Ok(out)
    }

    pub(crate) fn execute_write_tx_combinable<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        inline: impl FnOnce(&mut TableWriteTx) -> Result<T>,
        into_queued: impl FnOnce() -> QueuedWriteTask,
        extract: fn(CombinableOpResult) -> T,
    ) -> Result<T> {
        self.write_coordinator
            .execute_combinable(self, table_id, ctx, inline, into_queued, extract)
    }

    pub(crate) fn execute_write_tx_multi<T>(
        &self,
        table_ids: &[TableId],
        primary_tid: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<T> {
        let (out, pending) = {
            let _guards = self.lock_write_shards(table_ids);
            self.run_write_tx_locked_deferred(primary_tid, ctx, f)?
        };
        pending.flush();
        Ok(out)
    }

    pub(super) fn begin_write_tx(&self) -> Result<TableWriteTx> {
        Ok(self.write_tx_from_snapshot(self.store.snapshot()?))
    }

    pub(in crate::engine) fn write_tx_from_snapshot(
        &self,
        snapshot: volume::Snapshot,
    ) -> TableWriteTx {
        let mut tx = TableWriteTx::new(snapshot, self.cold_runtime.slab_port_cloned());
        tx.staged_extents.bridge = self.bridge.clone();
        tx.multivec_cache = Some(Arc::clone(self.vector_registry.multivec_indexes()));
        tx
    }

    pub(crate) fn run_write_tx_locked_deferred<T>(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        f: impl FnOnce(&mut TableWriteTx) -> Result<T>,
    ) -> Result<(T, PendingSlabRelease)> {
        let mut wtx = self.begin_write_tx()?;
        let out = f(&mut wtx)?;
        let pending = self.commit_write_tx_locked_deferred(table_id, ctx, wtx)?;
        Ok((out, pending))
    }

    pub(crate) fn commit_write_tx_locked_deferred(
        &self,
        table_id: TableId,
        ctx: &WriteContext,
        mut wtx: TableWriteTx,
    ) -> Result<PendingSlabRelease> {
        if wtx.is_empty() {
            return Ok(PendingSlabRelease {
                slab: Arc::clone(wtx.slab_port_arc()),
                ptrs: Vec::new(),
                generation: None,
            });
        }
        let pre_gen = wtx.snapshot_ref().map(|s| s.generation());
        let (hybrid_added, hybrid_removed) = wtx.take_hybrid_extent_delta();
        let (payload_deltas, multivec_deltas) = wtx.take_hybrid_deltas();
        let touched_deltas = wtx.take_touched_vec_deltas();
        let mut delta_guard = VecDeltaWriteGuard::enter(self, &touched_deltas);
        let mut cold_changes = Vec::new();
        for (key, entry) in &wtx.staged {
            if let Some(kind) = ColdManifestKind::from_key(key) {
                let bytes = match entry {
                    StagedValue::Put {
                        cold_manifest_bytes: Some(bytes),
                        ..
                    } => *bytes,
                    StagedValue::Put { bytes, .. } => {
                        cold_manifest_bytes(kind, wtx.slab_port(), bytes)?
                    }
                    StagedValue::Delete => 0,
                };
                cold_changes.push((key.clone(), bytes));
            }
        }
        if ctx.kind == WriteOpKind::VectorCompact {
            wtx.retire_migrated_postings(table_id)?;
        }
        wtx.bind_manifest_pins()?;
        let retire = ctx.kind != WriteOpKind::DeleteTable
            && wtx.staged_table_ops().any(|(key, put)| {
                put && contracts::slab::release_intent::manifest_release_suffix(key).is_some()
            });
        if !wtx.pending_slab_releases.is_empty() || wtx.manifest.is_some() {
            wtx.staged_extents.open()?;
        }
        let barrier = self.publication_barrier();
        if wtx.migration.is_some() && ctx.kind != WriteOpKind::MigrateTable {
            return Err(Error::Corruption(
                "migration permit outside migration commit".into(),
            ));
        }
        let exclusive = matches!(
            ctx.kind,
            WriteOpKind::DeleteTable
                | WriteOpKind::CreateTable
                | WriteOpKind::MigrateTable
                | WriteOpKind::UpdateTableSchema
        );
        // Serialize fence changes against peer imports while keeping row
        // batches on the shared side of the publication barrier.
        let exclusive = exclusive
            || (matches!(ctx.kind, WriteOpKind::SplitImport | WriteOpKind::SplitSeal)
                && (wtx
                    .staged
                    .contains_key(&crate::keys::meta_key(table_id, b"split_state")?)
                    || wtx.staged.contains_key(&crate::keys::meta_key(
                        table_id,
                        crate::engine::split::gsi::STATE,
                    )?)));
        let writer = exclusive.then(|| barrier.write());
        let reader = (!exclusive).then(|| barrier.read());
        // Only logical edits have been staged. Reuse the lifecycle validation
        // snapshot so admission needs no additional read permit. Keep the
        // immutable merge row shared with conflict checking and projections.
        let pins = branch::pin_cache_for_store(self.store.id());
        let frontier = pins.table_writer();
        let merge_preimage = wtx.merge_preimage.take();
        let mut current = self.validate_and_release_snapshot(ctx, &mut wtx)?;
        let capture = current.may_contain_prefix(branch::keys::PIN)
            || current.may_contain_prefix(branch::keys::TS);
        let history = if capture {
            // A peer may have advanced the floor since validation. Release
            // the read permit before waiting, retaining both publication
            // barriers, then sample the preimages and floor together.
            drop(current);
            let guard = pins.table_history_writer();
            current = self.store.snapshot()?;
            Some(guard)
        } else {
            None
        };
        let _branch_preimage_guard =
            capture.then(|| self.vector_registry.branch_deltas().begin_preimage_commit());
        wtx.snapshot = Some(current);
        wtx.merge_preimage = merge_preimage;
        self.stage_main_preimages_if_branched(&mut wtx)?;
        wtx.drop_snapshot();
        let encoded = wtx.encode_tkv1()?;
        let generation = (|| {
            if let Some(write) = &wtx.manifest {
                if wtx.guarded.is_some() {
                    return Err(Error::Conflict(
                        "unexpected deadline on vector manifest".into(),
                    ));
                }
                if write.has_references() {
                    return write
                        .publish(
                            &encoded,
                            &mut wtx.staged_extents.groups,
                            &mut wtx.pending_slab_releases,
                        )
                        .map(Some);
                }
                write.abandon()?;
            }
            if let Some((first, imports)) = wtx.staged_extents.groups.split_first_mut() {
                let deadline = wtx.guarded.as_ref().and_then(|g| g.deadline);
                return match first.publish(
                    table_id.0,
                    contracts::slab::acquisition::TableBatch::Owner(&encoded),
                    deadline,
                    &wtx.pending_slab_releases,
                    imports,
                )? {
                    Some(generation) => {
                        wtx.pending_slab_releases.clear();
                        Ok(Some(generation))
                    }
                    None if deadline.is_some() => Err(contracts::table::TableConflict::Condition(
                        contracts::table::ConditionCheck::TxConditionCheck,
                    )
                    .into()),
                    None => Err(Error::Conflict(
                        "table acquisition lost publication guard".into(),
                    )),
                };
            }
            if let Some(guard) = &wtx.guarded {
                use contracts::{
                    storage::KvCommitStatus,
                    table::{ConditionCheck, TableConflict},
                };
                let applied =
                    match self
                        .bridge
                        .commit_conditional(table_id, &encoded, guard.deadline)?
                    {
                        KvCommitStatus::Unbridged => {
                            wtx.apply_before(&self.store, table_id.0, self.write_timeout, guard)?
                        }
                        KvCommitStatus::Committed => true,
                        KvCommitStatus::ConditionFailed => false,
                    };
                if !applied {
                    return Err(TableConflict::Condition(ConditionCheck::TxConditionCheck).into());
                }
                return Ok(None);
            }
            if matches!(ctx.kind, WriteOpKind::VectorDirectoryMigration) {
                if let Some(generation) = self
                    .bridge
                    .commit_kv_ops_with_generation(table_id, &encoded)?
                {
                    return Ok(Some(generation));
                }
            } else if self.bridge.commit_kv_ops(table_id, &encoded)? {
                return Ok(None);
            }
            if matches!(
                ctx.kind,
                WriteOpKind::CreateTable
                    | WriteOpKind::UpdateTableSchema
                    | WriteOpKind::DeleteTable
                    | WriteOpKind::MigrateTable
            ) {
                wtx.apply_to_store_cow(&self.store, self.write_timeout)
                    .map(|()| None)
            } else {
                wtx.apply_to_store(&self.store, self.write_timeout)
                    .inspect(|&generation| {
                        // WAL publication can observe a peer's new tree generation.
                        // Only an explicit CoW transaction owns the increment.
                        if let Some(pre) = pre_gen
                            && generation > pre
                            && wtx.requires_cow_generation()
                        {
                            self.schema_catalog.note_local_cow_commit(pre, generation);
                        }
                    })
                    .map(Some)
                    .map_err(|error| {
                        if matches!(
                            ctx.kind,
                            WriteOpKind::BatchWrite | WriteOpKind::TransactWrite
                        ) {
                            error
                        } else {
                            volume::AppendedPageBudgetExceeded::into_resource_exhausted(error)
                        }
                    })
            }
        })()
        .inspect_err(|err| {
            // Local adapters lack a replay ledger. An ambiguous write
            // never authorizes a destructive rollback of a possible owner.
            if matches!(err, Error::OutcomeUnknown(_)) {
                let _ = wtx.staged_extents.local.disarm_after_kv_commit();
            }
        })?;
        drop((history, frontier, writer, reader));
        // Write shards keep commits and accounting updates ordered for each manifest.
        self.cold_runtime
            .record_local_cold_index_bytes(cold_changes);
        let slab = Arc::clone(wtx.slab_port_arc());
        let ptrs = wtx.commit_slab_actions();
        self.apply_hybrid_deltas(&payload_deltas, &multivec_deltas);
        delta_guard.finish(self.store.generation().unwrap_or(0));
        if hybrid_added > 0 || hybrid_removed > 0 {
            self.cold_runtime
                .perf()
                .adjust_hot_extent_bytes(hybrid_added, hybrid_removed);
        }
        drop(_branch_preimage_guard);
        if retire {
            self.drain_manifest_releases(crate::engine::ddl::lifecycle::Retirement::Maintenance(
                ctx,
            ))?;
        }
        Ok(PendingSlabRelease {
            slab,
            ptrs,
            generation,
        })
    }

    pub(crate) fn commit_auto_rag_tx(
        &self,
        f: impl FnOnce(&mut TableWriteTx) -> Result<()>,
    ) -> Result<()> {
        let ctx = WriteContext {
            table_id: TableId(0),
            kind: WriteOpKind::AutoRagMeta,
        };
        self.bridge.before_write(&ctx)?;
        self.execute_write_tx(TableId(0), &ctx, f)?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(())
    }
}

struct VecDeltaWriteGuard {
    trackers: Vec<Arc<crate::engine::vector_search::VecDeltaTracker>>,
    finished: bool,
}

impl VecDeltaWriteGuard {
    fn enter(engine: &TableEngine, touched: &[(TableId, u32)]) -> Self {
        let mut trackers = Vec::with_capacity(touched.len());
        for &(tid, vidx_id) in touched {
            let tracker = engine.vec_delta_tracker(tid, vidx_id);
            tracker.begin_write();
            trackers.push(tracker);
        }
        Self {
            trackers,
            finished: false,
        }
    }

    fn finish(&mut self, store_gen: u64) {
        if self.finished {
            return;
        }
        self.finished = true;
        for tracker in &self.trackers {
            tracker.end_write(store_gen);
        }
    }
}

impl Drop for VecDeltaWriteGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(0);
        }
    }
}
