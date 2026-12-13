//! Incremental SPFresh LIRE maintainer draining hot `vec_delta` entries into `CentroidDirectory`
//! and per-list `PostingList`s (`GJSPFR01`) without full-index rebuilds.

mod collect;
mod persist;
#[cfg(test)]
mod tests;

use self::{
    collect::{apply_delta_mutations, collect_delta_batch, load_index_state},
    persist::{
        ManifestReconcile, PersistPlan, PersistState, build_kv_ops, clear_delta_keys,
        persist_mutation_batches, reconcile_manifest_total_bytes, tx_batch_limits,
    },
};
use crate::{
    engine::{TableEngine, WriteContext, WriteOpKind},
    keys,
};
use contracts::table::{CompactVectorsResp, TableId};
use model::{Error, Result, io};
use vector::spfresh::{LireOutcome, SpfreshConfig};

#[derive(Clone, Copy)]
pub(super) struct IndexTarget {
    pub(super) table_id: TableId,
    pub(super) vidx_id: u32,
    pub(super) dim: usize,
}

/// Incremental SPFresh LIRE maintainer draining hot `vec_delta` entries into `CentroidDirectory`
/// and per-list `PostingList`s (`GJSPFR01`) without full-index rebuilds.
pub struct SpfreshMaintainer<'a> {
    engine: &'a TableEngine,
}

impl<'a> SpfreshMaintainer<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Incrementally drains pending hot `vec_delta` upserts and deletes into `spfresh::lire::apply_mutations`,
    /// persisting only touched posting lists, updated `CentroidDirectory`, `spfresh_map`/`spfresh_id`,
    /// and clearing drained `vec_delta` entries in bounded transactions under `io::Class::Background`.
    pub fn maintain_once(&self, table_id: TableId, index_name: &str) -> Result<CompactVectorsResp> {
        io::with_class(io::Class::Background, || {
            self.maintain_once_inner(table_id, index_name)
        })
    }

    fn maintain_once_inner(
        &self,
        table_id: TableId,
        index_name: &str,
    ) -> Result<CompactVectorsResp> {
        let _maint_guard = self.engine.vector_maint_lock.lock();
        let (target, config) = self.resolve_index(table_id, index_name)?;

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorCompact,
        };
        self.engine.bridge.before_write(&ctx)?;
        self.engine.recover_lire(&ctx)?;

        let delta_tracker = self.engine.vec_delta_tracker(table_id, target.vidx_id);
        let observed_delta_state = delta_tracker.snapshot_state();

        let (max_ops, max_bytes) = tx_batch_limits(self.engine);
        let mut after = None;
        loop {
            let generation = self.engine.posting_generation(table_id).upgradable_read();
            let snap = self.engine.store.snapshot()?;
            let index_state = load_index_state(
                &snap,
                self.engine.slab_port().as_ref(),
                &target,
                config.clone(),
            )?;
            let batch = collect_delta_batch(
                &snap,
                &target,
                &index_state.old_manifest,
                after.as_deref(),
                max_bytes,
            )?;
            let reconcile = index_state.needs_reconcile.then_some(ManifestReconcile {
                manifest_key: &index_state.manifest_key,
                old_manifest: &index_state.old_manifest,
                inventory: index_state.retained_inventory,
                target,
            });
            let result = if batch.pending_upserts.is_empty() && batch.deletes.is_empty() {
                let result = CompactVectorsResp {
                    compacted_vectors: index_state.old_manifest.vector_count,
                    segment_bytes: index_state.retained_inventory.total_bytes(),
                };
                if batch.delta_keys_to_clear.is_empty() && reconcile.is_none() {
                    delta_tracker
                        .mark_clean_empty_if_unchanged(observed_delta_state, snap.generation());
                    return Ok(result);
                }
                drop(snap);
                if batch.delta_keys_to_clear.is_empty() {
                    if let Some(reconcile) = reconcile {
                        reconcile_manifest_total_bytes(self.engine, table_id, &ctx, reconcile)?;
                    }
                } else {
                    clear_delta_keys(
                        self.engine,
                        table_id,
                        &ctx,
                        &batch.delta_keys_to_clear,
                        reconcile,
                    )?;
                }
                drop(generation);
                result
            } else {
                let (outcome, updated_cold_manifest, removed_cold_ptrs) = apply_delta_mutations(
                    self.engine,
                    &snap,
                    &target,
                    &index_state.dir,
                    index_state.cold_manifest,
                    &batch,
                )?;
                let kv_batch = build_kv_ops(&snap, &target, &batch, &outcome.moved_records)?;
                drop(snap);

                let vector_count: u64 = outcome
                    .directory
                    .entries
                    .iter()
                    .map(|e| e.count as u64)
                    .sum();
                let list_count = u32::try_from(outcome.directory.entries.len())
                    .map_err(|_| Error::InvalidArgument("SPFresh list count exceeds u32".into()))?;

                let plan = PersistPlan {
                    manifest_key: &index_state.manifest_key,
                    outcome: &outcome,
                    kv_ops: &kv_batch.ops,
                    delta_keys_to_clear: &batch.delta_keys_to_clear,
                    vector_count,
                    list_count,
                    next_record_id: batch.next_record_id,
                    max_seen_version: kv_batch.max_seen_version,
                    max_ops,
                    max_bytes,
                };
                let mut state = PersistState::new(
                    updated_cold_manifest,
                    removed_cold_ptrs,
                    index_state.retained_inventory,
                );
                let generation = parking_lot::RwLockUpgradableReadGuard::upgrade(generation);
                persist_mutation_batches(self.engine, &target, &ctx, &plan, &mut state)?;
                self.record_perf_metrics(&outcome, &state);

                drop(generation);
                CompactVectorsResp {
                    compacted_vectors: vector_count,
                    segment_bytes: state.final_total_bytes,
                }
            };
            let post_gen = self.engine.store.generation()?;
            self.engine.bridge.after_commit(&ctx, post_gen)?;
            // The write epoch spans all windows. Replacements behind the
            // cursor survive compare-and-clear and prevent a false clean mark.
            after = batch.resume_after;
            if after.is_none() {
                delta_tracker.mark_clean_empty_if_unchanged(observed_delta_state, post_gen);
                return Ok(result);
            }
        }
    }

    fn resolve_index(
        &self,
        table_id: TableId,
        index_name: &str,
    ) -> Result<(IndexTarget, SpfreshConfig)> {
        let schema = self.engine.get_table_schema(table_id)?;
        let vidx = schema
            .vector_indexes
            .iter()
            .find(|v| v.name == index_name)
            .ok_or(Error::InvalidArgument("vector index not found".into()))?;
        let vidx_id = keys::deterministic_index_id(&vidx.name);
        let dim = vidx.dimension as usize;
        let mut config = SpfreshConfig::new(dim, vidx.metric, vidx.quantization);
        config.nlist_target = vector::spfresh::NlistTarget::Configured(vidx.nlist);
        Ok((
            IndexTarget {
                table_id,
                vidx_id,
                dim,
            },
            config,
        ))
    }

    fn record_perf_metrics(&self, outcome: &LireOutcome, state: &PersistState) {
        self.engine
            .vector_perf
            .adjust_hot_extent_bytes(state.extent_bytes_added, state.extent_bytes_removed);
        if outcome.splits > 0 {
            self.engine
                .vector_perf
                .spfresh_splits_total
                .add(outcome.splits);
        }
        if outcome.merges > 0 {
            self.engine
                .vector_perf
                .spfresh_merges_total
                .add(outcome.merges);
        }
    }
}
