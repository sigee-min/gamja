//! Sharded per-table operation counters and vector performance metric snapshots.

use crate::{
    engine::{TableEngine, codec::TableCounters, vector_tiering::VectorPerfMetricsSnapshot},
    keys,
};
use contracts::table::{TableId, TableMetricsSnapshot};
use model::{Result, ShardedCounter};
use std::sync::Arc;

#[derive(Default)]
pub(crate) struct AtomicTableOps {
    pub read_ops: ShardedCounter,
    pub write_ops: ShardedCounter,
    pub vector_queries: ShardedCounter,
}

impl TableEngine {
    /// Captures a point-in-time snapshot of all vector performance counters, including
    /// active per-index `MicroBatchFusion` counters.
    pub fn vector_perf_metrics(&self) -> VectorPerfMetricsSnapshot {
        self.cold_runtime.reconcile_if_pending(&self.store);
        let mut snap = self.cold_runtime.perf().snapshot();
        self.vector_registry.accumulate_microbatch_stats(&mut snap);
        snap
    }

    /// Captures aggregated [`vector::spfresh::MicroBatchStats`] across active and retired indexes.
    pub fn microbatch_stats(&self) -> vector::spfresh::MicroBatchStats {
        let snap = self.vector_perf_metrics();
        vector::spfresh::MicroBatchStats {
            total_queries: snap
                .microbatch_bypassed_total
                .saturating_add(snap.microbatch_fused_queries_total),
            bypassed_count: snap.microbatch_bypassed_total,
            fused_batches: snap.microbatch_fused_batches_total,
            fused_queries: snap.microbatch_fused_queries_total,
        }
    }

    pub(crate) fn ops_counter(&self, table_id: TableId) -> Arc<AtomicTableOps> {
        self.ops
            .get_or_insert_with(table_id, || Arc::new(AtomicTableOps::default()))
    }

    pub(crate) fn record_read(&self, table_id: TableId) {
        self.ops_counter(table_id).read_ops.inc();
    }

    pub(crate) fn record_write(&self, table_id: TableId) {
        self.ops_counter(table_id).write_ops.inc();
    }

    pub(crate) fn record_vector_query(&self, table_id: TableId) {
        self.ops_counter(table_id).vector_queries.inc();
    }

    pub(super) fn table_metrics_impl(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        table_id.validate()?;
        self.table_metrics_from_snap(&self.store.snapshot()?, table_id)
    }

    /// Reads persisted counters and live op counters for `table_id` from an existing snapshot.
    pub fn table_metrics_from_snap(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<TableMetricsSnapshot> {
        table_id.validate()?;
        self.point_read_schema(snap, table_id)?;
        let counters = snap
            .get_with(
                &keys::meta_key(table_id, b"counters")?,
                TableCounters::decode,
            )?
            .ok_or_else(|| model::Error::corruption("missing table counters"))?;
        let ops = self.ops_counter(table_id);
        Ok(TableMetricsSnapshot {
            table_id,
            item_count: counters.item_count,
            total_bytes: counters.total_bytes,
            read_ops_total: ops.read_ops.get(),
            write_ops_total: ops.write_ops.get(),
            vector_queries_total: ops.vector_queries.get(),
            cdc_events_pending: counters.cdc_events_pending,
            captured_at_ms: (self.now_ms)(),
        })
    }
}
