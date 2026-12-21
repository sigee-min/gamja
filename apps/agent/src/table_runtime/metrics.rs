//! Metrics for `TableRuntime` consumed by `:7000` `/v1/agent/telemetry`
//! and `:9090` `MetricsSource`.

use contracts::{
    ops::table_telemetry::TableScalarId as Id,
    table::{TableMetricsSnapshot, TableTelemetrySummary, platform_specs},
};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use table::{
    engine::{TableEngine, codec::VecIndexManifest},
    keys,
};

const MAX_METRICS_TABLES: usize = 64;

/// Table read/write/error/latency, split, CDC, TTL, and GSI live operation counters.
#[derive(Default)]
pub struct TableOpsCounters {
    pub read_ops_total: AtomicU64,
    pub write_ops_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub latency_ns_total: AtomicU64,
    pub partition_splits_total: AtomicU64,
    pub ttl_reaped_total: AtomicU64,
    pub gsi_applied_total: AtomicU64,
}

/// Vector query, oversample, and nprobe counters.
#[derive(Default)]
pub struct VectorQueryCounters {
    pub queries_total: AtomicU64,
    pub oversample_sum: AtomicU64,
    pub nprobe_sum: AtomicU64,
}

/// Per-shard table rows and aggregate inventory gauges captured from one snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TableInventory {
    scan: u64,
    pub tables: Vec<TableMetricsSnapshot>,
    pub items_total: u64,
    pub total_bytes: u64,
    pub cdc_events_pending: u64,
    pub vector_segments: u64,
    pub vector_segment_bytes: u64,
}

/// Counters and persisted inventory updated by Table/Vector operations and background sweeps.
#[derive(Default)]
pub struct TableRuntimeMetrics {
    pub ops: TableOpsCounters,
    pub vector_query: VectorQueryCounters,
    bg_compacted_total: AtomicU64,
    inventory_capture: Mutex<u64>,
    inventory: Mutex<TableInventory>,
}

impl TableRuntimeMetrics {
    pub fn record_read(&self, elapsed_ns: u64, ok: bool) {
        self.ops.read_ops_total.fetch_add(1, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_write(&self, elapsed_ns: u64, ok: bool) {
        self.ops.write_ops_total.fetch_add(1, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_vector_query(
        &self,
        elapsed_ns: u64,
        oversample: Option<usize>,
        nprobe: Option<usize>,
        ok: bool,
    ) {
        self.vector_query
            .queries_total
            .fetch_add(1, Ordering::Relaxed);
        self.vector_query
            .oversample_sum
            .fetch_add(oversample.unwrap_or(0) as u64, Ordering::Relaxed);
        self.vector_query
            .nprobe_sum
            .fetch_add(nprobe.unwrap_or(0) as u64, Ordering::Relaxed);
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_vector_compaction(
        &self,
        compacted_vectors: u64,
        elapsed_ns: u64,
        ok: bool,
        background: bool,
    ) {
        self.ops
            .latency_ns_total
            .fetch_add(elapsed_ns, Ordering::Relaxed);
        if ok && background {
            self.bg_compacted_total
                .fetch_add(compacted_vectors, Ordering::Relaxed);
        } else if !ok {
            self.ops.errors_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_split(&self) {
        self.ops
            .partition_splits_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_ttl_reaped(&self, count: usize) {
        if count > 0 {
            self.ops
                .ttl_reaped_total
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    pub fn record_gsi_applied(&self, count: usize) {
        if count > 0 {
            self.ops
                .gsi_applied_total
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    /// Recomputes persisted item, byte, CDC backlog, and sealed vector segment totals
    /// from one immutable `volume::Snapshot` without acquiring the writer mutex.
    pub fn collect_inventory(&self, engine: &TableEngine) -> Vec<TableMetricsSnapshot> {
        self.publish_inventory(self.capture_inventory(engine))
            .tables
    }

    /// Captures visible table rows and aggregate inventory gauges from one immutable snapshot.
    pub fn capture_inventory(&self, engine: &TableEngine) -> model::Result<TableInventory> {
        let (scan, snap) = {
            // Order snapshot capture even when overlay writes share a tree generation.
            let mut seq = self.inventory_capture.lock();
            let snap = engine.store().snapshot()?;
            *seq += 1;
            (*seq, snap)
        };
        let schemas = engine.list_tables_from_snap(&snap)?;
        let mut inv = TableInventory {
            scan,
            tables: Vec::with_capacity(schemas.len().min(MAX_METRICS_TABLES)),
            ..TableInventory::default()
        };
        for schema in &schemas {
            let tm = engine.table_metrics_from_snap(&snap, schema.id)?;
            // Retained 2PC decision records are replay evidence; keep per-table rows without inflating live counts.
            if schema.name != platform_specs::TX_DECISIONS_TABLE {
                inv.items_total = inv.items_total.saturating_add(tm.item_count);
            }
            inv.total_bytes = inv.total_bytes.saturating_add(tm.total_bytes);
            inv.cdc_events_pending = inv.cdc_events_pending.saturating_add(tm.cdc_events_pending);
            if inv.tables.len() < MAX_METRICS_TABLES {
                inv.tables.push(tm);
            }
            for index in &schema.vector_indexes {
                let index_id = keys::deterministic_index_id(&index.name);
                let key = VecIndexManifest::meta_key(schema.id, index_id)?;
                if let Some(manifest) = snap.get_with(&key, VecIndexManifest::decode)?
                    && manifest.list_count > 0
                {
                    inv.vector_segments = inv.vector_segments.saturating_add(1);
                    inv.vector_segment_bytes = inv
                        .vector_segment_bytes
                        .saturating_add(manifest.total_bytes);
                }
            }
        }
        Ok(inv)
    }

    /// Publishes a captured inventory in capture order, returning the current coherent view.
    /// Failed scans emit a warning and preserve the last good published inventory.
    pub fn publish_inventory(&self, inv: model::Result<TableInventory>) -> TableInventory {
        match inv {
            Ok(inv) => {
                let mut published = self.inventory.lock();
                if inv.scan > published.scan {
                    *published = inv;
                }
                published.clone()
            }
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "table inventory scan failed; preserving last good snapshot",
                    &[model::log::Field::display("error", &err)],
                );
                self.inventory.lock().clone()
            }
        }
    }

    pub(crate) fn vector_inventory_totals(&self) -> (u64, u64) {
        let inv = self.inventory.lock();
        (inv.vector_segments, inv.vector_segment_bytes)
    }

    pub fn refresh_inventory(&self, engine: &TableEngine) {
        let _ = self.publish_inventory(self.capture_inventory(engine));
    }

    /// Merges `:7000` RPC table counters with snapshot inventory and background worker stats.
    pub fn build_telemetry(
        &self,
        engine: &TableEngine,
        mut rpc_table: TableTelemetrySummary,
    ) -> TableTelemetrySummary {
        let inv = self.publish_inventory(self.capture_inventory(engine));
        let (o, q, p) = (&self.ops, &self.vector_query, engine.vector_perf_metrics());
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let r = &mut rpc_table;
        for (id, v) in [
            (Id::ReadOpsTotal, ld(&o.read_ops_total)),
            (Id::WriteOpsTotal, ld(&o.write_ops_total)),
            (Id::VectorQueriesTotal, ld(&q.queries_total)),
            (Id::PartitionSplitsTotal, ld(&o.partition_splits_total)),
            (Id::ItemsTotal, inv.items_total),
            (Id::TotalBytes, inv.total_bytes),
            (Id::CdcEventsPending, inv.cdc_events_pending),
            (Id::VectorSegments, inv.vector_segments),
            (Id::VectorSegmentBytes, inv.vector_segment_bytes),
            (Id::VectorCompactedDeltaTotal, ld(&self.bg_compacted_total)),
            (Id::VectorHotExtentBytes, p.hot_extent_bytes),
            (
                Id::VectorColdLrcRangeBytesTotal,
                p.cold_lrc_range_bytes_total,
            ),
            (Id::VectorColdLrcSegmentBytes, p.cold_lrc_segment_bytes),
            (Id::VectorColdCacheHitsTotal, p.cold_cache_hits_total),
            (Id::VectorColdCacheMissesTotal, p.cold_cache_misses_total),
            (Id::VectorSpfreshSplitsTotal, p.spfresh_splits_total),
            (Id::VectorSpfreshMergesTotal, p.spfresh_merges_total),
            (
                Id::VectorRabitq4FastscanQueriesTotal,
                p.rabitq4_fastscan_queries_total,
            ),
        ] {
            r.overlay_scalar(id, v);
        }
        rpc_table.tables = inv.tables;
        rpc_table
    }
}
