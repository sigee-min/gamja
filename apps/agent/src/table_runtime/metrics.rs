//! Metrics for `TableRuntime` consumed by `:7000` `/v1/agent/telemetry`
//! and `:9090` `MetricsSource`.

use contracts::{
    ops::table_telemetry::TableScalarId as Id,
    table::{TableMetricsSnapshot, TablePort, TableSchema, TableTelemetrySummary, platform_specs},
};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use table::{
    engine::{TableEngine, codec::VecIndexManifest},
    keys,
};
use volume::Snapshot;

const MAX_METRICS_TABLES: usize = 64;

/// Table read/write/error/latency, inventory, split, CDC, TTL, and GSI counters.
#[derive(Default)]
pub struct TableOpsCounters {
    pub read_ops_total: AtomicU64,
    pub write_ops_total: AtomicU64,
    pub errors_total: AtomicU64,
    pub latency_ns_total: AtomicU64,
    pub items_total: AtomicU64,
    pub total_bytes: AtomicU64,
    pub partition_splits_total: AtomicU64,
    pub cdc_events_pending: AtomicU64,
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

#[derive(Default)]
struct VectorInventory {
    scan: u64,
    totals: (u64, u64),
}

impl VectorInventory {
    fn publish(&mut self, scan: u64, totals: (u64, u64)) {
        if scan > self.scan {
            self.scan = scan;
            self.totals = totals;
        }
    }
}

/// Counters and persisted inventory updated by Table/Vector operations and background sweeps.
#[derive(Default)]
pub struct TableRuntimeMetrics {
    pub ops: TableOpsCounters,
    pub vector_query: VectorQueryCounters,
    bg_compacted_total: AtomicU64,
    inventory_capture: Mutex<u64>,
    vector_inventory: Mutex<VectorInventory>,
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
    /// from an immutable `volume::Snapshot` without acquiring the writer mutex.
    pub fn collect_inventory(&self, engine: &TableEngine) -> Vec<TableMetricsSnapshot> {
        let (schemas, snap, scan) = {
            // Order the schema and snapshot capture, even when overlay writes share a generation.
            let mut scan = self.inventory_capture.lock();
            let Ok(schemas) = engine.list_tables() else {
                return Vec::new();
            };
            let Ok(snap) = engine.store().snapshot() else {
                return Vec::new();
            };
            *scan += 1;
            (schemas, snap, *scan)
        };
        let (mut items, mut bytes, mut cdc_pending) = (0u64, 0u64, 0u64);
        let mut per_table = Vec::with_capacity(schemas.len().min(MAX_METRICS_TABLES));

        for schema in &schemas {
            if let Ok(tm) = engine.table_metrics(schema.id) {
                // Retained 2PC decision records are replay evidence; keep per-table rows without inflating live counts.
                if schema.name != platform_specs::TX_DECISIONS_TABLE {
                    items = items.saturating_add(tm.item_count);
                }
                bytes = bytes.saturating_add(tm.total_bytes);
                cdc_pending = cdc_pending.saturating_add(tm.cdc_events_pending);
                if per_table.len() < MAX_METRICS_TABLES {
                    per_table.push(tm);
                }
            }
        }
        self.ops.items_total.store(items, Ordering::Relaxed);
        self.ops.total_bytes.store(bytes, Ordering::Relaxed);
        self.ops
            .cdc_events_pending
            .store(cdc_pending, Ordering::Relaxed);
        if let Ok(totals) = Self::scan_vector_inventory(&snap, &schemas) {
            self.vector_inventory.lock().publish(scan, totals);
        }
        per_table
    }

    fn scan_vector_inventory(
        snap: &Snapshot,
        schemas: &[TableSchema],
    ) -> model::Result<(u64, u64)> {
        let (mut segments, mut segment_bytes) = (0u64, 0u64);
        for schema in schemas {
            for index in &schema.vector_indexes {
                let index_id = keys::deterministic_index_id(&index.name);
                let key = VecIndexManifest::meta_key(schema.id, index_id)?;
                if let Some(manifest) = snap.get_with(&key, VecIndexManifest::decode)?
                    && manifest.list_count > 0
                {
                    segments = segments.saturating_add(1);
                    segment_bytes = segment_bytes.saturating_add(manifest.total_bytes);
                }
            }
        }
        Ok((segments, segment_bytes))
    }

    pub(crate) fn vector_inventory_totals(&self) -> (u64, u64) {
        self.vector_inventory.lock().totals
    }

    /// Kept for callers outside `metrics.rs`; `build_telemetry` reads `engine.vector_perf_metrics()` directly.
    pub fn sync_vector_perf(&self, _engine: &TableEngine) {}

    pub fn refresh_inventory(&self, engine: &TableEngine) {
        let _ = self.collect_inventory(engine);
    }

    /// Merges `:7000` RPC table counters with snapshot inventory and background worker stats.
    pub fn build_telemetry(
        &self,
        engine: &TableEngine,
        mut rpc_table: TableTelemetrySummary,
    ) -> TableTelemetrySummary {
        let tables = self.collect_inventory(engine);
        let (o, q, p) = (&self.ops, &self.vector_query, engine.vector_perf_metrics());
        let (segs, seg_bytes) = self.vector_inventory_totals();
        let ld = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let r = &mut rpc_table;
        for (id, v) in [
            (Id::ReadOpsTotal, ld(&o.read_ops_total)),
            (Id::WriteOpsTotal, ld(&o.write_ops_total)),
            (Id::VectorQueriesTotal, ld(&q.queries_total)),
            (Id::PartitionSplitsTotal, ld(&o.partition_splits_total)),
            (Id::ItemsTotal, ld(&o.items_total)),
            (Id::TotalBytes, ld(&o.total_bytes)),
            (Id::CdcEventsPending, ld(&o.cdc_events_pending)),
            (Id::VectorSegments, segs),
            (Id::VectorSegmentBytes, seg_bytes),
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
        rpc_table.tables = tables;
        rpc_table
    }
}
