//! Shared table telemetry summary types referenced by both `agent::AgentTelemetry` (`control`)
//! and `table::telemetry` (`table`) without collapsing the two domain features.

use super::telemetry::latency_histogram_serde;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Deterministic nonzero numeric identifier for a logical table.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct TableId(pub u64);

impl TableId {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn validate(self) -> Result<()> {
        if self.0 == 0 {
            return Err(Error::InvalidArgument("table ID must be nonzero".into()));
        }
        Ok(())
    }
}

impl fmt::Display for TableId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Point-in-time inventory and operation counters for a single logical table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableMetricsSnapshot {
    pub table_id: TableId,
    pub item_count: u64,
    pub total_bytes: u64,
    pub read_ops_total: u64,
    pub write_ops_total: u64,
    pub vector_queries_total: u64,
    pub cdc_events_pending: u64,
    pub captured_at_ms: u64,
}

fn zero_latency_buckets() -> [u64; 64] {
    [0u64; 64]
}

fn is_zero_latency_buckets(buckets: &[u64; 64]) -> bool {
    buckets.iter().all(|&c| c == 0)
}

/// Merge policy for a scalar `u64` field in [`TableTelemetrySummary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableScalarMerge {
    /// Saturating-added in both `merge_shard` and `aggregate_cluster`.
    ShardAndClusterSum,
    /// Preserved from primary shard in `merge_shard`; saturating-added in `aggregate_cluster`.
    ClusterSum,
    /// Preserved from primary shard in `merge_shard`; max taken in `aggregate_cluster`.
    ClusterMax,
}

/// Authoritative agent-side overlay policy for a scalar `u64` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableScalarSource {
    RpcOnly,
    RuntimeMax,
    Inventory,
    VectorInventory,
    CompactionAdd,
    VectorPerf,
}

/// Prometheus metric family kind for an unlabeled scalar field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TablePromKind {
    Counter,
    Gauge,
}

/// Dense slot index for the `:7000` RPC atomic counters backing `TableRpcMetrics`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum TableRpcField {
    ReadOps = 0,
    WriteOps,
    ReadErrors,
    WriteErrors,
    VectorQueryErrors,
    PartitionSplits,
    VectorQueries,
    VectorOversample,
    VectorNprobe,
    VectorSegmentBytes,
    VectorCompactedDelta,
}

pub const TABLE_RPC_FIELD_COUNT: usize = 11;
pub const TABLE_SCALAR_COUNT: usize = 23;

/// Canonical metadata entry for one scalar `u64` field of [`TableTelemetrySummary`].
pub struct TableScalarSpec {
    pub id: TableScalarId,
    pub merge: TableScalarMerge,
    pub source: TableScalarSource,
    pub rpc: Option<TableRpcField>,
    pub prom: Option<(TablePromKind, &'static str, &'static str)>,
}

macro_rules! define_table_telemetry {
    (@meta $( $id:ident : $f:ident => $m:ident, $s:ident, $r:expr, $p:expr; )*) => {
        /// Typed identifier for every scalar `u64` field of [`TableTelemetrySummary`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(usize)]
        pub enum TableScalarId { $( $id, )* }

        impl TableScalarId {
            #[inline]
            pub const fn get(self, s: &TableTelemetrySummary) -> u64 {
                match self { $( Self::$id => s.$f, )* }
            }

            #[inline]
            pub fn get_mut(self, s: &mut TableTelemetrySummary) -> &mut u64 {
                match self { $( Self::$id => &mut s.$f, )* }
            }
        }

        impl TableTelemetrySummary {
            /// Builds a summary directly from dense `:7000` RPC counter slots and latency buckets.
            #[inline]
            pub fn from_rpc_slots(
                slots: &[u64; TABLE_RPC_FIELD_COUNT],
                op_latency_buckets: [u64; 64],
            ) -> Self {
                let mut out = Self {
                    op_latency_buckets,
                    ..Self::default()
                };
                $( if let Some(rpc) = $r as Option<TableRpcField> { out.$f = slots[rpc as usize]; } )*
                out
            }

            #[inline]
            fn apply_scalars<const INCLUDE_CLUSTER: bool>(&mut self, src: &Self) {
                $( merge_u64::<INCLUDE_CLUSTER>(&mut self.$f, src.$f, TableScalarMerge::$m); )*
            }
        }

        /// Single canonical field inventory driving snapshot projection, shard merge,
        /// cluster aggregation, agent overlay, and Prometheus exposition.
        pub const TABLE_SCALAR_FIELDS: &[TableScalarSpec; TABLE_SCALAR_COUNT] = &[
            $( TableScalarSpec {
                id: TableScalarId::$id,
                merge: TableScalarMerge::$m,
                source: TableScalarSource::$s,
                rpc: $r,
                prom: $p,
            }, )*
        ];
    };
    (
        pre: [ $( $pre_id:ident : $pre:ident => $pre_m:ident, $pre_s:ident, $pre_r:expr, $pre_p:expr; )* ]
        mid: [ $( $mid_id:ident : $mid:ident => $mid_m:ident, $mid_s:ident, $mid_r:expr, $mid_p:expr; )* ]
        post: [ $( $post_id:ident : $post:ident => $post_m:ident, $post_s:ident, $post_r:expr, $post_p:expr; )* ]
    ) => {
        /// Canonical point-in-time Table & Vector engine telemetry summary.
        ///
        /// Served by `gamja-agent` inside authenticated `AgentTelemetry` RPCs,
        /// rendered into Prometheus `gamja_table_*` / `gamja_vector_*` series by `transport::metrics`,
        /// and aggregated cluster-wide by `gamja-console`.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct TableTelemetrySummary {
            $( #[serde(default)] pub $pre: u64, )*
            #[serde(
                default = "zero_latency_buckets",
                with = "latency_histogram_serde",
                skip_serializing_if = "is_zero_latency_buckets"
            )]
            pub op_latency_buckets: [u64; 64],
            $( #[serde(default)] pub $mid: u64, )*
            #[serde(default)]
            pub vector_recall_ratio: f64,
            $( #[serde(default)] pub $post: u64, )*
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub tables: Vec<TableMetricsSnapshot>,
        }

        impl Default for TableTelemetrySummary {
            fn default() -> Self {
                Self {
                    $( $pre: 0, )* op_latency_buckets: [0; 64],
                    $( $mid: 0, )* vector_recall_ratio: 0.0,
                    $( $post: 0, )* tables: Vec::new(),
                }
            }
        }

        define_table_telemetry!(@meta
            $( $pre_id : $pre => $pre_m, $pre_s, $pre_r, $pre_p; )*
            $( $mid_id : $mid => $mid_m, $mid_s, $mid_r, $mid_p; )*
            $( $post_id : $post => $post_m, $post_s, $post_r, $post_p; )*
        );
    };
}

define_table_telemetry! {
    pre: [
        ReadOpsTotal: read_ops_total => ShardAndClusterSum, RuntimeMax, Some(TableRpcField::ReadOps), None;
        WriteOpsTotal: write_ops_total => ShardAndClusterSum, RuntimeMax, Some(TableRpcField::WriteOps), None;
        ReadErrorsTotal: read_errors_total => ClusterSum, RpcOnly, Some(TableRpcField::ReadErrors), None;
        WriteErrorsTotal: write_errors_total => ClusterSum, RpcOnly, Some(TableRpcField::WriteErrors), None;
        VectorQueryErrorsTotal: vector_query_errors_total => ClusterSum, RpcOnly, Some(TableRpcField::VectorQueryErrors), None;
    ]
    mid: [
        ItemsTotal: items_total => ShardAndClusterSum, Inventory, None, Some((TablePromKind::Gauge, "gamja_table_items", "Total live items across local table partitions, excluding 2PC decision records."));
        TotalBytes: total_bytes => ShardAndClusterSum, Inventory, None, Some((TablePromKind::Gauge, "gamja_table_bytes", "Total logical item bytes across local table partitions."));
        CdcEventsPending: cdc_events_pending => ShardAndClusterSum, Inventory, None, Some((TablePromKind::Gauge, "gamja_table_cdc_events_pending", "Pending unacknowledged CDC events across local table partitions."));
        PartitionSplitsTotal: partition_splits_total => ShardAndClusterSum, RuntimeMax, Some(TableRpcField::PartitionSplits), Some((TablePromKind::Counter, "gamja_table_partition_splits_total", "Total completed partition split seals."));
        VectorQueriesTotal: vector_queries_total => ShardAndClusterSum, RuntimeMax, Some(TableRpcField::VectorQueries), Some((TablePromKind::Counter, "gamja_vector_queries_total", "Total hybrid vector ANN queries executed."));
    ]
    post: [
        VectorOversample: vector_oversample => ClusterMax, RpcOnly, Some(TableRpcField::VectorOversample), Some((TablePromKind::Gauge, "gamja_vector_oversample_factor", "Active vector search rerank oversample factor."));
        VectorNprobe: vector_nprobe => ClusterMax, RpcOnly, Some(TableRpcField::VectorNprobe), Some((TablePromKind::Gauge, "gamja_vector_nprobe", "Active SPFresh centroid probe count."));
        VectorSegments: vector_segments => ShardAndClusterSum, VectorInventory, None, Some((TablePromKind::Gauge, "gamja_vector_segments", "Active SPFresh vector indexes present."));
        VectorSegmentBytes: vector_segment_bytes => ShardAndClusterSum, VectorInventory, Some(TableRpcField::VectorSegmentBytes), Some((TablePromKind::Gauge, "gamja_vector_segment_bytes", "Total bytes occupied by SPFresh vector segments."));
        VectorCompactedDeltaTotal: vector_compacted_delta_total => ShardAndClusterSum, CompactionAdd, Some(TableRpcField::VectorCompactedDelta), Some((TablePromKind::Counter, "gamja_vector_compacted_delta_vectors_total", "Total hot vec_delta embeddings compacted into SPFresh posting lists."));
        VectorHotExtentBytes: vector_hot_extent_bytes => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Gauge, "gamja_vector_hot_extent_bytes", "Total bytes in hot 1-hop SPFresh posting list and raw vector extents."));
        VectorColdLrcRangeBytesTotal: vector_cold_lrc_range_bytes_total => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Counter, "gamja_vector_cold_lrc_range_bytes_total", "Total bytes fetched via Cold Tier 2 LRC sub-range reads."));
        VectorColdLrcSegmentBytes: vector_cold_lrc_segment_bytes => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Gauge, "gamja_vector_cold_lrc_segment_bytes", "Total bytes sealed into Cold Tier 2 LRC vector segments."));
        VectorColdCacheHitsTotal: vector_cold_cache_hits_total => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Counter, "gamja_vector_cold_cache_hits_total", "Total Cold Tier 2 S3-FIFO posting list cache hits."));
        VectorColdCacheMissesTotal: vector_cold_cache_misses_total => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Counter, "gamja_vector_cold_cache_misses_total", "Total Cold Tier 2 S3-FIFO posting list cache misses."));
        VectorSpfreshSplitsTotal: vector_spfresh_splits_total => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Counter, "gamja_vector_spfresh_splits_total", "Total SPFresh LIRE posting list split operations."));
        VectorSpfreshMergesTotal: vector_spfresh_merges_total => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Counter, "gamja_vector_spfresh_merges_total", "Total SPFresh LIRE posting list merge operations."));
        VectorRabitq4FastscanQueriesTotal: vector_rabitq4_fastscan_queries_total => ShardAndClusterSum, VectorPerf, None, Some((TablePromKind::Counter, "gamja_vector_rabitq4_fastscan_queries_total", "Total RaBitQ4 FastScanBlock32 ANN queries executed."));
    ]
}

const _: () = {
    let mut seen = [false; TABLE_RPC_FIELD_COUNT];
    let mut i = 0;
    while i < TABLE_SCALAR_FIELDS.len() {
        assert!(TABLE_SCALAR_FIELDS[i].id as usize == i);
        if let Some(rpc) = TABLE_SCALAR_FIELDS[i].rpc {
            assert!(!seen[rpc as usize], "duplicate TableRpcField slot");
            seen[rpc as usize] = true;
        }
        i += 1;
    }
    let mut j = 0;
    while j < TABLE_RPC_FIELD_COUNT {
        assert!(seen[j], "missing TableRpcField slot");
        j += 1;
    }
};

#[inline]
fn merge_u64<const INCLUDE_CLUSTER: bool>(dst: &mut u64, src: u64, policy: TableScalarMerge) {
    match policy {
        TableScalarMerge::ShardAndClusterSum => *dst = dst.saturating_add(src),
        TableScalarMerge::ClusterSum if INCLUDE_CLUSTER => *dst = dst.saturating_add(src),
        TableScalarMerge::ClusterMax if INCLUDE_CLUSTER => *dst = (*dst).max(src),
        TableScalarMerge::ClusterSum | TableScalarMerge::ClusterMax => {}
    }
}

impl TableTelemetrySummary {
    /// Applies an agent-side scalar value using the field's canonical [`TableScalarSource`] policy.
    pub fn overlay_scalar(&mut self, id: TableScalarId, value: u64) {
        let slot = id.get_mut(self);
        match TABLE_SCALAR_FIELDS[id as usize].source {
            TableScalarSource::RuntimeMax => *slot = (*slot).max(value),
            TableScalarSource::CompactionAdd => *slot = slot.saturating_add(value),
            TableScalarSource::Inventory
            | TableScalarSource::VectorInventory
            | TableScalarSource::VectorPerf => *slot = value,
            TableScalarSource::RpcOnly => {}
        }
    }

    /// Merges one per-shard [`TableTelemetrySummary`] into `self`, saturating-adding all
    /// shard counter/inventory fields and keeping `tables` sorted by `table_id`.
    pub fn merge_shard(&mut self, src: Self) {
        self.apply_scalars::<false>(&src);
        self.tables.extend(src.tables);
        self.tables.sort_unstable_by_key(|t| t.table_id);
    }

    /// Aggregates per-agent table telemetry summaries into a cluster-wide summary.
    ///
    /// Returns `None` when `summaries` is empty. Per-table inventory rows are intentionally
    /// omitted from the cluster aggregate (callers expose per-table details separately).
    pub fn aggregate_cluster<'a>(summaries: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        let mut agg = Self::default();
        let (mut count, mut recall_sum, mut recall_count) = (0usize, 0.0f64, 0usize);
        let mut fallback_recall: Option<f64> = None;

        for src in summaries {
            count += 1;
            agg.apply_scalars::<true>(src);
            for (dst_b, &src_b) in agg
                .op_latency_buckets
                .iter_mut()
                .zip(&src.op_latency_buckets)
            {
                *dst_b = dst_b.saturating_add(src_b);
            }
            if src.vector_recall_ratio.is_finite() {
                let clamped = src.vector_recall_ratio.clamp(0.0, 1.0);
                if src.vector_queries_total > 0 {
                    recall_sum += clamped;
                    recall_count += 1;
                } else if fallback_recall.is_none() {
                    fallback_recall = Some(clamped);
                }
            }
        }

        if count == 0 {
            return None;
        }
        agg.vector_recall_ratio = if recall_count > 0 {
            (recall_sum / recall_count as f64).clamp(0.0, 1.0)
        } else {
            fallback_recall.unwrap_or(0.0)
        };
        Some(agg)
    }
}
