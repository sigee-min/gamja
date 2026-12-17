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

/// Canonical point-in-time Table & Vector engine telemetry summary.
///
/// Served by `gamja-agent` inside authenticated `AgentTelemetry` RPCs,
/// rendered into Prometheus `gamja_table_*` / `gamja_vector_*` series by `transport::metrics`,
/// and aggregated cluster-wide by `gamja-console`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableTelemetrySummary {
    #[serde(default)]
    pub read_ops_total: u64,
    #[serde(default)]
    pub write_ops_total: u64,
    #[serde(default)]
    pub read_errors_total: u64,
    #[serde(default)]
    pub write_errors_total: u64,
    #[serde(default)]
    pub vector_query_errors_total: u64,
    #[serde(
        default = "zero_latency_buckets",
        with = "latency_histogram_serde",
        skip_serializing_if = "is_zero_latency_buckets"
    )]
    pub op_latency_buckets: [u64; 64],
    #[serde(default)]
    pub items_total: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub cdc_events_pending: u64,
    #[serde(default)]
    pub partition_splits_total: u64,
    #[serde(default)]
    pub vector_queries_total: u64,
    #[serde(default)]
    pub vector_recall_ratio: f64,
    #[serde(default)]
    pub vector_oversample: u64,
    #[serde(default)]
    pub vector_nprobe: u64,
    #[serde(default)]
    pub vector_segments: u64,
    #[serde(default)]
    pub vector_segment_bytes: u64,
    #[serde(default)]
    pub vector_compacted_delta_total: u64,
    #[serde(default)]
    pub vector_hot_extent_bytes: u64,
    #[serde(default)]
    pub vector_cold_lrc_range_bytes_total: u64,
    #[serde(default)]
    pub vector_cold_lrc_segment_bytes: u64,
    #[serde(default)]
    pub vector_cold_cache_hits_total: u64,
    #[serde(default)]
    pub vector_cold_cache_misses_total: u64,
    #[serde(default)]
    pub vector_spfresh_splits_total: u64,
    #[serde(default)]
    pub vector_spfresh_merges_total: u64,
    #[serde(default)]
    pub vector_rabitq4_fastscan_queries_total: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<TableMetricsSnapshot>,
}

impl Default for TableTelemetrySummary {
    fn default() -> Self {
        Self {
            read_ops_total: 0,
            write_ops_total: 0,
            read_errors_total: 0,
            write_errors_total: 0,
            vector_query_errors_total: 0,
            op_latency_buckets: [0; 64],
            items_total: 0,
            total_bytes: 0,
            cdc_events_pending: 0,
            partition_splits_total: 0,
            vector_queries_total: 0,
            vector_recall_ratio: 0.0,
            vector_oversample: 0,
            vector_nprobe: 0,
            vector_segments: 0,
            vector_segment_bytes: 0,
            vector_compacted_delta_total: 0,
            vector_hot_extent_bytes: 0,
            vector_cold_lrc_range_bytes_total: 0,
            vector_cold_lrc_segment_bytes: 0,
            vector_cold_cache_hits_total: 0,
            vector_cold_cache_misses_total: 0,
            vector_spfresh_splits_total: 0,
            vector_spfresh_merges_total: 0,
            vector_rabitq4_fastscan_queries_total: 0,
            tables: Vec::new(),
        }
    }
}

impl TableTelemetrySummary {
    /// Saturating-adds the 18 shared per-shard counter and inventory fields from `src` into `self`.
    fn accumulate_counter_fields(&mut self, src: &Self) {
        self.read_ops_total = self.read_ops_total.saturating_add(src.read_ops_total);
        self.write_ops_total = self.write_ops_total.saturating_add(src.write_ops_total);
        self.items_total = self.items_total.saturating_add(src.items_total);
        self.total_bytes = self.total_bytes.saturating_add(src.total_bytes);
        self.cdc_events_pending = self
            .cdc_events_pending
            .saturating_add(src.cdc_events_pending);
        self.partition_splits_total = self
            .partition_splits_total
            .saturating_add(src.partition_splits_total);
        self.vector_queries_total = self
            .vector_queries_total
            .saturating_add(src.vector_queries_total);
        self.vector_segments = self.vector_segments.saturating_add(src.vector_segments);
        self.vector_segment_bytes = self
            .vector_segment_bytes
            .saturating_add(src.vector_segment_bytes);
        self.vector_compacted_delta_total = self
            .vector_compacted_delta_total
            .saturating_add(src.vector_compacted_delta_total);
        self.vector_hot_extent_bytes = self
            .vector_hot_extent_bytes
            .saturating_add(src.vector_hot_extent_bytes);
        self.vector_cold_lrc_range_bytes_total = self
            .vector_cold_lrc_range_bytes_total
            .saturating_add(src.vector_cold_lrc_range_bytes_total);
        self.vector_cold_lrc_segment_bytes = self
            .vector_cold_lrc_segment_bytes
            .saturating_add(src.vector_cold_lrc_segment_bytes);
        self.vector_cold_cache_hits_total = self
            .vector_cold_cache_hits_total
            .saturating_add(src.vector_cold_cache_hits_total);
        self.vector_cold_cache_misses_total = self
            .vector_cold_cache_misses_total
            .saturating_add(src.vector_cold_cache_misses_total);
        self.vector_spfresh_splits_total = self
            .vector_spfresh_splits_total
            .saturating_add(src.vector_spfresh_splits_total);
        self.vector_spfresh_merges_total = self
            .vector_spfresh_merges_total
            .saturating_add(src.vector_spfresh_merges_total);
        self.vector_rabitq4_fastscan_queries_total = self
            .vector_rabitq4_fastscan_queries_total
            .saturating_add(src.vector_rabitq4_fastscan_queries_total);
    }

    /// Merges one per-shard [`TableTelemetrySummary`] into `self`, saturating-adding all
    /// shard counter/inventory fields and keeping `tables` sorted by `table_id`.
    pub fn merge_shard(&mut self, src: Self) {
        self.accumulate_counter_fields(&src);
        self.tables.extend(src.tables);
        self.tables.sort_unstable_by_key(|t| t.table_id);
    }

    /// Aggregates per-agent table telemetry summaries into a cluster-wide summary.
    ///
    /// Returns `None` when `summaries` is empty. Per-table inventory rows are intentionally
    /// omitted from the cluster aggregate (callers expose per-table details separately).
    pub fn aggregate_cluster<'a>(summaries: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        let mut agg = Self::default();
        let mut count = 0usize;
        let mut recall_sum = 0.0f64;
        let mut recall_count = 0usize;
        let mut fallback_recall: Option<f64> = None;

        for src in summaries {
            count += 1;
            agg.accumulate_counter_fields(src);
            agg.read_errors_total = agg.read_errors_total.saturating_add(src.read_errors_total);
            agg.write_errors_total = agg
                .write_errors_total
                .saturating_add(src.write_errors_total);
            agg.vector_query_errors_total = agg
                .vector_query_errors_total
                .saturating_add(src.vector_query_errors_total);
            for (dst_b, &src_b) in agg
                .op_latency_buckets
                .iter_mut()
                .zip(src.op_latency_buckets.iter())
            {
                *dst_b = dst_b.saturating_add(src_b);
            }
            agg.vector_oversample = agg.vector_oversample.max(src.vector_oversample);
            agg.vector_nprobe = agg.vector_nprobe.max(src.vector_nprobe);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_telemetry_summary_roundtrips_json_and_aggregates_cluster() {
        let mut a = TableTelemetrySummary {
            read_ops_total: 40,
            write_ops_total: 12,
            read_errors_total: 1,
            write_errors_total: 2,
            vector_query_errors_total: 3,
            items_total: 100,
            total_bytes: 4096,
            cdc_events_pending: 2,
            partition_splits_total: 1,
            vector_queries_total: 10,
            vector_recall_ratio: 0.90,
            vector_oversample: 4,
            vector_nprobe: 8,
            vector_segments: 2,
            vector_segment_bytes: 8192,
            vector_compacted_delta_total: 50,
            vector_hot_extent_bytes: 4096,
            vector_cold_lrc_range_bytes_total: 1024,
            vector_cold_lrc_segment_bytes: 16384,
            vector_cold_cache_hits_total: 9,
            vector_cold_cache_misses_total: 1,
            vector_spfresh_splits_total: 3,
            vector_spfresh_merges_total: 1,
            vector_rabitq4_fastscan_queries_total: 7,
            tables: vec![TableMetricsSnapshot {
                table_id: TableId(9),
                item_count: 100,
                total_bytes: 4096,
                read_ops_total: 40,
                write_ops_total: 12,
                vector_queries_total: 10,
                cdc_events_pending: 2,
                captured_at_ms: 1700000000000,
            }],
            ..Default::default()
        };
        a.op_latency_buckets[5] = 4;

        let encoded = serde_json::to_string(&a).expect("serialize");
        let decoded: TableTelemetrySummary = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, a);

        let b = TableTelemetrySummary {
            read_ops_total: 20,
            write_ops_total: 8,
            vector_queries_total: 5,
            vector_recall_ratio: 1.0,
            vector_oversample: 6,
            vector_nprobe: 4,
            vector_segments: 3,
            ..Default::default()
        };
        let agg = TableTelemetrySummary::aggregate_cluster([&a, &b]).expect("aggregate");
        assert_eq!(agg.read_ops_total, 60);
        assert_eq!(agg.write_ops_total, 20);
        assert_eq!(agg.vector_queries_total, 15);
        assert_eq!(agg.vector_oversample, 6);
        assert_eq!(agg.vector_nprobe, 8);
        assert_eq!(agg.vector_segments, 5);
        assert_eq!(agg.op_latency_buckets[5], 4);
        assert!((agg.vector_recall_ratio - 0.95).abs() < 1e-6);
        assert!(agg.tables.is_empty());
        assert!(TableTelemetrySummary::aggregate_cluster(std::iter::empty()).is_none());
    }

    #[test]
    fn table_telemetry_merge_shard_accumulates_all_18_fields_and_sorts_tables() {
        let mut dst = TableTelemetrySummary {
            read_ops_total: 10,
            write_ops_total: 20,
            vector_queries_total: 3,
            items_total: 100,
            total_bytes: 1000,
            cdc_events_pending: 1,
            vector_segments: 2,
            vector_segment_bytes: 200,
            vector_compacted_delta_total: 3,
            partition_splits_total: 4,
            vector_hot_extent_bytes: 500,
            vector_cold_lrc_range_bytes_total: 600,
            vector_cold_lrc_segment_bytes: 700,
            vector_cold_cache_hits_total: 8,
            vector_cold_cache_misses_total: 9,
            vector_spfresh_splits_total: 11,
            vector_spfresh_merges_total: 12,
            vector_rabitq4_fastscan_queries_total: 13,
            tables: vec![TableMetricsSnapshot {
                table_id: TableId(20),
                item_count: 50,
                total_bytes: 500,
                read_ops_total: 5,
                write_ops_total: 10,
                vector_queries_total: 1,
                cdc_events_pending: 0,
                captured_at_ms: 100,
            }],
            ..Default::default()
        };
        let src = TableTelemetrySummary {
            read_ops_total: 1,
            write_ops_total: 2,
            vector_queries_total: 3,
            items_total: 4,
            total_bytes: 5,
            cdc_events_pending: 6,
            vector_segments: 7,
            vector_segment_bytes: 8,
            vector_compacted_delta_total: 9,
            partition_splits_total: 10,
            vector_hot_extent_bytes: 11,
            vector_cold_lrc_range_bytes_total: 12,
            vector_cold_lrc_segment_bytes: 13,
            vector_cold_cache_hits_total: 14,
            vector_cold_cache_misses_total: 15,
            vector_spfresh_splits_total: 16,
            vector_spfresh_merges_total: 17,
            vector_rabitq4_fastscan_queries_total: 18,
            tables: vec![TableMetricsSnapshot {
                table_id: TableId(5),
                item_count: 25,
                total_bytes: 250,
                read_ops_total: 1,
                write_ops_total: 2,
                vector_queries_total: 3,
                cdc_events_pending: 6,
                captured_at_ms: 200,
            }],
            ..Default::default()
        };

        dst.merge_shard(src);
        assert_eq!(dst.read_ops_total, 11);
        assert_eq!(dst.write_ops_total, 22);
        assert_eq!(dst.vector_queries_total, 6);
        assert_eq!(dst.items_total, 104);
        assert_eq!(dst.total_bytes, 1005);
        assert_eq!(dst.cdc_events_pending, 7);
        assert_eq!(dst.vector_segments, 9);
        assert_eq!(dst.vector_segment_bytes, 208);
        assert_eq!(dst.vector_compacted_delta_total, 12);
        assert_eq!(dst.partition_splits_total, 14);
        assert_eq!(dst.vector_hot_extent_bytes, 511);
        assert_eq!(dst.vector_cold_lrc_range_bytes_total, 612);
        assert_eq!(dst.vector_cold_lrc_segment_bytes, 713);
        assert_eq!(dst.vector_cold_cache_hits_total, 22);
        assert_eq!(dst.vector_cold_cache_misses_total, 24);
        assert_eq!(dst.vector_spfresh_splits_total, 27);
        assert_eq!(dst.vector_spfresh_merges_total, 29);
        assert_eq!(dst.vector_rabitq4_fastscan_queries_total, 31);
        assert_eq!(
            dst.tables.iter().map(|t| t.table_id).collect::<Vec<_>>(),
            vec![TableId(5), TableId(20)]
        );
    }
}
