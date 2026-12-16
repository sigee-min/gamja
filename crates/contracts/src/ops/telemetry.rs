#![forbid(unsafe_code)]
//! Telemetry rollup, 3-band overview telemetry, and latency percentile contracts.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// Maximum number of Micro-Store cells emitted in overview telemetry.
pub const MAX_MICRO_STORE_CELLS: usize = 64;

/// Number of power-of-two nanosecond latency histogram buckets.
pub const LATENCY_HISTOGRAM_BUCKETS: usize = 64;

pub fn default_latency_histogram() -> Vec<u64> {
    vec![0u64; LATENCY_HISTOGRAM_BUCKETS]
}

/// Telemetry rollup aggregation window and retention tier.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum RollupWindow {
    #[default]
    #[serde(rename = "1m")]
    OneMin,
    #[serde(rename = "5m")]
    FiveMin,
    #[serde(rename = "1h")]
    OneHour,
}

impl RollupWindow {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OneMin => "1m",
            Self::FiveMin => "5m",
            Self::OneHour => "1h",
        }
    }

    pub const fn ttl_secs(self) -> u64 {
        match self {
            Self::OneMin => 86_400,
            Self::FiveMin => 604_800,
            Self::OneHour => 2_592_000,
        }
    }
}

impl fmt::Display for RollupWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded metric sample emitted by node telemetry collectors or rollups.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricSample {
    pub name: String,
    pub timestamp_ms: u64,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99: Option<f64>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

impl MetricSample {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 128 {
            return Err(Error::InvalidArgument("invalid metric sample name".into()));
        }
        let floats = [Some(self.value), self.p50, self.p95, self.p99];
        if floats.into_iter().flatten().any(|v| !v.is_finite()) {
            return Err(Error::InvalidArgument(
                "metric sample values must be finite".into(),
            ));
        }
        Ok(())
    }
}

/// Per-node telemetry snapshot for a rollup window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeTelemetrySnapshot {
    pub node_id: String,
    pub captured_at_ms: u64,
    #[serde(default)]
    pub window: RollupWindow,
    pub cpu_usage_pct: f64,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub disk_used_bytes: u64,
    pub disk_total_bytes: u64,
    pub iops_read: u64,
    pub iops_write: u64,
    pub throughput_read_bps: u64,
    pub throughput_write_bps: u64,
    pub p99_latency_us: u64,
    #[serde(default)]
    pub samples: Vec<MetricSample>,
}

impl NodeTelemetrySnapshot {
    pub fn validate(&self) -> Result<()> {
        if self.node_id.is_empty() || self.node_id.len() > 128 {
            return Err(Error::InvalidArgument(
                "invalid node_id in telemetry".into(),
            ));
        }
        if !self.cpu_usage_pct.is_finite() || self.cpu_usage_pct < 0.0 {
            return Err(Error::InvalidArgument("invalid cpu_usage_pct".into()));
        }
        for sample in &self.samples {
            sample.validate()?;
        }
        Ok(())
    }
}

/// Single time-series sample for Read/Write throughput & IOPS chart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadWritePoint {
    pub ts_ms: u64,
    pub read_bps: f64,
    pub write_bps: f64,
    pub read_iops: f64,
    pub write_iops: f64,
}

/// Windowed Read/Write telemetry series (`15m` / `1h` / `6h`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadWriteSeries {
    #[serde(rename = "15m", default)]
    pub m15: Vec<ReadWritePoint>,
    #[serde(rename = "1h", default)]
    pub h1: Vec<ReadWritePoint>,
    #[serde(rename = "6h", default)]
    pub h6: Vec<ReadWritePoint>,
}

/// QoS lane counts and credit stalls.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosPipeStats {
    pub p0: u64,
    pub p1: u64,
    pub p2: u64,
    pub credit_stalls: u64,
}

/// Per-cell Micro-Store health & memory lease summary (capped at 64 cells).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MicroStoreCell {
    pub id: String,
    pub latency_ms: f64,
    pub pressure_pct: f64,
    #[serde(default)]
    pub in_flight_maintenance: Vec<String>,
    pub memory_lease_bytes: u64,
}

/// Capacity data-reduction waterfall (`logical -> fastcdc -> zstd -> physical`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityWaterfall {
    pub logical: u64,
    pub fastcdc: u64,
    pub zstd: u64,
    pub physical: u64,
}

/// Cluster-wide elastic memory accounting summary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElasticMemorySummary {
    pub used: u64,
    pub budget: u64,
}

/// Workload distribution across Gamja's protocol adapters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadMix {
    pub s3: u64,
    pub table: u64,
    pub csi: u64,
    pub oci_nfs: u64,
}

/// Additive Overview 3-band telemetry payload shared between `/console/api/cluster/snapshot`
/// and `/console/api/ops/telemetry`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OverviewTelemetryBands {
    #[serde(default)]
    pub read_write_series: ReadWriteSeries,
    #[serde(default = "default_latency_histogram")]
    pub latency_histogram: Vec<u64>,
    #[serde(default)]
    pub p50_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    #[serde(default)]
    pub qos_pipe: QosPipeStats,
    #[serde(default)]
    pub micro_stores: Vec<MicroStoreCell>,
    #[serde(default)]
    pub capacity_waterfall: CapacityWaterfall,
    #[serde(default)]
    pub elastic_memory: ElasticMemorySummary,
    #[serde(default)]
    pub delta_overlay_pressure_pct: f64,
    #[serde(default)]
    pub scrub_pct: f64,
    #[serde(default)]
    pub workload_mix: WorkloadMix,
}

impl Default for OverviewTelemetryBands {
    fn default() -> Self {
        Self {
            read_write_series: ReadWriteSeries::default(),
            latency_histogram: default_latency_histogram(),
            p50_ms: 0.0,
            p99_ms: 0.0,
            qos_pipe: QosPipeStats::default(),
            micro_stores: Vec::new(),
            capacity_waterfall: CapacityWaterfall::default(),
            elastic_memory: ElasticMemorySummary::default(),
            delta_overlay_pressure_pct: 0.0,
            scrub_pct: 0.0,
            workload_mix: WorkloadMix::default(),
        }
    }
}

/// Cluster-wide telemetry rollup summary across active nodes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterTelemetrySummary {
    pub captured_at_ms: u64,
    #[serde(default)]
    pub window: RollupWindow,
    pub total_nodes: usize,
    pub healthy_nodes: usize,
    pub degraded_nodes: usize,
    pub total_capacity_bytes: u64,
    pub used_capacity_bytes: u64,
    pub total_iops: u64,
    pub total_bandwidth_bps: u64,
    pub p99_latency_us: u64,
    #[serde(default)]
    pub nodes: Vec<NodeTelemetrySnapshot>,
    #[serde(default)]
    pub read_write_series: ReadWriteSeries,
    #[serde(default = "default_latency_histogram")]
    pub latency_histogram: Vec<u64>,
    #[serde(default)]
    pub p50_ms: f64,
    #[serde(default)]
    pub p99_ms: f64,
    #[serde(default)]
    pub qos_pipe: QosPipeStats,
    #[serde(default)]
    pub micro_stores: Vec<MicroStoreCell>,
    #[serde(default)]
    pub capacity_waterfall: CapacityWaterfall,
    #[serde(default)]
    pub elastic_memory: ElasticMemorySummary,
    #[serde(default)]
    pub delta_overlay_pressure_pct: f64,
    #[serde(default)]
    pub scrub_pct: f64,
    #[serde(default)]
    pub workload_mix: WorkloadMix,
}

impl Default for ClusterTelemetrySummary {
    fn default() -> Self {
        Self {
            captured_at_ms: 0,
            window: RollupWindow::default(),
            total_nodes: 0,
            healthy_nodes: 0,
            degraded_nodes: 0,
            total_capacity_bytes: 0,
            used_capacity_bytes: 0,
            total_iops: 0,
            total_bandwidth_bps: 0,
            p99_latency_us: 0,
            nodes: Vec::new(),
            read_write_series: ReadWriteSeries::default(),
            latency_histogram: default_latency_histogram(),
            p50_ms: 0.0,
            p99_ms: 0.0,
            qos_pipe: QosPipeStats::default(),
            micro_stores: Vec::new(),
            capacity_waterfall: CapacityWaterfall::default(),
            elastic_memory: ElasticMemorySummary::default(),
            delta_overlay_pressure_pct: 0.0,
            scrub_pct: 0.0,
            workload_mix: WorkloadMix::default(),
        }
    }
}

impl ClusterTelemetrySummary {
    pub fn apply_overview_bands(&mut self, bands: OverviewTelemetryBands) {
        self.read_write_series = bands.read_write_series;
        self.latency_histogram = bands.latency_histogram;
        self.p50_ms = bands.p50_ms;
        self.p99_ms = bands.p99_ms;
        self.qos_pipe = bands.qos_pipe;
        self.micro_stores = bands.micro_stores;
        self.capacity_waterfall = bands.capacity_waterfall;
        self.elastic_memory = bands.elastic_memory;
        self.delta_overlay_pressure_pct = bands.delta_overlay_pressure_pct;
        self.scrub_pct = bands.scrub_pct;
        self.workload_mix = bands.workload_mix;
    }
}

/// Compute `(p50_ms, p99_ms)` from a 64-bucket power-of-two nanosecond histogram.
pub fn latency_percentiles_ms(histogram: &[u64]) -> (f64, f64) {
    // At most 64 u64 counts, so even 99 * total fits comfortably in u128.
    let bins = &histogram[..histogram.len().min(64)];
    let total: u128 = bins.iter().copied().map(u128::from).sum();
    if total == 0 {
        return (0.0, 0.0);
    }
    let p50_target = total.div_ceil(2);
    let p99_target = (total * 99).div_ceil(100);
    let mut cumulative = 0u128;
    let mut p50_ms = 0.0;
    let mut p99_ms = 0.0;
    let mut got_p50 = false;
    for (bucket, &count) in bins.iter().enumerate() {
        cumulative += u128::from(count);
        let ns = 1u64.checked_shl(bucket as u32).unwrap_or(u64::MAX);
        let ms = ns as f64 / 1_000_000.0;
        if !got_p50 && cumulative >= p50_target {
            p50_ms = ms;
            got_p50 = true;
        }
        if cumulative >= p99_target {
            p99_ms = ms;
            break;
        }
    }
    (p50_ms, p99_ms)
}

#[cfg(any(feature = "control", feature = "table"))]
pub use super::table_telemetry::{TableId, TableMetricsSnapshot, TableTelemetrySummary};

#[cfg(any(feature = "control", feature = "table"))]
pub(crate) mod latency_histogram_serde {
    use serde::{Deserializer, Serializer, de, ser::SerializeTuple};
    use std::fmt;

    pub fn serialize<S: Serializer>(
        buckets: &[u64; 64],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let mut tup = serializer.serialize_tuple(64)?;
        for &count in buckets {
            tup.serialize_element(&count)?;
        }
        tup.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u64; 64], D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = [u64; 64];

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 64-element latency histogram array of u64")
            }

            fn visit_seq<A: de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = [0u64; 64];
                for (index, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(index, &self))?;
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(65, &self));
                }
                Ok(out)
            }
        }

        deserializer.deserialize_tuple(64, Visitor)
    }
}

#[cfg(test)]
mod tests {
    use super::latency_percentiles_ms;

    #[test]
    fn exact_ranks_for_large_counts() {
        let mut bins = [0; 64];
        bins[..2].copy_from_slice(&[u64::MAX, 1]);
        assert_eq!(latency_percentiles_ms(&bins), (1e-6, 1e-6));
        bins[..2].copy_from_slice(&[1 << 52, (1 << 52) + 1]);
        assert_eq!(latency_percentiles_ms(&bins), (2e-6, 2e-6));
        bins.fill(u64::MAX);
        assert_eq!(
            latency_percentiles_ms(&bins),
            ((1u64 << 31) as f64 / 1e6, (1u64 << 63) as f64 / 1e6)
        );
    }

    #[test]
    fn percentile_boundaries_use_only_the_first_64_bins() {
        assert_eq!(latency_percentiles_ms(&[]), (0.0, 0.0));
        assert_eq!(latency_percentiles_ms(&[0; 64]), (0.0, 0.0));
        let mut bins = [0; 65];
        bins[64] = u64::MAX;
        bins[..2].copy_from_slice(&[99, 1]);
        assert_eq!(latency_percentiles_ms(&bins), (1e-6, 1e-6));
        bins[1] += 1;
        assert_eq!(latency_percentiles_ms(&bins), (1e-6, 2e-6));
    }

    #[cfg(any(feature = "control", feature = "table"))]
    #[test]
    fn wire_histogram_requires_exact_width() {
        for width in [63, 64, 65] {
            let bins = serde_json::json!(vec![0u64; width]);
            assert_eq!(
                super::latency_histogram_serde::deserialize(bins).is_ok(),
                width == 64
            );
        }
    }

    #[test]
    fn rollup_window_uses_canonical_short_names_and_rejects_retired_aliases() {
        for (window, wire) in [
            (super::RollupWindow::OneMin, "\"1m\""),
            (super::RollupWindow::FiveMin, "\"5m\""),
            (super::RollupWindow::OneHour, "\"1h\""),
        ] {
            assert_eq!(serde_json::to_string(&window).unwrap(), wire);
            assert_eq!(
                serde_json::from_str::<super::RollupWindow>(wire).unwrap(),
                window
            );
        }
        for retired in ["\"one_min\"", "\"five_min\"", "\"one_hour\"", "null"] {
            assert!(
                serde_json::from_str::<super::RollupWindow>(retired).is_err(),
                "retired rollup window {retired} must fail decode"
            );
        }
    }
}
