#![forbid(unsafe_code)]
//! Telemetry rollup, 3-band overview telemetry, and latency percentile contracts.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum number of Micro-Store cells emitted in overview telemetry.
pub const MAX_MICRO_STORE_CELLS: usize = 64;

/// Number of power-of-two nanosecond latency histogram buckets.
pub const LATENCY_HISTOGRAM_BUCKETS: usize = 64;

pub fn default_latency_histogram() -> Vec<u64> {
    vec![0u64; LATENCY_HISTOGRAM_BUCKETS]
}

crate::enum_names::wire_enum! {
    /// Telemetry rollup aggregation window and retention tier.
    #[derive(Default, PartialOrd, Ord)]
    pub enum RollupWindow {
        #[default] OneMin => "1m",
        FiveMin => "5m",
        OneHour => "1h",
    }
}

impl RollupWindow {
    pub const fn ttl_secs(self) -> u64 {
        match self {
            Self::OneMin => 86_400,
            Self::FiveMin => 604_800,
            Self::OneHour => 2_592_000,
        }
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

/// Declares [`OverviewTelemetryBands`] and [`ClusterTelemetrySummary`] from the one ordered list
/// of overview items that both carry flat.
macro_rules! overview_telemetry {
    ($($(#[$meta:meta])* $field:ident: $ty:ty = $default:expr,)+) => {
        /// Additive Overview 3-band telemetry payload shared between `/console/api/cluster/snapshot`
        /// and `/console/api/ops/telemetry`.
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub struct OverviewTelemetryBands {
            $($(#[$meta])* pub $field: $ty,)+
        }

        impl Default for OverviewTelemetryBands {
            fn default() -> Self {
                Self { $($field: $default,)+ }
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
            $($(#[$meta])* pub $field: $ty,)+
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
                    $($field: $default,)+
                }
            }
        }

        impl ClusterTelemetrySummary {
            pub fn apply_overview_bands(&mut self, bands: OverviewTelemetryBands) {
                $(self.$field = bands.$field;)+
            }
        }
    };
}

overview_telemetry! {
    #[serde(default)]
    read_write_series: ReadWriteSeries = ReadWriteSeries::default(),
    #[serde(default = "default_latency_histogram")]
    latency_histogram: Vec<u64> = default_latency_histogram(),
    #[serde(default)]
    p50_ms: f64 = 0.0,
    #[serde(default)]
    p99_ms: f64 = 0.0,
    #[serde(default)]
    qos_pipe: QosPipeStats = QosPipeStats::default(),
    #[serde(default)]
    micro_stores: Vec<MicroStoreCell> = Vec::new(),
    #[serde(default)]
    capacity_waterfall: CapacityWaterfall = CapacityWaterfall::default(),
    #[serde(default)]
    elastic_memory: ElasticMemorySummary = ElasticMemorySummary::default(),
    #[serde(default)]
    delta_overlay_pressure_pct: f64 = 0.0,
    #[serde(default)]
    scrub_pct: f64 = 0.0,
    #[serde(default)]
    workload_mix: WorkloadMix = WorkloadMix::default(),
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
pub(crate) use crate::storage_telemetry::latency_histogram_serde;
