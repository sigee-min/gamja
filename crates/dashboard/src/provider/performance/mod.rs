use crate::model::Performance;
use contracts::{
    agent::{AgentTelemetry, IoCounterEpoch, IoTelemetryCounters},
    replication::ReplicaId,
};
use std::time::Instant;

/// Identity of the telemetry producer and the lifetime of its cumulative I/O
/// counters. Stable agent identities alone cannot distinguish restarts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetrySource {
    pub pool_id: String,
    pub node_id: String,
    pub replica_id: ReplicaId,
    pub io_counter_epoch: IoCounterEpoch,
}

impl TelemetrySource {
    pub fn new(
        pool_id: impl Into<String>,
        node_id: impl Into<String>,
        replica_id: ReplicaId,
        io_counter_epoch: IoCounterEpoch,
    ) -> Self {
        Self {
            pool_id: pool_id.into(),
            node_id: node_id.into(),
            replica_id,
            io_counter_epoch,
        }
    }

    pub fn from_telemetry(telemetry: &AgentTelemetry) -> Self {
        let status = &telemetry.status;
        Self::new(
            &status.pool_id,
            &status.node_id,
            status.replica_id,
            telemetry.io_counter_epoch,
        )
    }
}

struct Baseline {
    source: TelemetrySource,
    uptime_secs: u64,
    at: Instant,
    counters: IoTelemetryCounters,
}

#[derive(Default)]
pub struct Window {
    baseline: Option<Baseline>,
}

impl Window {
    pub fn new() -> Self {
        Self { baseline: None }
    }

    pub fn sample(
        &mut self,
        source: TelemetrySource,
        uptime_secs: u64,
        next: IoTelemetryCounters,
    ) -> Performance {
        self.sample_at(source, uptime_secs, next, Instant::now())
    }

    pub fn sample_at(
        &mut self,
        source: TelemetrySource,
        uptime_secs: u64,
        next: IoTelemetryCounters,
        at: Instant,
    ) -> Performance {
        let performance = match self.baseline.as_ref() {
            Some(prev)
                if prev.source == source
                    && uptime_secs >= prev.uptime_secs
                    && !counters_regressed(&prev.counters, &next) =>
            {
                let seconds = at
                    .saturating_duration_since(prev.at)
                    .as_secs_f64()
                    .max(0.001);
                let delta = |a: u64, b: u64| (a - b) as f64 / seconds;
                let histogram: [u64; 64] =
                    std::array::from_fn(|i| next.latency[i] - prev.counters.latency[i]);
                Performance {
                    read_iops: Some(delta(next.reads, prev.counters.reads)),
                    write_iops: Some(delta(next.writes, prev.counters.writes)),
                    read_bytes_per_second: Some(delta(next.read_bytes, prev.counters.read_bytes)),
                    write_bytes_per_second: Some(delta(
                        next.write_bytes,
                        prev.counters.write_bytes,
                    )),
                    errors_per_second: Some(delta(next.errors, prev.counters.errors)),
                    p50_ms: quantile(&histogram, 50),
                    p95_ms: quantile(&histogram, 95),
                    p99_ms: quantile(&histogram, 99),
                    ..Performance::default()
                }
            }
            _ => Performance::default(),
        };
        self.baseline = Some(Baseline {
            source,
            uptime_secs,
            at,
            counters: next,
        });
        performance
    }
}

fn counters_regressed(prev: &IoTelemetryCounters, next: &IoTelemetryCounters) -> bool {
    next.reads < prev.reads
        || next.writes < prev.writes
        || next.read_bytes < prev.read_bytes
        || next.write_bytes < prev.write_bytes
        || next.errors < prev.errors
        || next
            .latency
            .iter()
            .zip(prev.latency.iter())
            .any(|(n, p)| n < p)
}
fn quantile(histogram: &[u64; 64], percentile: u64) -> Option<f64> {
    let count: u64 = histogram.iter().sum();
    if count == 0 {
        return None;
    }
    let target = (count as u128 * percentile as u128).div_ceil(100) as u64;
    let mut seen = 0;
    for (i, count) in histogram.iter().enumerate() {
        seen += count;
        if seen >= target {
            return Some((1u64 << i) as f64 / 1_000_000.0);
        }
    }
    None
}
