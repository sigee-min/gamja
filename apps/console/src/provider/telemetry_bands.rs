//! Overview 3-band telemetry builder shared by `/console/api/cluster/snapshot`
//! and `/console/api/ops/telemetry`, with zero-panic defaults when metrics have not arrived yet.

use crate::provider::AgentCardView;
use crate::table_view::TableClusterTelemetry;
use contracts::{
    agent::{AgentTelemetry, CapacityAnalysisDto},
    ops::{
        CapacityWaterfall, ElasticMemorySummary, LATENCY_HISTOGRAM_BUCKETS, MAX_MICRO_STORE_CELLS,
        MicroStoreCell, OverviewTelemetryBands, QosPipeStats, ReadWritePoint, ReadWriteSeries,
        WorkloadMix, default_latency_histogram, latency_percentiles_ms,
    },
    usage::StorageUsageSummary,
};
use dashboard::model::Sample;
use std::collections::HashMap;

pub(crate) struct TelemetryInputs<'a> {
    pub agents: &'a [AgentCardView],
    pub live_io: &'a [AgentTelemetry],
    pub analysis: Option<&'a CapacityAnalysisDto>,
    pub table_telemetry: Option<&'a TableClusterTelemetry>,
    pub usage: Option<&'a StorageUsageSummary>,
    pub history_15m: &'a [Sample],
    pub history_1h: &'a [Sample],
    pub history_6h: &'a [Sample],
    pub now_ms: u64,
}

pub(crate) fn build_overview_telemetry_bands(inp: TelemetryInputs<'_>) -> OverviewTelemetryBands {
    let io = aggregate_live_io(inp.live_io);
    let (p50_ms, p99_ms) = latency_percentiles_ms(&io.latency_histogram);
    let agents = aggregate_agent_band(inp.agents, inp.live_io, p99_ms);

    let read_write_series = build_read_write_series(&inp, &io);
    let capacity_waterfall =
        build_capacity_waterfall(inp.analysis, inp.usage, agents.disk_committed);
    let delta_overlay_pressure_pct = clamp_pct(agents.mem_used, agents.mem_budget);
    let scrub_pct = clamp_pct(agents.scrub_healthy, agents.scrub_total);
    let workload_mix = build_workload_mix(&inp, &io);

    OverviewTelemetryBands {
        read_write_series,
        latency_histogram: io.latency_histogram,
        p50_ms,
        p99_ms,
        qos_pipe: QosPipeStats {
            p0: io
                .p0_total
                .max(io.total_reads.saturating_add(io.total_writes)),
            p1: io.p1_total,
            p2: agents.scrub_total,
            credit_stalls: io.credit_stalls,
        },
        micro_stores: agents.micro_stores,
        capacity_waterfall,
        elastic_memory: ElasticMemorySummary {
            used: agents.mem_used,
            budget: agents.mem_budget,
        },
        delta_overlay_pressure_pct,
        scrub_pct,
        workload_mix,
    }
}

struct LiveIoAggregate {
    latency_histogram: Vec<u64>,
    total_reads: u64,
    total_writes: u64,
    total_read_bytes: u64,
    total_write_bytes: u64,
    p0_total: u64,
    p1_total: u64,
    credit_stalls: u64,
}

fn aggregate_live_io(live_io: &[AgentTelemetry]) -> LiveIoAggregate {
    let mut agg = LiveIoAggregate {
        latency_histogram: default_latency_histogram(),
        total_reads: 0,
        total_writes: 0,
        total_read_bytes: 0,
        total_write_bytes: 0,
        p0_total: 0,
        p1_total: 0,
        credit_stalls: 0,
    };
    for tel in live_io {
        agg.total_reads = agg.total_reads.saturating_add(tel.io.reads);
        agg.total_writes = agg.total_writes.saturating_add(tel.io.writes);
        agg.total_read_bytes = agg.total_read_bytes.saturating_add(tel.io.read_bytes);
        agg.total_write_bytes = agg.total_write_bytes.saturating_add(tel.io.write_bytes);
        for (dst, &src) in agg
            .latency_histogram
            .iter_mut()
            .zip(tel.io.latency.iter().take(LATENCY_HISTOGRAM_BUCKETS))
        {
            *dst = dst.saturating_add(src);
        }
        agg.p0_total = agg
            .p0_total
            .saturating_add(tel.status.activity.transactions as u64);
        agg.p1_total = agg
            .p1_total
            .saturating_add(tel.status.activity.read_views as u64);
        agg.credit_stalls = agg.credit_stalls.saturating_add(
            (tel.status.activity.write_waiters + tel.status.activity.journal_waiters) as u64,
        );
    }
    agg
}

struct AgentBandAggregate {
    mem_used: u64,
    mem_budget: u64,
    disk_committed: u64,
    scrub_healthy: u64,
    scrub_total: u64,
    micro_stores: Vec<MicroStoreCell>,
}

fn aggregate_agent_band(
    agents: &[AgentCardView],
    live_io: &[AgentTelemetry],
    fallback_p99_ms: f64,
) -> AgentBandAggregate {
    let mut live_by_node = HashMap::with_capacity(live_io.len());
    for telemetry in live_io {
        // Keep the first response for each node, matching response order.
        live_by_node
            .entry(telemetry.status.node_id.as_str())
            .or_insert(telemetry);
    }

    let mut agg = AgentBandAggregate {
        mem_used: 0,
        mem_budget: 0,
        disk_committed: 0,
        scrub_healthy: 0,
        scrub_total: 0,
        micro_stores: Vec::new(),
    };
    for agent in agents {
        agg.mem_used = agg.mem_used.saturating_add(agent.memory.used_bytes);
        agg.mem_budget = agg.mem_budget.saturating_add(agent.memory.budget_bytes);
        agg.disk_committed = agg
            .disk_committed
            .saturating_add(agent.disk.committed_bytes);

        if let Some(rec) = agent
            .replication
            .as_ref()
            .and_then(|r| r.last_reconcile.as_ref())
        {
            agg.scrub_healthy = agg.scrub_healthy.saturating_add(rec.stripes_healthy);
            agg.scrub_total = agg
                .scrub_total
                .saturating_add(rec.stripes_healthy)
                .saturating_add(rec.stripes_degraded);
        }
        if agg.micro_stores.len() < MAX_MICRO_STORE_CELLS {
            let live = live_by_node.get(agent.node_id.as_str()).copied();
            append_agent_micro_stores(&mut agg.micro_stores, agent, live, fallback_p99_ms);
        }
    }
    agg
}

fn append_agent_micro_stores(
    micro_stores: &mut Vec<MicroStoreCell>,
    agent: &AgentCardView,
    live: Option<&AgentTelemetry>,
    fallback_p99_ms: f64,
) {
    let agent_live_p99 = live
        .map(|t| latency_percentiles_ms(&t.io.latency).1)
        .unwrap_or(fallback_p99_ms);
    let maintenance = live
        .map(|t| t.status.in_flight_maintenance.as_slice())
        .unwrap_or_default();
    let pressure_pct = clamp_pct(agent.memory.used_bytes, agent.memory.budget_bytes);
    let cell = |id, memory_lease_bytes| MicroStoreCell {
        id,
        latency_ms: agent_live_p99,
        pressure_pct,
        in_flight_maintenance: maintenance.iter().map(|k| k.as_str().to_owned()).collect(),
        memory_lease_bytes,
    };

    if agent.devices.is_empty() {
        micro_stores.push(cell(agent.node_id.clone(), agent.memory.used_bytes));
        return;
    }

    let per_dev_mem = agent.memory.used_bytes / agent.devices.len() as u64;
    let remaining = MAX_MICRO_STORE_CELLS - micro_stores.len();
    micro_stores.extend(
        agent
            .devices
            .iter()
            .take(remaining)
            .map(|dev| cell(format!("{}:disk-{}", agent.node_id, dev.id), per_dev_mem)),
    );
}

fn build_read_write_series(inp: &TelemetryInputs<'_>, io: &LiveIoAggregate) -> ReadWriteSeries {
    let fallback_pt = (!inp.agents.is_empty()).then_some(ReadWritePoint {
        ts_ms: inp.now_ms,
        read_bps: io.total_read_bytes as f64,
        write_bps: io.total_write_bytes as f64,
        read_iops: io.total_reads as f64,
        write_iops: io.total_writes as f64,
    });
    ReadWriteSeries {
        m15: map_history_points(inp.history_15m, fallback_pt),
        h1: map_history_points(inp.history_1h, fallback_pt),
        h6: map_history_points(inp.history_6h, fallback_pt),
    }
}

fn build_capacity_waterfall(
    analysis: Option<&CapacityAnalysisDto>,
    usage: Option<&StorageUsageSummary>,
    disk_committed: u64,
) -> CapacityWaterfall {
    if let Some(an) = analysis {
        CapacityWaterfall {
            logical: an.referenced_logical_bytes.max(an.unique_logical_bytes),
            fastcdc: an.unique_logical_bytes,
            zstd: an.stored_payload_bytes,
            physical: an.allocated_extent_bytes,
        }
    } else if let Some(u) = usage {
        let logical = u.total_logical_bytes.unwrap_or(disk_committed);
        let stored = u.total_stored_bytes.unwrap_or(disk_committed);
        CapacityWaterfall {
            logical,
            fastcdc: logical.min(stored.max(disk_committed)),
            zstd: stored,
            physical: disk_committed.max(stored),
        }
    } else {
        CapacityWaterfall {
            logical: disk_committed,
            fastcdc: disk_committed,
            zstd: disk_committed,
            physical: disk_committed,
        }
    }
}

fn build_workload_mix(inp: &TelemetryInputs<'_>, io: &LiveIoAggregate) -> WorkloadMix {
    let table = inp
        .table_telemetry
        .map(|t| {
            t.read_ops_total
                .saturating_add(t.write_ops_total)
                .saturating_add(t.vector_queries_total)
        })
        .unwrap_or(0);
    let s3 = inp
        .usage
        .and_then(|u| u.bucket_logical_bytes)
        .unwrap_or(0)
        .max(io.total_reads.saturating_add(io.total_writes));
    let oci_nfs = inp
        .usage
        .map(|u| {
            u.share_logical_bytes
                .unwrap_or(0)
                .saturating_add(u.registry_logical_bytes.unwrap_or(0))
        })
        .unwrap_or(0);
    let csi = inp.agents.iter().map(|a| a.disk.gc_runs_total).sum::<u64>();
    WorkloadMix {
        s3,
        table,
        csi,
        oci_nfs,
    }
}

fn clamp_pct(numerator: u64, denominator: u64) -> f64 {
    if denominator > 0 {
        (numerator as f64 / denominator as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn map_history_points(samples: &[Sample], fallback: Option<ReadWritePoint>) -> Vec<ReadWritePoint> {
    if samples.is_empty() {
        return fallback.into_iter().collect();
    }
    samples
        .iter()
        .map(|s| ReadWritePoint {
            ts_ms: s.at_ms,
            read_bps: s.read_iops.unwrap_or(0.0) * 4096.0,
            write_bps: s.write_iops.unwrap_or(0.0) * 4096.0,
            read_iops: s.read_iops.unwrap_or(0.0),
            write_iops: s.write_iops.unwrap_or(0.0),
        })
        .collect()
}

#[cfg(test)]
mod tests;
