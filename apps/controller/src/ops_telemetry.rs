//! Cluster-wide telemetry rollup + 3-band overview aggregation for `gamja-controller`.

use crate::{
    consensus::ConsensusEngine,
    planes::{DurableControlPlane, EphemeralControlPlane},
};
use contracts::{
    agent::NodeState,
    ops::{
        CapacityWaterfall, ClusterTelemetrySummary, ElasticMemorySummary, MAX_MICRO_STORE_CELLS,
        MetricSample, MicroStoreCell, NodeTelemetrySnapshot, OverviewTelemetryBands, QosPipeStats,
        ReadWritePoint, ReadWriteSeries, RollupWindow, WorkloadMix, default_latency_histogram,
    },
};
use model::Result;
use pki::now_ms;
use std::collections::BTreeMap;

pub(crate) fn build_cluster_telemetry(
    consensus: &ConsensusEngine,
    window: RollupWindow,
) -> Result<ClusterTelemetrySummary> {
    consensus.ephemeral().cluster_telemetry(consensus, window)
}

pub(crate) fn build_cluster_telemetry_from_planes(
    durable: &dyn DurableControlPlane,
    ephemeral: &dyn EphemeralControlPlane,
    window: RollupWindow,
) -> Result<ClusterTelemetrySummary> {
    let store = durable.store();
    let agents = ephemeral.merge_agents(&store.agents_snapshot());
    let now_ms = now_ms();

    let mut acc = TelemetryAccumulator::with_capacity(agents.len());
    for agent in &agents {
        acc.fold_agent(agent, window, now_ms);
    }

    let total_iops: u64 = acc.nodes.iter().map(|n| n.iops_read + n.iops_write).sum();
    let total_bandwidth_bps: u64 = acc
        .nodes
        .iter()
        .map(|n| n.throughput_read_bps + n.throughput_write_bps)
        .sum();
    let p99_latency_us = acc
        .nodes
        .iter()
        .map(|n| n.p99_latency_us)
        .max()
        .unwrap_or(0);
    let healthy_nodes = acc.healthy_nodes;
    let degraded_nodes = acc.degraded_nodes;
    let total_capacity_bytes = acc.total_capacity_bytes;
    let used_capacity_bytes = acc.used_capacity_bytes;
    let nodes = std::mem::take(&mut acc.nodes);
    let bands = acc.into_overview_bands(now_ms, total_iops);

    let mut summary = ClusterTelemetrySummary {
        captured_at_ms: now_ms,
        window,
        total_nodes: agents.len(),
        healthy_nodes,
        degraded_nodes,
        total_capacity_bytes,
        used_capacity_bytes,
        total_iops,
        total_bandwidth_bps,
        p99_latency_us,
        nodes,
        ..ClusterTelemetrySummary::default()
    };
    summary.apply_overview_bands(bands);
    Ok(summary)
}

struct TelemetryAccumulator {
    healthy_nodes: usize,
    degraded_nodes: usize,
    total_capacity_bytes: u64,
    used_capacity_bytes: u64,
    mem_used_sum: u64,
    mem_budget_sum: u64,
    p0_total: u64,
    p1_total: u64,
    credit_stalls: u64,
    scrub_healthy: u64,
    scrub_total: u64,
    nodes: Vec<NodeTelemetrySnapshot>,
    micro_stores: Vec<MicroStoreCell>,
}

impl TelemetryAccumulator {
    fn with_capacity(agent_count: usize) -> Self {
        Self {
            healthy_nodes: 0,
            degraded_nodes: 0,
            total_capacity_bytes: 0,
            used_capacity_bytes: 0,
            mem_used_sum: 0,
            mem_budget_sum: 0,
            p0_total: 0,
            p1_total: 0,
            credit_stalls: 0,
            scrub_healthy: 0,
            scrub_total: 0,
            nodes: Vec::with_capacity(agent_count),
            micro_stores: Vec::with_capacity(agent_count.min(MAX_MICRO_STORE_CELLS)),
        }
    }

    fn fold_agent(
        &mut self,
        agent: &contracts::controller::AgentRecord,
        window: RollupWindow,
        now_ms: u64,
    ) {
        if matches!(agent.node_state, NodeState::Active | NodeState::Cordoned) {
            self.healthy_nodes += 1;
        } else {
            self.degraded_nodes += 1;
        }
        let status = agent.last_status.as_ref();
        if let Some(st) = status {
            self.mem_used_sum = self.mem_used_sum.saturating_add(st.memory.used_bytes);
            self.mem_budget_sum = self.mem_budget_sum.saturating_add(st.memory.budget_bytes);
            self.p0_total = self
                .p0_total
                .saturating_add(st.activity.transactions as u64);
            self.p1_total = self.p1_total.saturating_add(st.activity.read_views as u64);
            self.credit_stalls = self
                .credit_stalls
                .saturating_add((st.activity.write_waiters + st.activity.journal_waiters) as u64);
            if let Some(rec) = st
                .replication
                .as_ref()
                .and_then(|r| r.last_reconcile.as_ref())
            {
                self.scrub_healthy = self.scrub_healthy.saturating_add(rec.stripes_healthy);
                self.scrub_total = self
                    .scrub_total
                    .saturating_add(rec.stripes_healthy)
                    .saturating_add(rec.stripes_degraded);
            }
            self.total_capacity_bytes = self
                .total_capacity_bytes
                .saturating_add(st.disk.capacity_bytes);
            self.used_capacity_bytes = self
                .used_capacity_bytes
                .saturating_add(st.disk.committed_bytes);
        }
        if self.micro_stores.len() < MAX_MICRO_STORE_CELLS {
            self.micro_stores
                .push(build_micro_store_cell(&agent.node_id, status));
        }
        self.nodes
            .push(build_node_snapshot(agent, status, window, now_ms));
    }

    fn into_overview_bands(self, now_ms: u64, total_iops: u64) -> OverviewTelemetryBands {
        let delta_overlay_pressure_pct = ratio_pct(self.mem_used_sum, self.mem_budget_sum);
        let scrub_pct = ratio_pct(self.scrub_healthy, self.scrub_total);
        let series_point = ReadWritePoint {
            ts_ms: now_ms,
            read_bps: 0.0,
            write_bps: 0.0,
            read_iops: 0.0,
            write_iops: total_iops as f64,
        };
        OverviewTelemetryBands {
            read_write_series: ReadWriteSeries {
                m15: vec![series_point],
                h1: vec![series_point],
                h6: vec![series_point],
            },
            latency_histogram: default_latency_histogram(),
            p50_ms: 0.0,
            p99_ms: 0.0,
            qos_pipe: QosPipeStats {
                p0: self.p0_total,
                p1: self.p1_total,
                p2: self.scrub_total,
                credit_stalls: self.credit_stalls,
            },
            micro_stores: self.micro_stores,
            capacity_waterfall: CapacityWaterfall {
                logical: self.used_capacity_bytes,
                fastcdc: self.used_capacity_bytes,
                zstd: self.used_capacity_bytes,
                physical: self.used_capacity_bytes,
            },
            elastic_memory: ElasticMemorySummary {
                used: self.mem_used_sum,
                budget: self.mem_budget_sum,
            },
            delta_overlay_pressure_pct,
            scrub_pct,
            workload_mix: WorkloadMix::default(),
        }
    }
}

fn ratio_pct(numerator: u64, denominator: u64) -> f64 {
    if denominator > 0 {
        (numerator as f64 / denominator as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn build_micro_store_cell(
    node_id: &str,
    status: Option<&contracts::agent::AgentStatus>,
) -> MicroStoreCell {
    match status {
        Some(st) => MicroStoreCell {
            id: node_id.to_owned(),
            latency_ms: 0.0,
            pressure_pct: ratio_pct(st.memory.used_bytes, st.memory.budget_bytes),
            in_flight_maintenance: st
                .in_flight_maintenance
                .iter()
                .map(|k| k.as_str().to_owned())
                .collect(),
            memory_lease_bytes: st.memory.used_bytes,
        },
        None => MicroStoreCell {
            id: node_id.to_owned(),
            latency_ms: 0.0,
            pressure_pct: 0.0,
            in_flight_maintenance: Vec::new(),
            memory_lease_bytes: 0,
        },
    }
}

fn build_node_snapshot(
    agent: &contracts::controller::AgentRecord,
    status: Option<&contracts::agent::AgentStatus>,
    window: RollupWindow,
    now_ms: u64,
) -> NodeTelemetrySnapshot {
    let (mem_used, mem_total, disk_used, disk_total, tx_count, cache_hits) = match status {
        Some(st) => (
            st.memory.used_bytes,
            st.memory.budget_bytes,
            st.disk.committed_bytes,
            st.disk.capacity_bytes,
            st.activity.transactions as u64,
            st.memory.s3_fifo_hits_total,
        ),
        None => (0, 0, 0, 0, 0, 0),
    };
    let labels = BTreeMap::from([("window".into(), window.as_str().into())]);
    NodeTelemetrySnapshot {
        node_id: agent.node_id.clone(),
        captured_at_ms: agent.last_heartbeat_ms.max(now_ms),
        window,
        cpu_usage_pct: 0.0,
        memory_used_bytes: mem_used,
        memory_total_bytes: mem_total,
        disk_used_bytes: disk_used,
        disk_total_bytes: disk_total,
        iops_read: 0,
        iops_write: tx_count,
        throughput_read_bps: 0,
        throughput_write_bps: 0,
        p99_latency_us: 0,
        samples: vec![
            MetricSample {
                name: "agent.activity.transactions".into(),
                timestamp_ms: now_ms,
                value: tx_count as f64,
                p50: None,
                p95: None,
                p99: None,
                labels: labels.clone(),
            },
            MetricSample {
                name: "agent.cache.s3_fifo_hits_total".into(),
                timestamp_ms: now_ms,
                value: cache_hits as f64,
                p50: None,
                p95: None,
                p99: None,
                labels,
            },
        ],
    }
}
