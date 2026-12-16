//! Dashboard `Snapshot` mapping for `ClusterProvider`.

use super::{ClusterProvider, DEFAULT_SNAPSHOT_PIN_TTL_SECS, map_devices};
use contracts::{
    agent::{AgentStatus, AgentTelemetry, NodeState},
    usage::{MAX_USAGE_SPACES, StorageSpaceUsage, StorageUsageSummary},
};
use dashboard::{
    model::*,
    provider::{TelemetrySource, now_ms},
};
use model::Result;

const MAX_SNAPSHOT_USAGE_BYTES: usize = 18 * 1024;

impl ClusterProvider {
    pub(super) fn map_snapshot(&self, telemetry: AgentTelemetry) -> Result<Snapshot> {
        let source = TelemetrySource::from_telemetry(&telemetry);
        let s = telemetry.status;
        let state = match s.node_state {
            NodeState::Fenced => "fenced",
            NodeState::Draining => "draining",
            NodeState::Maintenance => "maintenance",
            NodeState::Cordoned => "cordoned",
            NodeState::Degraded => "degraded",
            NodeState::Active => "ready",
        };
        let devices = map_devices(telemetry.devices);
        let (services, sub_quorum_groups) = build_services(self.controller.as_ref(), &s);
        let notices = build_notices(&s, sub_quorum_groups);

        let performance = self
            .performance
            .lock()
            .sample(source, s.uptime_secs, telemetry.io);

        let mut management = vec![
            "analyze".to_owned(),
            "plan_placement".to_owned(),
            "grow".to_owned(),
            "join".to_owned(),
            "drain".to_owned(),
            "replace".to_owned(),
            "remove".to_owned(),
        ];
        management.truncate(8);

        let (storage_usage, storage_usage_summary) = self.bounded_usage_summary()?;

        let snapshot = Snapshot {
            source: if self.controller.is_some() {
                "cluster".to_owned()
            } else {
                "agent".to_owned()
            },
            captured_at_ms: now_ms(),
            runtime: Runtime {
                started_at_ms: self.started_at_ms,
                name: format!("Gamja ({})", s.node_id),
                version: s.version,
                uptime_seconds: self.started.elapsed().as_secs().max(s.uptime_secs),
                state: state.to_owned(),
                transactions: s.activity.transactions,
                read_views: s.activity.read_views,
                write_waiters: s.activity.write_waiters,
            },
            volume: Volume {
                id: s.pool_id,
                generation: s.generation,
                capacity_bytes: s.disk.capacity_bytes,
                committed_bytes: s.disk.committed_bytes,
                append_only: s.disk.append_only,
                buffered_io: false,
            },
            memory: Memory {
                accounted_bytes: s.memory.used_bytes,
                cache_bytes: s.memory.cache_bytes,
                budget_bytes: s.memory.budget_bytes,
                rss_bytes: s.memory.rss_bytes,
                idle_target_bytes: 30_000_000,
            },
            performance,
            devices,
            services,
            jobs: Vec::new(),
            notices,
            history: Vec::new(),
            history_hour: Vec::new(),
            history_six_hours: Vec::new(),
            analysis: *self.analysis.lock(),
            management,
            candidates: Vec::new(),
            candidate_states: Vec::new(),
            unapproved_devices: Vec::new(),
            storage_usage,
            storage_usage_summary,
        };
        snapshot.validate()?;
        Ok(snapshot)
    }

    fn bounded_usage_summary(
        &self,
    ) -> Result<(Vec<StorageSpaceUsage>, Option<StorageUsageSummary>)> {
        match self.cached_usage()? {
            Some(mut report) => {
                if report.spaces.len() > MAX_USAGE_SPACES {
                    report.spaces.truncate(MAX_USAGE_SPACES);
                    report.summary.truncated = true;
                }
                while !report.spaces.is_empty()
                    && serde_json::to_vec(&report.spaces)
                        .map(|b| b.len())
                        .unwrap_or(usize::MAX)
                        > MAX_SNAPSHOT_USAGE_BYTES
                {
                    report.spaces.pop();
                    report.summary.truncated = true;
                }
                Ok((report.spaces, Some(report.summary)))
            }
            None => Ok((Vec::new(), None)),
        }
    }
}

fn build_services(
    controller: Option<&transport::ControllerClient>,
    s: &AgentStatus,
) -> (Vec<Service>, usize) {
    let mut services = vec![Service {
        name: format!("Agent ({})", s.node_id),
        state: if s.node_state == NodeState::Active {
            "listening".to_owned()
        } else {
            s.node_state.as_str().to_owned()
        },
        endpoint: Some(s.rpc_addr.clone()),
        detail: format!(
            "Pool {} · gen {}",
            &s.pool_id[..s.pool_id.len().min(12)],
            s.generation
        ),
    }];
    let mut sub_quorum_groups = 0usize;
    if let Some(controller) = controller {
        match controller.cluster_snapshot() {
            Ok(cluster) => {
                sub_quorum_groups = cluster
                    .replica_groups
                    .iter()
                    .filter(|g| g.sub_quorum_fail_closed)
                    .count();
                services.push(Service {
                    name: "Controller quorum".to_owned(),
                    state: "ready".to_owned(),
                    endpoint: Some(cluster.leader_addr),
                    detail: format!(
                        "T{} · R{} · {}/{} agents",
                        cluster.term.0,
                        cluster.revision,
                        cluster.agents.len(),
                        cluster.quorum_size
                    ),
                });
            }
            Err(_) => {
                services.push(Service {
                    name: "Controller quorum".to_owned(),
                    state: "unreachable".to_owned(),
                    endpoint: None,
                    detail: "Control outage (data plane continues)".to_owned(),
                });
            }
        }
    }
    services.truncate(8);
    (services, sub_quorum_groups)
}

fn build_notices(s: &AgentStatus, sub_quorum_groups: usize) -> Vec<Notice> {
    let mut notices = Vec::new();
    if sub_quorum_groups > 0 {
        notices.push(Notice {
            level: "critical".to_owned(),
            title: "Sub-quorum fail-closed".to_owned(),
            detail: format!(
                "{sub_quorum_groups} Tier 1 group(s) below quorum; auto-failover blocked."
            ),
        });
    }
    if s.node_state == NodeState::Fenced {
        notices.push(Notice {
            level: "critical".to_owned(),
            title: "Write fenced".to_owned(),
            detail: "Agent storage is fenced; recovery required.".to_owned(),
        });
    }
    if s.disk.oldest_pinned_snapshot_age_secs >= DEFAULT_SNAPSHOT_PIN_TTL_SECS {
        notices.push(Notice {
            level: "critical".to_owned(),
            title: "Snapshot pin TTL exceeded".to_owned(),
            detail: format!(
                "Oldest pinned snapshot is {}s old (TTL {}s); segment reclamation blocked.",
                s.disk.oldest_pinned_snapshot_age_secs, DEFAULT_SNAPSHOT_PIN_TTL_SECS
            ),
        });
    } else if s.disk.oldest_pinned_snapshot_age_secs >= DEFAULT_SNAPSHOT_PIN_TTL_SECS * 2 / 3 {
        notices.push(Notice {
            level: "warning".to_owned(),
            title: "Snapshot pin TTL approaching".to_owned(),
            detail: format!(
                "Oldest pinned snapshot is {}s old (TTL {}s).",
                s.disk.oldest_pinned_snapshot_age_secs, DEFAULT_SNAPSHOT_PIN_TTL_SECS
            ),
        });
    }
    if s.disk.append_only {
        notices.push(Notice {
            level: "info".to_owned(),
            title: "Append-only".to_owned(),
            detail: "Physical reclamation unavailable.".to_owned(),
        });
    }
    if s.memory.budget_bytes > 0 && s.memory.used_bytes as f64 > s.memory.budget_bytes as f64 * 0.9
    {
        notices.push(Notice {
            level: "warning".to_owned(),
            title: "Memory pressure".to_owned(),
            detail: "More than 90% of agent accounting budget is in use.".to_owned(),
        });
    }
    notices.truncate(8);
    notices
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        agent::{
            DiskGcStats, ElasticMemoryStats, IoCounterEpoch, IoTelemetryCounters, StoreActivity,
        },
        replication::{AuthorityTerm, ReplicaId, ReplicaRole},
    };
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool};

    fn test_provider() -> ClusterProvider {
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 19_001));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .expect("direct test pool");
        ClusterProvider::new(pool, None)
    }

    fn telemetry(
        node_id: &str,
        replica_byte: u8,
        uptime_secs: u64,
        io: IoTelemetryCounters,
    ) -> AgentTelemetry {
        AgentTelemetry {
            status: AgentStatus {
                replica_id: ReplicaId([replica_byte; 16]),
                pool_id: "44444444444444444444444444444444".to_owned(),
                node_id: node_id.to_owned(),
                rack: "rack-a".to_owned(),
                node_state: NodeState::Active,
                role: ReplicaRole::Primary,
                group_id: None,
                last_term: AuthorityTerm(1),
                last_order: 10,
                committed_order: 10,
                applied_order: 10,
                generation: 1,
                uptime_secs,
                version: "0.1.0".to_owned(),
                disk: DiskGcStats {
                    capacity_bytes: 104_857_600,
                    committed_bytes: 1_048_576,
                    reusable_bytes: 0,
                    unallocated_bytes: 103_809_024,
                    append_only: false,
                    oldest_pinned_snapshot_age_secs: 0,
                    pending_free_segments: 0,
                    gc_runs_total: 0,
                    gc_reclaimed_bytes_total: 0,
                    gc_adaptive_threshold_percent: 85,
                },
                memory: ElasticMemoryStats {
                    budget_bytes: 33_554_432,
                    used_bytes: 4_194_304,
                    peak_bytes: 8_388_608,
                    cache_bytes: 2_097_152,
                    rss_bytes: Some(16_777_216),
                    s3_fifo_small_entries: 0,
                    s3_fifo_main_entries: 0,
                    s3_fifo_ghost_entries: 0,
                    s3_fifo_hits_total: 0,
                    s3_fifo_misses_total: 0,
                    s3_fifo_promotions_total: 0,
                    elastic_reclaims_total: 0,
                    elastic_reclaimed_bytes_total: 0,
                    memory_denials_total: 0,
                },
                replication: None,
                activity: StoreActivity::default(),
                rpc_addr: "127.0.0.1:19001".to_owned(),
                metrics_addr: None,
                in_flight_maintenance: Vec::new(),
            },
            io_counter_epoch: IoCounterEpoch([1; 16]),
            io,
            devices: Vec::new(),
            table: None,
        }
    }

    fn assert_unknown(perf: &Performance) {
        assert!(perf.read_iops.is_none());
        assert!(perf.write_iops.is_none());
        assert!(perf.read_bytes_per_second.is_none());
        assert!(perf.write_bytes_per_second.is_none());
        assert!(perf.errors_per_second.is_none());
        assert!(perf.p50_ms.is_none());
        assert!(perf.p95_ms.is_none());
        assert!(perf.p99_ms.is_none());
    }

    #[test]
    fn same_agent_restart_with_monotonic_counters_rebaselines_snapshot() -> Result<()> {
        let provider = test_provider();
        let first_io = IoTelemetryCounters {
            reads: 100,
            writes: 50,
            read_bytes: 1_024,
            write_bytes: 512,
            errors: 1,
            latency: [1; 64],
        };
        let first = provider.map_snapshot(telemetry("agent-a", 1, 2, first_io))?;
        assert_unknown(&first.performance);

        let caught_up = IoTelemetryCounters {
            reads: 200,
            writes: 100,
            read_bytes: 2_048,
            write_bytes: 1_024,
            errors: 2,
            latency: [2; 64],
        };
        let mut new_epoch = telemetry("agent-a", 1, 15, caught_up);
        new_epoch.io_counter_epoch = IoCounterEpoch([2; 16]);

        // Exercise the required epoch field across the telemetry JSON boundary.
        let mut wire = serde_json::to_value(&new_epoch).map_err(model::Error::backend)?;
        let decoded: AgentTelemetry =
            serde_json::from_value(wire.clone()).map_err(model::Error::backend)?;
        assert_eq!(decoded.io_counter_epoch, new_epoch.io_counter_epoch);
        wire.as_object_mut().unwrap().remove("io_counter_epoch");
        assert!(serde_json::from_value::<AgentTelemetry>(wire).is_err());

        let reset = provider.map_snapshot(decoded)?;
        assert_unknown(&reset.performance);

        new_epoch.status.uptime_secs += 2;
        new_epoch.io.reads += 12;
        new_epoch.io.latency[11] += 12;
        let after_reset = provider.map_snapshot(new_epoch)?;
        assert!(after_reset.performance.read_iops.unwrap_or(0.0) > 0.0);
        assert_eq!(after_reset.performance.p99_ms, Some(0.002048));
        Ok(())
    }

    #[test]
    fn failover_and_counter_reset_rebaseline_snapshot_performance() -> Result<()> {
        let provider = test_provider();

        // First reading from Agent A establishes baseline and emits unknown rates.
        let mut a_io = IoTelemetryCounters {
            reads: 10_000,
            writes: 5_000,
            read_bytes: 1_000_000,
            write_bytes: 500_000,
            errors: 1,
            latency: [0; 64],
        };
        a_io.latency[15] = 100;
        let first = provider.map_snapshot(telemetry("agent-a", 1, 500, a_io))?;
        assert_unknown(&first.performance);

        // Consecutive reading from Agent A computes positive rates and latency.
        a_io.reads += 25;
        a_io.writes += 10;
        a_io.read_bytes += 4_096;
        a_io.latency[15] += 25;
        let second = provider.map_snapshot(telemetry("agent-a", 1, 502, a_io))?;
        assert!(second.performance.read_iops.unwrap_or(0.0) > 0.0);
        assert!(second.performance.write_iops.unwrap_or(0.0) > 0.0);
        assert!(second.performance.p99_ms.is_some());

        // Primary failover to Agent B (lower counters) rebaselines instead of emitting 0.0.
        let mut b_io = IoTelemetryCounters {
            reads: 100,
            writes: 40,
            read_bytes: 8_192,
            write_bytes: 4_096,
            errors: 0,
            latency: [0; 64],
        };
        b_io.latency[12] = 20;
        let failover = provider.map_snapshot(telemetry("agent-b", 2, 120, b_io))?;
        assert_unknown(&failover.performance);

        // Consecutive reading from Agent B computes rates from B's baseline.
        b_io.reads += 15;
        b_io.writes += 5;
        b_io.latency[12] += 15;
        let b_steady = provider.map_snapshot(telemetry("agent-b", 2, 122, b_io))?;
        assert!(b_steady.performance.read_iops.unwrap_or(0.0) > 0.0);
        assert!(b_steady.performance.write_iops.unwrap_or(0.0) > 0.0);
        assert!(b_steady.performance.p99_ms.is_some());

        // Failback to Agent A (much higher counters than B) rebaselines instead of spiking.
        a_io.reads += 50_000;
        let failback = provider.map_snapshot(telemetry("agent-a", 1, 510, a_io))?;
        assert_unknown(&failback.performance);

        // Agent A restart (uptime & counter reset) rebaselines cleanly.
        let mut a_restarted = IoTelemetryCounters {
            reads: 10,
            writes: 4,
            read_bytes: 1_024,
            write_bytes: 512,
            errors: 0,
            latency: [0; 64],
        };
        a_restarted.latency[11] = 10;
        let reset = provider.map_snapshot(telemetry("agent-a", 1, 2, a_restarted))?;
        assert_unknown(&reset.performance);

        a_restarted.reads += 12;
        a_restarted.latency[11] += 12;
        let after_reset = provider.map_snapshot(telemetry("agent-a", 1, 4, a_restarted))?;
        assert!(after_reset.performance.read_iops.unwrap_or(0.0) > 0.0);
        assert!(after_reset.performance.p99_ms.is_some());
        Ok(())
    }
}
