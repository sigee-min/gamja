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

