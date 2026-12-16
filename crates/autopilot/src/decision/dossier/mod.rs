//! Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review.

mod collector;
pub(crate) use collector::DossierFields;
mod digest;
mod summarizer;

use super::features::ClusterFeatureVector;
use crate::{
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::Tier2Action,
    scrubber::scrub_json_value,
};
use collector::{MAX_DOSSIER_TEXT_BYTES, collect_evidence, scrub_text_bounded};
use serde::{Deserialize, Serialize};
use summarizer::{
    build_cluster_summary, build_maintenance_status, build_recent_events, build_target_metrics,
};

/// Cluster-wide control-plane summary embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSummary {
    pub cluster_id: String,
    pub term: u64,
    pub revision: u64,
    pub quorum_size: u64,
    pub total_nodes: u32,
    pub healthy_nodes: u32,
    pub degraded_nodes: u32,
    pub agents_summary: String,
    pub groups_summary: String,
}

/// Target node/group telemetry metrics embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetMetrics {
    pub target_id: String,
    pub disk_pressure_pct: u32,
    pub mem_pressure_pct: u32,
    pub repl_lag: u64,
    pub scrub_pct: u32,
    pub p99_ms: u64,
    pub features: ClusterFeatureVector,
}

/// Scrubbed recent cluster timeline event in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub time_ms: u64,
    pub severity: String,
    pub event_type: String,
    pub subject: String,
    pub summary: String,
}

/// Maintenance window conflict assessment in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceStatus {
    pub in_flight: Vec<String>,
    pub conflict_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_detail: Option<String>,
}

/// Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review
/// and operator inspection. Zero secrets, tokens, or raw data payloads are ever included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier2EvidenceDossier {
    pub cluster_summary: ClusterSummary,
    pub target_metrics: TargetMetrics,
    pub recent_events: Vec<TimelineEvent>,
    pub maintenance: MaintenanceStatus,
    pub blast_radius: String,
    pub preflight_results: Vec<String>,
    pub rollback_plan: String,
    pub evidence_hash: String,
}

/// Inputs bundled to assemble a [`Tier2EvidenceDossier`].
pub struct AssembleInput<'a> {
    pub alert: &'a AlertEvent,
    pub action: &'a Tier2Action,
    pub blast_radius: &'a str,
    pub rollback_plan: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
}

impl Tier2EvidenceDossier {
    /// Assemble a scrubbed Tier-2 evidence dossier from `ClusterBackend` metadata,
    /// preflight `EvidenceBundle`, `ClusterFeatureVector`, and `MaintenanceConflictGuard`,
    /// then seal it with a canonical BLAKE3 `evidence_hash`.
    pub async fn assemble(input: AssembleInput<'_>) -> Self {
        let marker = input.maintenance.active_for_alert(input.alert);
        Self::assemble_resolved(input, marker).await
    }

    pub(in crate::decision) async fn assemble_resolved(
        input: AssembleInput<'_>,
        marker: Option<&crate::MaintenanceMarker>,
    ) -> Self {
        let collected =
            collect_evidence(input.alert, input.action, input.evidence, input.backend).await;
        let (scrubbed_details, _) = scrub_json_value(&input.alert.details);

        let cluster_summary = build_cluster_summary(
            input.alert,
            input.features,
            collected.health_json.as_ref(),
            collected.metrics_json.as_ref(),
            &scrubbed_details,
        );
        let target_metrics = build_target_metrics(
            &collected.target_id,
            input.features,
            collected.metrics_json.as_ref(),
            collected.scrub_json.as_ref(),
            &scrubbed_details,
        );
        let recent_events = build_recent_events(input.alert, collected.logs_json.as_ref());
        let maintenance =
            build_maintenance_status(marker, input.maintenance, collected.health_json.as_ref());

        let mut dossier = Self {
            cluster_summary,
            target_metrics,
            recent_events,
            maintenance,
            blast_radius: scrub_text_bounded(input.blast_radius, MAX_DOSSIER_TEXT_BYTES),
            preflight_results: collected.preflight_results,
            rollback_plan: scrub_text_bounded(input.rollback_plan, MAX_DOSSIER_TEXT_BYTES),
            evidence_hash: String::new(),
        };
        digest::seal_assembled(&mut dossier);
        dossier
    }

    /// Scrub all fields in a single deterministic pass and compute the canonical BLAKE3
    /// hex digest of the scrubbed dossier JSON (with `evidence_hash` excluded).
    pub fn scrub_and_seal(&mut self) {
        digest::scrub_and_seal(self);
    }

    /// Compute the canonical BLAKE3 hex digest over the dossier JSON with `evidence_hash` empty.
    pub fn compute_evidence_hash(&self) -> String {
        digest::compute_evidence_hash(self)
    }

    /// Verify that `self.evidence_hash` matches the canonical BLAKE3 digest of this dossier.
    pub fn verify_evidence_hash(&self) -> bool {
        digest::verify_evidence_hash(self)
    }

    /// Return a scrubbed `serde_json::Value` representation safe for outbound Decision AI prompts.
    pub fn to_scrubbed_json(&self) -> serde_json::Value {
        digest::to_scrubbed_json(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        playbooks::{BoxFuture, EvidenceItem, PlaybookKind},
        policy::Tier0Tool,
    };
    use contracts::events::EventSeverity;
    use serde_json::json;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::sync::Barrier;

    struct ProbeBackend {
        barrier: Option<Arc<Barrier>>,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        reverse_delays: bool,
    }

    impl ProbeBackend {
        fn sync() -> Self {
            Self {
                barrier: None,
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                reverse_delays: false,
            }
        }
        fn concurrent(reverse_delays: bool) -> Self {
            Self {
                barrier: Some(Arc::new(Barrier::new(4))),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                reverse_delays,
            }
        }
    }

    impl ClusterBackend for ProbeBackend {
        fn execute_tier0<'a>(
            &'a self,
            tool: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async move {
                if let Some(bar) = &self.barrier {
                    let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_in_flight.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::timeout(Duration::from_secs(2), bar.wait())
                        .await
                        .expect("concurrent join");
                    if self.reverse_delays {
                        let ms = match tool {
                            Tier0Tool::GetClusterHealth => 30,
                            Tier0Tool::GetNodeMetrics { .. } => 20,
                            Tier0Tool::GetScrubStatus { .. } => 10,
                            _ => 0,
                        };
                        if ms > 0 {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                        }
                    }
                    self.in_flight.fetch_sub(1, Ordering::SeqCst);
                }
                match tool {
                    Tier0Tool::GetClusterHealth => Ok(json!({
                        "cluster_id": "prod-kr", "term": 7, "revision": 42, "quorum_size": 3,
                        "agents_count": 3, "replica_groups_count": 2, "sub_quorum_groups": 1,
                        "secret_leak": "Bearer topsecret-health-token"
                    })),
                    Tier0Tool::GetNodeMetrics { .. } => Ok(
                        json!({"nodes": [{"node_id": "node-03", "state": "degraded", "lag_orders": 19, "api_key": "sk-or-v1-leaked9999999999"}]}),
                    ),
                    Tier0Tool::GetScrubStatus { .. } => {
                        Ok(json!({"scrub": [{"node_id": "node-03", "scrub_lag_pct": 12}]}))
                    }
                    Tier0Tool::ListLogMetadata { .. } => Ok(
                        json!({"events": [{"time_ms": 1_700_000_000_100u64, "severity": "critical", "type": "io.gamja.quorum.degraded", "subject": "rg-99", "summary": "email=ops@example.com token=supersecret123"}]}),
                    ),
                    Tier0Tool::ExplainPlacement { .. } => Ok(json!({})),
                }
            })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a crate::policy::Tier1Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(json!({})) })
        }
    }

    async fn assemble_sample(backend: &dyn ClusterBackend) -> Tier2EvidenceDossier {
        let alert = AlertEvent {
            event_id: "evt-1".into(),
            cluster: "prod-kr".into(),
            zone: "az-a".into(),
            subject: "rg-99".into(),
            event_type: "io.gamja.quorum.degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1_700_000_000_000,
            summary: "sub-quorum Authorization: Bearer alert-secret-token-xyz".into(),
            details: json!({"sub_quorum_groups": 1, "group_id": "rg-99"}),
        };
        let action = Tier2Action::ForceFailover {
            group_id: "rg-99".into(),
            target_replica_id: "rep-2".into(),
            reason: "sub-quorum".into(),
        };
        let features = ClusterFeatureVector {
            sub_quorum_groups: 1,
            degraded_nodes: 1,
            p99_latency_ms: 210,
            max_disk_pressure_pct: 74,
            max_mem_pressure_pct: 52,
            subject: "rg-99".into(),
            severity: EventSeverity::Critical,
            kind: "io.gamja.quorum.degraded".into(),
            ..Default::default()
        };
        let evidence = EvidenceBundle {
            playbook: PlaybookKind::QuorumDegraded,
            features: Default::default(),
            items: vec![EvidenceItem {
                tool: "explain_placement".into(),
                dossier: None,
                summary: "dsn=https://admin:hunter2@db.internal/gamja".into(),
            }],
            truncated: false,
            zero_data_payload_reads: true,
        };
        let guard = MaintenanceConflictGuard::new();
        Tier2EvidenceDossier::assemble(AssembleInput {
            alert: &alert,
            action: &action,
            blast_radius: &action.blast_radius(),
            rollback_plan: &action.rollback_hint(),
            features: &features,
            evidence: Some(&evidence),
            maintenance: &guard,
            backend,
        })
        .await
    }

    #[tokio::test]
    async fn dossier_scrubs_runs_tier0_in_parallel_and_seals_idempotently() {
        let mut d = assemble_sample(&ProbeBackend::sync()).await;
        assert!(d.verify_evidence_hash() && d.evidence_hash.len() == 64);
        assert_eq!(
            (
                d.cluster_summary.term,
                d.cluster_summary.revision,
                d.cluster_summary.quorum_size
            ),
            (7, 42, 3)
        );
        assert_eq!(
            (d.target_metrics.repl_lag, d.target_metrics.scrub_pct),
            (19, 12)
        );
        let ser = serde_json::to_string(&d).unwrap();
        for s in [
            "alert-secret-token-xyz",
            "topsecret-health-token",
            "sk-or-v1-leaked9999999999",
            "ops@example.com",
            "supersecret123",
            "admin:hunter2",
        ] {
            assert!(!ser.contains(s), "leaked: {s}");
        }

        for rev in [false, true] {
            let probe = ProbeBackend::concurrent(rev);
            let got = assemble_sample(&probe).await;
            assert_eq!(probe.max_in_flight.load(Ordering::SeqCst), 4);
            assert_eq!(got, d);
        }
        let prefixes = [
            "explain_placement:",
            "get_cluster_health:",
            "get_node_metrics:",
            "get_scrub_status:",
            "list_log_metadata:",
        ];
        assert_eq!(d.preflight_results.len(), 5);
        for (res, pfx) in d.preflight_results.iter().zip(prefixes) {
            assert!(res.starts_with(pfx));
        }

        let snap = d.clone();
        d.scrub_and_seal();
        assert!(d.verify_evidence_hash() && d == snap);
        d.blast_radius = "token=manual-leak".into();
        d.evidence_hash = "stale".into();
        d.scrub_and_seal();
        assert!(d.verify_evidence_hash() && !d.blast_radius.contains("manual-leak"));
        let h = d.evidence_hash.clone();
        d.scrub_and_seal();
        assert_eq!(d.evidence_hash, h);
    }

    #[tokio::test]
    async fn dossier_and_maintenance_round_trip_and_reject_missing_or_null_lists() {
        let empty_maintenance = MaintenanceStatus::default();
        let populated_maintenance = MaintenanceStatus {
            in_flight: vec!["drain:node-03".into()],
            conflict_detected: true,
            conflict_detail: Some("window active".into()),
        };
        for status in [empty_maintenance.clone(), populated_maintenance] {
            let encoded = serde_json::to_value(&status).unwrap();
            let decoded: MaintenanceStatus = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, status);
        }
        let status_json = serde_json::to_value(&empty_maintenance).unwrap();
        assert!(status_json.get("conflict_detail").is_none());
        let mut omitted = status_json.clone();
        assert!(
            omitted
                .as_object_mut()
                .unwrap()
                .remove("in_flight")
                .is_some()
        );
        assert!(serde_json::from_value::<MaintenanceStatus>(omitted).is_err());
        let mut null_in_flight = status_json;
        null_in_flight["in_flight"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<MaintenanceStatus>(null_in_flight).is_err());

        let populated_dossier = assemble_sample(&ProbeBackend::sync()).await;
        let mut empty_dossier = populated_dossier.clone();
        empty_dossier.recent_events.clear();
        empty_dossier.preflight_results.clear();
        empty_dossier.maintenance = MaintenanceStatus::default();
        empty_dossier.scrub_and_seal();
        for dossier in [empty_dossier.clone(), populated_dossier] {
            let encoded = serde_json::to_value(&dossier).unwrap();
            let decoded: Tier2EvidenceDossier = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, dossier);
        }

        let dossier_json = serde_json::to_value(&empty_dossier).unwrap();
        for required in ["recent_events", "preflight_results"] {
            let mut omitted = dossier_json.clone();
            assert!(omitted.as_object_mut().unwrap().remove(required).is_some());
            assert!(
                serde_json::from_value::<Tier2EvidenceDossier>(omitted).is_err(),
                "omitted {required} must fail decode"
            );

            let mut null_field = dossier_json.clone();
            null_field[required] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<Tier2EvidenceDossier>(null_field).is_err(),
                "null {required} must fail decode"
            );
        }
    }
}
