use super::*;
use autopilot::{
    AlertEvent, AssembleInput, BoxFuture, ClusterBackend, ClusterFeatureVector, ExecutionContext,
    MaintenanceConflictGuard, PlaybookKind, TargetMetrics, Tier1Action, Tier2Action,
    Tier2EvidenceDossier, collect_preflight_evidence,
};
use contracts::{
    events::{CloudEvent, EventSeverity, MAX_EVENT_FIELD_BYTES},
    replication::{ReconcileReport, ReplicationStatus},
};
use serde_json::{Value, json};

fn logs(node: Option<&str>, limit: Option<usize>, payload: &Value) -> Value {
    list_log_metadata(
        |cap| {
            assert!((1..=64).contains(&cap));
            Ok((1..=cap as u64)
                .map(|seq| OutboxEventRecord {
                    seq,
                    created_at_ms: seq,
                    event: CloudEvent::new(
                        format!("evt-{seq}"),
                        "controller",
                        "disk.slow",
                        seq,
                        "node-1",
                        EventSeverity::Critical,
                        payload.clone(),
                    ),
                })
                .collect())
        },
        node,
        limit,
    )
    .unwrap()
}

#[test]
fn full_batch_only_projects_bounded_metadata() {
    let large = json!({"nested":[{"private":"x".repeat(60000)}]});
    let batch = logs(None, Some(64), &large);
    assert_eq!(batch["events"].as_array().unwrap().len(), 64);
    assert_eq!(batch["events"][0]["summary"], "disk.slow");
    assert!(
        batch == logs(None, Some(64), &json!({})),
        "nested data changed metadata"
    );
    let explicit = logs(
        None,
        Some(64),
        &json!({"summary":"감".repeat(1000),"nested":large}),
    );
    assert_eq!(explicit["events"].as_array().unwrap().len(), 64);
    for row in explicit["events"].as_array().unwrap() {
        assert_eq!(row["summary"], "감".repeat(MAX_EVENT_FIELD_BYTES / 3));
    }
    assert_eq!(
        logs(None, Some(1), &json!({"summary":"slow"}))["events"][0]["summary"],
        "slow"
    );
}

#[test]
fn log_limits_and_unknown_subjects_are_respected() {
    for (limit, count) in [
        (Some(1), 1),
        (Some(12), 12),
        (Some(0), 0),
        (None, 16),
        (Some(100), 64),
    ] {
        assert_eq!(
            logs(Some("node-1"), limit, &Value::Null)["events"]
                .as_array()
                .unwrap()
                .len(),
            count
        );
    }
    assert_eq!(logs(Some("node"), None, &Value::Null)["events"], json!([]));
    assert_eq!(
        logs(Some("unknown"), None, &Value::Null)["events"],
        json!([])
    );
}

struct Fixture(Vec<AgentRecord>);

impl Fixture {
    fn new(healthy: u64, degraded: u64) -> Self {
        let (mut snap, group) = crate::backend::ops::tests::sample_snapshot(vec![]);
        for (index, agent) in snap.agents.iter_mut().enumerate() {
            agent.last_status.as_mut().unwrap().replication = Some(ReplicationStatus {
                role: agent.role,
                group,
                replica: agent.replica_id,
                term: snap.term,
                committed_order: if index == 0 { 3 } else { 999 },
                applied_order: 0,
                fenced: false,
                peers: vec![],
                local_shards: 0,
                local_shard_bytes: 0,
                stripe_manifests: 0,
                last_reconcile: Some(ReconcileReport {
                    stripes_healthy: healthy,
                    stripes_degraded: degraded,
                    ..Default::default()
                }),
                auto_seal: Default::default(),
                orphan_gc: Default::default(),
            });
        }
        Self(snap.agents)
    }

    async fn metrics(&self, target: &str) -> TargetMetrics {
        let evidence =
            collect_preflight_evidence(PlaybookKind::ScrubChecksumMismatch, target, self).await;
        let alert = AlertEvent {
            event_id: "evt".into(),
            cluster: "cluster".into(),
            zone: "zone".into(),
            subject: target.into(),
            event_type: "disk.slow".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1,
            summary: String::new(),
            details: json!({}),
        };
        Tier2EvidenceDossier::assemble(AssembleInput {
            alert: &alert,
            action: &Tier2Action::ForceFailover {
                group_id: target.into(),
                target_replica_id: "replica".into(),
                reason: "test".into(),
            },
            blast_radius: "",
            rollback_plan: "",
            features: &ClusterFeatureVector::default(),
            evidence: Some(&evidence),
            maintenance: &MaintenanceConflictGuard::new(),
            backend: self,
        })
        .await
        .target_metrics
    }
}

impl ClusterBackend for Fixture {
    fn execute_tier0<'a>(&'a self, tool: &'a Tier0Tool) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            Ok(match tool {
                Tier0Tool::GetNodeMetrics { node_id } => node_metrics(&self.0, node_id.as_deref()),
                Tier0Tool::GetScrubStatus { target } => scrub_status(&self.0, target.as_deref()),
                _ => json!({}),
            })
        })
    }
    fn execute_tier1<'a>(
        &'a self,
        _: &'a Tier1Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        panic!("read only")
    }
    fn execute_tier2_approved<'a>(
        &'a self,
        _: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        panic!("read only")
    }
}

#[tokio::test]
async fn unknown_scope_cannot_inherit_unrelated_lag() {
    let fixture = Fixture::new(3, 1);
    assert_eq!(fixture.metrics("node-1").await.repl_lag, 3);
    assert_eq!(fixture.metrics("unknown").await.repl_lag, 0);
    assert_eq!(
        node_metrics(&fixture.0, Some("unknown"))["nodes"],
        json!([])
    );
    assert_eq!(
        scrub_status(&fixture.0, Some("unknown"))["scrub"],
        json!([])
    );
    assert_eq!(
        node_metrics(&fixture.0, None)["nodes"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        scrub_status(&fixture.0, None)["scrub"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn dossier_matches_count_only_features_without_alert_hints() {
    for (healthy, degraded, expected) in [(3, 1, 25), (5, 0, 0), (0, 0, 0), (u64::MAX, 1, 1)] {
        let fixture = Fixture::new(healthy, degraded);
        let mut features = ClusterFeatureVector::default();
        features.merge_json(
            &json!({"scrub":[{"stripes_healthy":healthy,"stripes_degraded":degraded}]}),
        );
        assert_eq!(features.scrub_lag_pct, expected);
        assert_eq!(
            fixture.metrics("node-1").await.scrub_pct,
            features.scrub_lag_pct
        );
    }
}
