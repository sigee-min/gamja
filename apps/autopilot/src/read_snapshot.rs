//! Wait-free `ArcSwap` read snapshot for `/v1/autopilot/status` and `/v1/autopilot/prescriptions`.

use crate::dto::{AutopilotStatusReply, PrescriptionsReply};
use autopilot::{ApprovalCardStatus, AuditEntry, AutopilotEngine, HourlyCircuitBreaker, now_ms};
use std::sync::Arc;

/// Maximum number of most-recent audit entries included in `/v1/autopilot/status` snapshots.
pub const MAX_STATUS_AUDIT_ENTRIES: usize = 64;

/// Immutable point-in-time read projection of [`AutopilotEngine`] published via `ArcSwap`
/// after every short state mutation.
///
/// Serves `/status` and `/prescriptions` in wait-free O(1) without acquiring the engine mutex,
/// even while external LLM HTTP requests are in flight.
#[derive(Clone, Debug)]
pub(crate) struct AutopilotReadSnapshot {
    status: AutopilotStatusReply,
    circuit_breaker: HourlyCircuitBreaker,
    audit_head_seq: Option<u64>,
}

impl AutopilotReadSnapshot {
    pub(crate) fn from_engine(engine: &AutopilotEngine) -> Self {
        let cfg = engine.config();
        let llm_enabled = engine.is_llm_enabled();
        let mut incidents = engine.coalescer().active_incidents();
        incidents.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
        let cards = engine.approval_cards();
        let pending_count = cards
            .iter()
            .filter(|c| c.status == ApprovalCardStatus::Pending)
            .count();
        let prescriptions: Arc<[_]> = engine.prescriptions().iter().rev().cloned().collect();
        let prescriptions_count = prescriptions.len();
        let audit = engine.audit_log();
        let audit_summary = audit.summary();
        let audit_entries: Arc<[AuditEntry]> = audit.recent_tail(MAX_STATUS_AUDIT_ENTRIES).into();
        let audit_head_seq = audit_summary.head_seq;
        let audit_head_hash = audit_summary.head_hash.clone();
        let chain_valid = audit_summary.verified;
        let circuit_breaker = engine.circuit_breaker().clone();

        let status = AutopilotStatusReply {
            outbox_block: engine.outbox_event().and_then(|event| {
                let autopilot::engine::outbox::Outcome::InFlight(effects) = &event.outcome else {
                    return None;
                };
                Some(crate::dto::OutboxBlock {
                    reason: "outcome_unknown: authoritative receipts required",
                    effect_ids: effects.iter().map(|effect| effect.id.clone()).collect(),
                })
            }),
            configured: true,
            enabled: true,
            native_decision_enabled: true,
            llm_enabled,
            mode: if llm_enabled {
                "assisted"
            } else {
                "native_only"
            },
            tier2_approval_mode: engine.tier2_approval_mode(),
            circuit_breaker: circuit_breaker.status(now_ms()),
            provider: cfg.provider,
            fast_model: cfg.fast_model.clone(),
            deep_model: cfg.deep_model.clone(),
            coalesce_window_secs: cfg.coalesce_window_secs,
            incidents: incidents.into(),
            cards: cards.into(),
            prescriptions,
            prescriptions_count,
            pending_count,
            audit_entries,
            audit_summary,
            audit_head_hash,
            chain_valid,
        };

        Self {
            status,
            circuit_breaker,
            audit_head_seq,
        }
    }

    pub(crate) fn status_reply(&self) -> AutopilotStatusReply {
        let mut reply = self.status.clone();
        reply.circuit_breaker = self.circuit_breaker.status(now_ms());
        reply
    }

    pub(crate) fn prescriptions_reply(&self) -> PrescriptionsReply {
        PrescriptionsReply {
            prescriptions: self.status.prescriptions.clone(),
            total: self.status.prescriptions_count,
        }
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.status.pending_count
    }

    pub(crate) fn chain_valid(&self) -> bool {
        self.status.chain_valid
    }

    pub(crate) fn audit_head_seq(&self) -> Option<u64> {
        self.audit_head_seq
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autopilot::{
        AlertEvent, AutopilotConfig, BoxFuture, ClusterBackend, DEFAULT_MAX_AUDIT_ENTRIES,
        ExecutionContext, Tier0Tool, Tier1Action, Tier2Action,
    };
    use contracts::events::EventSeverity;

    struct NoopBackend;
    impl ClusterBackend for NoopBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({ "ok": true })) })
        }
    }

    #[tokio::test]
    async fn snapshot_publishes_bounded_arc_tail_and_o1_summary_across_eviction() {
        let mut engine =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        assert_eq!(engine.audit_log().max_entries(), DEFAULT_MAX_AUDIT_ENTRIES);
        engine.set_audit_max_entries(128);

        for i in 1..=200u64 {
            let _ = engine
                .decide_now(AlertEvent {
                    event_id: format!("ev-snap-{i}"),
                    cluster: "prod".into(),
                    zone: "az-a".into(),
                    subject: format!("node-{i:03}"),
                    event_type: "io.gamja.cluster.node_degraded".into(),
                    severity: EventSeverity::Critical,
                    timestamp_ms: 1_700_000_000_000 + i * 10,
                    summary: "node degraded".into(),
                    details: serde_json::json!({ "offline_nodes": 1 }),
                })
                .await
                .unwrap();
        }

        let snap = AutopilotReadSnapshot::from_engine(&engine);
        let reply1 = snap.status_reply();
        let reply2 = snap.status_reply();

        // Zero-copy Arc sharing across status replies and strict tail bound.
        assert!(Arc::ptr_eq(&reply1.audit_entries, &reply2.audit_entries));
        assert_eq!(reply1.audit_entries.len(), MAX_STATUS_AUDIT_ENTRIES);
        assert_eq!(reply1.audit_summary.retained_entries, 128);
        assert!(reply1.audit_summary.evicted_count >= 72);
        assert_eq!(
            reply1.audit_summary.total_entries,
            reply1.audit_summary.evicted_count + reply1.audit_summary.retained_entries as u64
        );
        assert!(reply1.audit_summary.verified);
        assert!(reply1.chain_valid);
        assert_eq!(reply1.audit_head_hash, reply1.audit_summary.head_hash);
        assert_eq!(
            reply1.audit_entries.last().map(|e| e.seq),
            reply1.audit_summary.head_seq
        );
    }

    #[tokio::test]
    async fn repeated_snapshot_publication_keeps_storage_bounded_and_work_linear() {
        let mut engine =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        let retained_cap = 256usize;
        engine.set_audit_max_entries(retained_cap);

        let publications = 400u64;
        let (hashes_start, clones_start) = autopilot::audit::audit_work_counters();
        let mut cumulative_snap_hashes = 0u64;
        let mut cumulative_snap_clones = 0u64;

        for i in 1..=publications {
            let _ = engine
                .handle_ticket(AlertEvent {
                    event_id: format!("ev-scale-{i}"),
                    cluster: "prod".into(),
                    zone: "az-a".into(),
                    subject: format!("node-{i:04}"),
                    event_type: "io.gamja.cluster.node_degraded".into(),
                    severity: EventSeverity::Critical,
                    timestamp_ms: 1_700_000_000_000 + i * 10,
                    summary: "node degraded".into(),
                    details: serde_json::json!({ "offline_nodes": 1 }),
                })
                .await
                .unwrap();

            let (h_before, c_before) = autopilot::audit::audit_work_counters();
            let snap = AutopilotReadSnapshot::from_engine(&engine);
            let (h_after_snap, c_after_snap) = autopilot::audit::audit_work_counters();
            let reply1 = snap.status_reply();
            let reply2 = snap.status_reply();
            let (h_after_reply, c_after_reply) = autopilot::audit::audit_work_counters();

            // Check every retained record against its engine allocation as the
            // window grows. Incident and prescription order is newest first.
            let active = engine.coalescer().active_incidents();
            assert_eq!(reply1.incidents.len(), i as usize);
            assert_eq!(reply1.cards.len(), i as usize);
            assert_eq!(reply1.prescriptions.len(), i as usize);
            assert!(
                reply1
                    .incidents
                    .iter()
                    .zip(active.iter().rev())
                    .all(|(x, y)| Arc::ptr_eq(x, y))
            );
            assert!(
                reply1
                    .cards
                    .iter()
                    .zip(engine.approval_cards())
                    .all(|(x, y)| Arc::ptr_eq(x, y))
            );
            assert!(
                reply1
                    .prescriptions
                    .iter()
                    .zip(engine.prescriptions().iter().rev())
                    .all(|(x, y)| Arc::ptr_eq(x, y))
            );

            // Snapshot publication must never rehash the retained audit window.
            assert_eq!(h_after_snap - h_before, 0);
            assert_eq!(h_after_reply - h_after_snap, 0);
            // Status replies share Arc<[AuditEntry]> with zero additional tail clones.
            assert!(Arc::ptr_eq(&reply1.audit_entries, &reply2.audit_entries));
            assert_eq!(c_after_reply - c_after_snap, 0);

            let snap_clones = c_after_snap - c_before;
            assert_eq!(snap_clones, reply1.audit_entries.len() as u64);
            assert!(reply1.audit_entries.len() <= MAX_STATUS_AUDIT_ENTRIES);
            assert!(reply1.audit_summary.retained_entries <= retained_cap);
            assert!(reply1.chain_valid);
            assert!(reply1.audit_summary.verified);

            cumulative_snap_hashes += h_after_snap - h_before;
            cumulative_snap_clones += snap_clones;
        }

        let (hashes_end, clones_end) = autopilot::audit::audit_work_counters();
        let final_summary = engine.audit_log().summary();
        assert_eq!(final_summary.retained_entries, retained_cap);
        assert!(final_summary.evicted_count > 0);
        // Cumulative hashing is strictly 1 hash per appended audit entry (linear, O(N)).
        assert_eq!(cumulative_snap_hashes, 0);
        assert_eq!(hashes_end - hashes_start, final_summary.total_entries);
        // Cumulative tail cloning is strictly bounded by publications * MAX_STATUS_AUDIT_ENTRIES.
        assert_eq!(clones_end - clones_start, cumulative_snap_clones);
        assert!(cumulative_snap_clones <= publications * MAX_STATUS_AUDIT_ENTRIES as u64);
        assert!(engine.audit_log().verify_chain().is_ok());
    }

    #[tokio::test]
    async fn duplicate_shares_unchanged_records_with_concurrent_readers() {
        let mut engine =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        let alert = |node: &str, ts| AlertEvent {
            event_id: format!("ev-{ts}"),
            cluster: "prod".into(),
            zone: "az".into(),
            subject: node.into(),
            event_type: "io.gamja.cluster.node_degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: ts,
            summary: "degraded".into(),
            details: serde_json::json!({"offline_nodes":1}),
        };
        engine.handle_ticket(alert("first", 100)).await.unwrap();
        engine.handle_ticket(alert("second", 101)).await.unwrap();
        let old = Arc::new(AutopilotReadSnapshot::from_engine(&engine));
        let read = old.clone();
        let reader = tokio::task::spawn_blocking(move || read.status_reply());
        engine.handle_ticket(alert("first", 102)).await.unwrap();
        let new = AutopilotReadSnapshot::from_engine(&engine);
        let before = reader.await.unwrap();
        let after = new.status_reply();
        assert_eq!(before.incidents[1].alert_count, 1);
        assert_eq!(after.incidents[0].alert_count, 2);
        assert!(Arc::ptr_eq(&before.incidents[0], &after.incidents[1]));
        assert_eq!(after.cards.len(), 2);
        assert_eq!(after.prescriptions.len(), 2);
        for i in 0..2 {
            assert!(Arc::ptr_eq(&before.cards[i], &after.cards[i]));
            assert!(Arc::ptr_eq(
                &before.prescriptions[i],
                &after.prescriptions[i]
            ));
        }
        assert!(Arc::ptr_eq(
            &after.prescriptions,
            &new.prescriptions_reply().prescriptions
        ));
        assert!(Arc::ptr_eq(&after.cards, &new.status_reply().cards));
        assert!(Arc::ptr_eq(&after.incidents, &new.status_reply().incidents));
        engine
            .reject_card(&after.cards[0].card_id, "operator", "test", 103)
            .unwrap();
        let updated = AutopilotReadSnapshot::from_engine(&engine).status_reply();
        assert_eq!(after.cards[0].status, ApprovalCardStatus::Pending);
        assert_eq!(updated.cards[0].status, ApprovalCardStatus::Rejected);
        assert!(Arc::ptr_eq(&after.cards[1], &updated.cards[1]));
        assert!(Arc::ptr_eq(
            &after.prescriptions[0],
            &updated.prescriptions[0]
        ));
        assert!(!Arc::ptr_eq(
            &after.prescriptions[1],
            &updated.prescriptions[1]
        ));
        let json = serde_json::to_value(after).unwrap();
        assert_eq!(json["incidents"][0]["subject"], "first");
    }
}
