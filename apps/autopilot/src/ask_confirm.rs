//! Conversational Tier-2 confirmation/rejection parsing, 60s window, and `AskResponse` DTOs.

use crate::service::AutopilotService;
use autopilot::{
    ApprovalCardStatus, AutopilotEngine, DecisionPrescription, HumanApprovalCard, ScrubReport,
    Tier2Action, now_ms,
};
use model::{Error, Result};
use serde::Serialize;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

pub(crate) const CONVERSATIONAL_CONFIRM_WINDOW_MS: u64 = 60_000;

/// Parsed conversational operator confirmation or rejection directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ConversationalDirective {
    Confirm { target_id: String },
    Reject { target_id: String, reason: String },
}

/// Canonical JSON response returned by `POST /v1/autopilot/ask`.
#[derive(Clone, Debug, Serialize)]
pub struct AskResponse {
    pub configured: bool,
    pub native_decision_enabled: bool,
    pub llm_enabled: bool,
    pub mode: &'static str,
    pub answer: String,
    pub model_used: Option<String>,
    pub escalated_to_deep: bool,
    pub steps_taken: usize,
    pub step_cap_reached: bool,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub rejected_forbidden_tools: Vec<String>,
    pub scrub_report: ScrubReport,
    pub suggested_prompts: Vec<String>,
    pub prescriptions_referenced: Vec<String>,
    pub audit_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card: Option<HumanApprovalCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_result: Option<serde_json::Value>,
}

pub(crate) fn parse_conversational_directive(question: &str) -> Option<ConversationalDirective> {
    let mut parts = question.split_whitespace();
    let verb = parts.next()?;
    let target = parts.next()?.trim();
    if target.is_empty() || target.len() > 128 {
        return None;
    }
    let rest: Vec<&str> = parts.collect();
    if verb.eq_ignore_ascii_case("confirm") || verb == "승인" {
        if rest.is_empty() {
            return Some(ConversationalDirective::Confirm {
                target_id: target.to_owned(),
            });
        }
        return None;
    }
    if verb.eq_ignore_ascii_case("reject") || verb == "거절" {
        let reason = if rest.is_empty() {
            "rejected via conversational pilot".to_owned()
        } else {
            rest.join(" ")
        };
        return Some(ConversationalDirective::Reject {
            target_id: target.to_owned(),
            reason,
        });
    }
    None
}

pub(crate) fn find_matching_pending_card<'a>(
    cards: &'a [Arc<HumanApprovalCard>],
    target_id: &str,
) -> Option<&'a HumanApprovalCard> {
    if let Some(exact) = cards
        .iter()
        .rev()
        .find(|c| c.status == ApprovalCardStatus::Pending && c.card_id == target_id)
    {
        return Some(exact);
    }
    cards.iter().rev().map(Arc::as_ref).find(|c| {
        c.status == ApprovalCardStatus::Pending && tier2_target_matches(&c.action, target_id)
    })
}

pub(crate) fn tier2_target_matches(action: &Tier2Action, target_id: &str) -> bool {
    action.matches_target(target_id)
}

pub(crate) fn build_suggested_prompts(
    pending_cards: &[&HumanApprovalCard],
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    llm_enabled: bool,
) -> Vec<String> {
    let mut prompts = Vec::new();
    for card in pending_cards.iter().take(2) {
        prompts.push(format!("confirm {}", card.card_id));
        prompts.push(format!("reject {}", card.card_id));
    }
    for rx in prescriptions.iter().rev().take(2) {
        prompts.push(format!("Explain {}", rx.prescription_id));
    }
    if prompts.is_empty() {
        if llm_enabled {
            prompts.push("Check cluster health and quorum status".to_owned());
            prompts.push("Summarize recent maintenance and scrub activity".to_owned());
        } else {
            prompts.push("Check pending Tier 2 approval cards".to_owned());
            prompts.push("Verify cluster telemetry and scrub status".to_owned());
        }
    }
    prompts
}

pub(crate) fn collect_referenced_prescriptions(
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    question: &str,
    answer: &str,
) -> Vec<String> {
    let mut mentions: HashSet<_> = [question, answer]
        .into_iter()
        .flat_map(|text| text.split(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_')))
        .filter(|token| token.starts_with("rx-"))
        .collect();
    let mut ids = Vec::new();
    // Keep the eight most recent context rows after explicit references.
    let mut recent = Vec::new();
    let mut seen_recent = HashSet::new();
    for (index, rx) in prescriptions.iter().rev().enumerate() {
        let id = rx.prescription_id.as_str();
        let first_recent = index < 8 && seen_recent.insert(id);
        if mentions.remove(id) {
            ids.push(id.to_owned());
        } else if first_recent {
            recent.push(id.to_owned());
        }
    }
    ids.extend(recent);
    ids
}

fn card_prescriptions(
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    card_id: &str,
) -> Vec<String> {
    prescriptions
        .iter()
        .rev()
        .filter(|rx| rx.approval_card_id.as_deref() == Some(card_id))
        .map(|rx| rx.prescription_id.clone())
        .collect()
}

pub(crate) async fn execute_conversational_directive(
    service: &AutopilotService,
    directive: ConversationalDirective,
    actor: Option<&str>,
) -> Result<serde_json::Value> {
    let mut engine = service.engine_lock().await;
    engine.require_leader()?;
    service.record_ask_metric();
    let actor_name = actor
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or("autopilot-operator");
    let now_ms = now_ms();

    let target_id = match &directive {
        ConversationalDirective::Confirm { target_id }
        | ConversationalDirective::Reject { target_id, .. } => target_id.clone(),
    };
    let Some(card) = find_matching_pending_card(engine.approval_cards(), &target_id).cloned()
    else {
        return directive_not_found_response(&engine, &target_id);
    };

    match directive {
        ConversationalDirective::Confirm { .. } => {
            execute_confirm_directive(service, &mut engine, &card, actor_name, now_ms).await
        }
        ConversationalDirective::Reject { reason, .. } => {
            execute_reject_directive(service, &mut engine, &card, actor_name, &reason, now_ms)
        }
    }
}

async fn execute_confirm_directive(
    service: &AutopilotService,
    engine: &mut AutopilotEngine,
    card: &HumanApprovalCard,
    actor_name: &str,
    now_ms: u64,
) -> Result<serde_json::Value> {
    if !service.is_card_window_valid(card, now_ms) {
        let expired_card = engine.reject_card(
            &card.card_id,
            actor_name,
            "60s confirmation window expired",
            now_ms,
        )?;
        service.sync_after_card_decision(engine);
        let audit_seq = engine.audit_log().head_seq();
        return build_directive_response(
            engine,
            format!(
                "Confirmation window (60s) expired for '{}' ({}). Card closed and audited (#{}).",
                card.card_id,
                card.action_name,
                audit_seq.unwrap_or(0)
            ),
            "expired",
            Some(expired_card),
            None,
            audit_seq,
        );
    }
    let exec = match engine.approve_card(&card.card_id, actor_name, now_ms).await {
        Ok(exec) => exec,
        Err(err) => {
            if !matches!(err, autopilot::AutopilotError::Unavailable(_)) {
                service.sync_after_card_decision(engine);
            }
            return Err(err.into());
        }
    };
    service.sync_after_card_decision(engine);
    let local_seq = engine.audit_log().head_seq();
    let ctrl_seq = exec
        .execution_result
        .get("audit_seq")
        .and_then(|v| v.as_u64());
    let audit_seq = ctrl_seq.or(local_seq);
    build_directive_response(
        engine,
        format!(
            "Approved and executed Tier 2 action '{}' for '{}' (audit #{}).",
            exec.card.action_name,
            exec.card.card_id,
            audit_seq.unwrap_or(0)
        ),
        "approved",
        Some(exec.card),
        Some(exec.execution_result),
        audit_seq,
    )
}

fn execute_reject_directive(
    service: &AutopilotService,
    engine: &mut AutopilotEngine,
    card: &HumanApprovalCard,
    actor_name: &str,
    reason: &str,
    now_ms: u64,
) -> Result<serde_json::Value> {
    let rejected = engine.reject_card(&card.card_id, actor_name, reason, now_ms)?;
    service.sync_after_card_decision(engine);
    let audit_seq = engine.audit_log().head_seq();
    build_directive_response(
        engine,
        format!(
            "Rejected Tier 2 action '{}' for '{}' (audit #{}).",
            rejected.action_name,
            rejected.card_id,
            audit_seq.unwrap_or(0)
        ),
        "rejected",
        Some(rejected),
        None,
        audit_seq,
    )
}

fn directive_not_found_response(
    engine: &AutopilotEngine,
    target_id: &str,
) -> Result<serde_json::Value> {
    let llm_enabled = engine.is_llm_enabled();
    let pending = engine.pending_cards();
    let rx_list = engine.prescriptions();
    let resp = AskResponse {
        configured: true,
        native_decision_enabled: true,
        llm_enabled,
        mode: directive_mode(llm_enabled),
        answer: format!("No pending Tier 2 approval card matched '{target_id}'."),
        model_used: None,
        escalated_to_deep: false,
        steps_taken: 0,
        step_cap_reached: false,
        blocked_cards: Vec::new(),
        rejected_forbidden_tools: Vec::new(),
        scrub_report: Default::default(),
        suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
        prescriptions_referenced: collect_referenced_prescriptions(rx_list, target_id, ""),
        audit_seq: None,
        decision_status: Some("not_found"),
        card: None,
        execution_result: None,
    };
    serde_json::to_value(resp).map_err(Error::backend)
}

fn build_directive_response(
    engine: &AutopilotEngine,
    answer: String,
    decision_status: &'static str,
    card: Option<HumanApprovalCard>,
    execution_result: Option<serde_json::Value>,
    audit_seq: Option<u64>,
) -> Result<serde_json::Value> {
    let llm_enabled = engine.is_llm_enabled();
    let pending = engine.pending_cards();
    let rx_list = engine.prescriptions();
    let prescriptions_referenced = card
        .as_ref()
        .map(|c| card_prescriptions(rx_list, &c.card_id))
        .unwrap_or_default();
    let resp = AskResponse {
        configured: true,
        native_decision_enabled: true,
        llm_enabled,
        mode: directive_mode(llm_enabled),
        answer,
        model_used: None,
        escalated_to_deep: false,
        steps_taken: 0,
        step_cap_reached: false,
        blocked_cards: Vec::new(),
        rejected_forbidden_tools: Vec::new(),
        scrub_report: Default::default(),
        suggested_prompts: build_suggested_prompts(&pending, rx_list, llm_enabled),
        prescriptions_referenced,
        audit_seq,
        decision_status: Some(decision_status),
        card,
        execution_result,
    };
    serde_json::to_value(resp).map_err(Error::backend)
}

const fn directive_mode(llm_enabled: bool) -> &'static str {
    if llm_enabled {
        "assisted"
    } else {
        "native_only"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MockDisconnectedBackend;
    use autopilot::{
        AlertEvent, AutopilotConfig, AutopilotDurabilityPort, PersistedEngineState,
        PrescriptionStatus,
    };
    use contracts::events::EventSeverity;
    use std::sync::Arc;

    fn alert() -> AlertEvent {
        AlertEvent {
            event_id: "evt".into(),
            cluster: "c".into(),
            zone: "z".into(),
            subject: "node-01".into(),
            event_type: "io.gamja.cluster.node_degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: 1000,
            summary: "node degraded".into(),
            details: serde_json::json!({"offline_nodes": 1}),
        }
    }

    #[tokio::test]
    async fn full_history_reuses_slots_and_reads_across_wrap() {
        let mut engine = AutopilotEngine::new(
            AutopilotConfig::default(),
            Arc::new(MockDisconnectedBackend),
        )
        .unwrap();
        let mut event = alert();
        event.event_type = "test.advisory".into();
        event.details = serde_json::Value::Null;
        event.severity = EventSeverity::Info;
        for _ in 1..=512 {
            engine.decide_now(event.clone()).await.unwrap();
        }
        let history = engine.prescriptions();
        let slots: Vec<_> = history.iter().map(std::ptr::from_ref).collect();
        for seq in [513, 514] {
            engine.decide_now(event.clone()).await.unwrap();
            let history = engine.prescriptions();
            assert_eq!(history.capacity(), 512);
            assert_eq!(history.len(), 512);
            for (i, rx) in history.iter().enumerate() {
                let id = seq - 511 + i;
                assert_eq!(rx.prescription_id, format!("rx-{id:06}"));
                assert_eq!(std::ptr::from_ref(rx), slots[(id - 1) % 512]);
            }
            if seq == 513 {
                assert_eq!(
                    build_suggested_prompts(&[], history, false),
                    ["Explain rx-000513", "Explain rx-000512"]
                );
            }
        }
        let history = engine.prescriptions();
        assert_eq!(history.as_slices().1.len(), 2);
        let ids = collect_referenced_prescriptions(history, "rx-000003 rx-000002", "rx-000513");
        assert_eq!(
            ids,
            [
                "rx-000513",
                "rx-000003",
                "rx-000514",
                "rx-000512",
                "rx-000511",
                "rx-000510",
                "rx-000509",
                "rx-000508",
                "rx-000507"
            ]
        );
        let mut overlapping = history.clone();
        Arc::make_mut(&mut overlapping[1]).prescription_id = "rx-0000030".into();
        let ids = collect_referenced_prescriptions(
            &overlapping,
            "(rx-0000030), rx-0000030! prefix_rx-000005",
            "rx-000006. [rx-0000030] rx-000007-extra",
        );
        assert_eq!(&ids[..2], ["rx-000006", "rx-0000030"]);
        assert_eq!(ids.len(), 10);
        assert_eq!(ids[2], "rx-000514");
        let json = serde_json::to_vec(&engine.list_prescriptions()).unwrap();
        let saved: Vec<DecisionPrescription> = serde_json::from_slice(&json).unwrap();
        assert!(saved.iter().eq(history.iter().map(Arc::as_ref)));
        let answer = engine
            .ask_operator("status", "", 2000)
            .await
            .unwrap()
            .answer;
        let positions = (510..=514)
            .rev()
            .map(|id| answer.find(&format!("rx-{id:06}")).unwrap());
        assert!(positions.is_sorted());
        assert!(!answer.contains("rx-000509"));
    }

    #[test]
    fn cloud_event_scope_controls_coalescing_and_retires_untagged_ticket_payloads() {
        use crate::service::{DecideRequest, alert_from_cloud_event};
        use serde_json::json;
        let event = contracts::events::CloudEvent::new(
            "evt",
            "test",
            "test.alert",
            1000,
            "node-01",
            EventSeverity::Critical,
            json!({"cluster":"c","zone":"z"}),
        );
        let direct = alert_from_cloud_event(&event);
        assert_eq!((&*direct.cluster, &*direct.zone), ("c", "z"));

        let mut bare_event = event.clone();
        bare_event.data = json!({});
        let defaults = alert_from_cloud_event(&bare_event);
        assert_eq!(
            (&*defaults.cluster, &*defaults.zone),
            ("default", "default")
        );

        let mut coalescer = autopilot::IncidentCoalescer::new(60);
        coalescer.ingest(&direct);
        coalescer.ingest(&direct);
        coalescer.ingest(&defaults);
        assert_eq!(coalescer.active_incidents().len(), 2);

        // Canonical AlertEvent round-trips cleanly.
        let encoded = serde_json::to_value(&direct).unwrap();
        assert_eq!(
            serde_json::from_value::<AlertEvent>(encoded.clone()).unwrap(),
            direct
        );
        assert_eq!(
            serde_json::from_value::<DecideRequest>(json!({"alert": encoded}))
                .unwrap()
                .alert,
            Some(direct)
        );

        // Retired TicketIngestPayload variants (CloudEventDirect, CloudEventWrapper, Simplified) fail.
        for retired in [
            json!(event),
            json!({"event": event, "cluster": "c", "zone": "z"}),
            json!({
                "cluster": "c",
                "zone": "z",
                "subject": "node-01",
                "event_type": "test.alert",
                "severity": "critical",
                "summary": "simplified"
            }),
        ] {
            assert!(serde_json::from_value::<AlertEvent>(retired.clone()).is_err());
            assert!(serde_json::from_value::<DecideRequest>(json!({"alert": retired})).is_err());
        }
    }

    #[tokio::test]
    async fn confirmation_routes_share_one_maintenance_audit() {
        for active in [true, false] {
            let mut outcomes = Vec::new();
            for conversational in [false, true] {
                let svc = AutopilotService::new_in_memory_for_test(
                    AutopilotConfig::default(),
                    Arc::new(MockDisconnectedBackend),
                )
                .unwrap();
                let mut event = alert();
                event.timestamp_ms = now_ms();
                svc.ingest_alert(event).await.unwrap();
                let mut engine = svc.engine_lock().await;
                let id = engine.pending_cards()[0].card_id.clone();
                engine
                    .maintenance_guard_mut()
                    .register_marker(autopilot::MaintenanceMarker {
                        marker_id: "maintenance".into(),
                        kind: autopilot::MaintenanceKind::RollingUpgrade,
                        cluster: "c".into(),
                        zone: None,
                        subject: None,
                        started_at_ms: 0,
                        expires_at_ms: (!active).then_some(1),
                        reason: "test".into(),
                    });
                let before = engine.audit_log().entries().len();
                drop(engine);
                let result = if conversational {
                    svc.ask_with_actor(
                        crate::AskRequest {
                            request_id: None,
                            question: format!("confirm {id}"),
                            context: None,
                        },
                        Some("alice"),
                    )
                    .await
                } else {
                    svc.approve_card(&id, "alice").await
                };
                let error = result.unwrap_err().to_string();
                let engine = svc.engine_lock().await;
                assert_eq!(engine.pending_cards().len(), 1);
                let rows = engine.audit_log().entries();
                assert_eq!(rows.len(), before + usize::from(active));
                if active {
                    let row = rows.back().unwrap();
                    assert_eq!(row.status, "suppressed_maintenance");
                    outcomes.push((
                        error,
                        row.actor.clone(),
                        row.action.clone(),
                        row.detail.clone(),
                    ));
                } else {
                    assert!(
                        error.contains("controller endpoint not configured"),
                        "{error}"
                    );
                }
            }
            if active {
                assert_eq!(outcomes[0], outcomes[1]);
            }
        }
    }

    struct Snapshot(PersistedEngineState);

    impl AutopilotDurabilityPort for Snapshot {
        fn held_epoch(&self) -> Option<u64> {
            Some(1)
        }
        fn load_mode(&self) -> std::result::Result<Option<autopilot::Tier2ApprovalMode>, String> {
            Ok(None)
        }
        fn save_mode(&self, _: autopilot::Tier2ApprovalMode) -> std::result::Result<(), String> {
            Err("injected mode failure".into())
        }
        fn load_engine_state(
            &self,
        ) -> std::result::Result<Option<(u64, PersistedEngineState)>, String> {
            Ok(Some((1, self.0.clone())))
        }

        fn capture(&self, revision: u64) -> std::result::Result<autopilot::CommitFence, String> {
            Ok(autopilot::CommitFence {
                holder_id: "stub".into(),
                epoch: 1.try_into().unwrap(),
                expires_at_ms: u64::MAX,
                revision,
            })
        }
        fn commit(
            &self,
            fence: &autopilot::CommitFence,
            write: autopilot::StateWrite<'_>,
        ) -> std::result::Result<u64, String> {
            let autopilot::StateWrite::Snapshot(state) = write else {
                panic!()
            };
            assert_eq!(state.prescriptions.len(), 512);
            assert_eq!(
                state.prescriptions.first().unwrap().prescription_id,
                "rx-000004"
            );
            assert_eq!(
                state.prescriptions.last().unwrap().prescription_id,
                "rx-000901"
            );
            Ok(fence.revision + 1)
        }

        fn verify_replica_fence(&self) -> std::result::Result<u64, String> {
            Ok(1)
        }
    }

    #[tokio::test]
    async fn oversized_restore_preserves_high_water_and_card_updates_across_wrap() {
        let backend = Arc::new(MockDisconnectedBackend);
        let mut seed = AutopilotEngine::new(AutopilotConfig::default(), backend.clone()).unwrap();
        let template = seed.decide_now(alert()).await.unwrap().prescription;
        let card = template.approval_card_id.clone().unwrap();
        let prescriptions = (1..=514)
            .map(|i| {
                let mut rx = template.clone();
                rx.prescription_id = match i {
                    1 => "rx-000900".into(),
                    5 => "invalid".into(),
                    _ => format!("rx-{i:06}"),
                };
                // Link one retained record to the first card issued after reload.
                rx.approval_card_id = (i == 4).then(|| card.clone());
                rx
            })
            .collect();
        let snapshot = Snapshot(PersistedEngineState {
            prescriptions,
            ..Default::default()
        });
        let mut engine = AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            backend,
            Arc::new(snapshot),
        )
        .unwrap();
        assert_eq!(engine.prescriptions().len(), 512);
        assert_eq!(engine.prescriptions()[0].prescription_id, "rx-000003");
        engine.decide_now(alert()).await.unwrap();
        assert_eq!(
            card_prescriptions(engine.prescriptions(), &card),
            ["rx-000901", "rx-000004"]
        );
        assert!(card_prescriptions(engine.prescriptions(), "missing").is_empty());
        engine.reject_card(&card, "alice", "test", 2000).unwrap();
        let history = engine.prescriptions();
        assert_eq!(history[0].status, PrescriptionStatus::Rejected);
        assert_eq!(history[511].status, PrescriptionStatus::Rejected);
        assert_eq!(history[1].status, template.status);
    }

    #[test]
    fn parses_en_and_ko_directives() {
        assert_eq!(
            parse_conversational_directive("confirm card-000001"),
            Some(ConversationalDirective::Confirm {
                target_id: "card-000001".into()
            })
        );
        assert_eq!(
            parse_conversational_directive("승인 node-01"),
            Some(ConversationalDirective::Confirm {
                target_id: "node-01".into()
            })
        );
        assert_eq!(
            parse_conversational_directive("거절 card-000002 오탐 확인"),
            Some(ConversationalDirective::Reject {
                target_id: "card-000002".into(),
                reason: "오탐 확인".into()
            })
        );
        assert_eq!(parse_conversational_directive("Why is node-01 slow?"), None);
    }
}
