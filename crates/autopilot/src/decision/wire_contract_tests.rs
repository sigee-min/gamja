//! Zero-dependency Rust<->TypeScript wire-contract parity proof for Autopilot Decision AI DTOs.
//!
//! Serializes canonical `ClusterFeatureVector`, `Tier2AiReview`, `Tier2EvidenceDossier`, and
//! `DecisionPrescription` values through their real `serde_json` serializers into
//! `crates/dashboard/web/src/__tests__/rust_autopilot_wire_contracts.json`.
//!
//! Run with `UPDATE_TS_CONTRACTS=1` to intentionally regenerate the fixture after deliberate
//! contract updates.

use super::{
    ClusterFeatureVector, ClusterSummary, DecisionPrescription, MaintenanceStatus,
    PrescriptionStatus, ReviewVerdict, TargetMetrics, Tier2AiReview, Tier2EvidenceDossier,
    TimelineEvent, VerificationOutcome,
};
use crate::policy::ActionTier;
use contracts::events::EventSeverity;
use serde::Serialize;
use std::path::{Path, PathBuf};

const MAX_FIXTURE_BYTES: usize = 128 * 1024;
const SAMPLE_TS_MS: u64 = 1_794_582_000_000;

#[derive(Serialize)]
struct AutopilotWireContractsFixture {
    cluster_feature_vector_populated: ClusterFeatureVector,
    cluster_feature_vector_default: ClusterFeatureVector,
    tier2_ai_review_approved: Tier2AiReview,
    tier2_ai_review_fallback: Tier2AiReview,
    tier2_evidence_dossier: Tier2EvidenceDossier,
    decision_prescription: DecisionPrescription,
}

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../dashboard/web/src/__tests__/rust_autopilot_wire_contracts.json")
}

fn build_fixture() -> AutopilotWireContractsFixture {
    let cluster_feature_vector_populated = ClusterFeatureVector {
        degraded_nodes: 1,
        offline_nodes: 0,
        max_disk_pressure_pct: 74,
        max_mem_pressure_pct: 52,
        p99_latency_ms: 14,
        credit_stalls: 2,
        sub_quorum_groups: 1,
        scrub_lag_pct: 12,
        subject: "user:compromised".to_owned(),
        severity: EventSeverity::Critical,
        kind: "io.gamja.security.ransomware_suspected".to_owned(),
        group_id: Some("rg-01".to_owned()),
        standby_replica_id: Some("rep-02".to_owned()),
        principal_id: Some("user:compromised".to_owned()),
        bucket: Some("finance".to_owned()),
        observed_ratio_pct: 99,
        pre_infection_generation: 42,
        burst_ops: 32,
        burst_bytes: 1_048_576,
        overwrite_ops: 12,
        delete_ops: 3,
        extension_mutated_ops: 12,
        ransom_note_detected: true,
        definite_ransomware_signal: true,
    };
    let cluster_feature_vector_default = ClusterFeatureVector::default();

    let mut dossier = Tier2EvidenceDossier {
        cluster_summary: ClusterSummary {
            cluster_id: "prod-seoul-01".to_owned(),
            term: 7,
            revision: 42,
            quorum_size: 3,
            total_nodes: 3,
            healthy_nodes: 2,
            degraded_nodes: 1,
            agents_summary: "node-01:active, node-02:degraded, node-03:active".to_owned(),
            groups_summary: "rg-01(sub_quorum=true)".to_owned(),
        },
        target_metrics: TargetMetrics {
            target_id: "node-02".to_owned(),
            disk_pressure_pct: 74,
            mem_pressure_pct: 52,
            repl_lag: 4,
            scrub_pct: 88,
            p99_ms: 14,
            features: cluster_feature_vector_populated.clone(),
        },
        recent_events: vec![TimelineEvent {
            time_ms: SAMPLE_TS_MS,
            severity: "critical".to_owned(),
            event_type: "io.gamja.security.ransomware_suspected".to_owned(),
            subject: "user:compromised".to_owned(),
            summary: "burst overwrite activity detected".to_owned(),
        }],
        maintenance: MaintenanceStatus {
            in_flight: vec!["scrub:node-02".to_owned()],
            conflict_detected: true,
            conflict_detail: Some("scrub active on target".to_owned()),
        },
        blast_radius: "Single principal quarantine + WORM lock on bucket finance".to_owned(),
        preflight_results: vec!["get_cluster_health: quorum intact".to_owned()],
        rollback_plan: "Unquarantine principal and restore pre-infection generation".to_owned(),
        evidence_hash: String::new(),
    };
    dossier.scrub_and_seal();

    let tier2_ai_review_approved = Tier2AiReview {
        decision: ReviewVerdict::Approve,
        confidence_pct: 94,
        reasoning: "Quorum remains intact with clear ransomware indicators.".to_owned(),
        risk_checks: vec!["quorum_size=3".to_owned()],
        model: "openai/gpt-4o-mini".to_owned(),
        actor: "decision-ai:openrouter:openai/gpt-4o-mini".to_owned(),
        evidence_hash: dossier.evidence_hash.clone(),
        fallback_reason: None,
    };
    let tier2_ai_review_fallback = Tier2AiReview {
        decision: ReviewVerdict::EscalateToHuman,
        confidence_pct: 0,
        reasoning: "Remote review skipped; awaiting human operator.".to_owned(),
        risk_checks: vec!["air_gapped_fallback".to_owned()],
        model: "none".to_owned(),
        actor: "decision-ai:fallback".to_owned(),
        evidence_hash: dossier.evidence_hash.clone(),
        fallback_reason: Some("llm_unconfigured".to_owned()),
    };

    let decision_prescription = DecisionPrescription {
        prescription_id: "rx-001".to_owned(),
        incident_id: "inc-001".to_owned(),
        rule_id: "rule-ransomware-containment".to_owned(),
        title: "Quarantine principal and lock finance bucket".to_owned(),
        root_cause: "Definite ransomware burst signal".to_owned(),
        confidence_pct: 94,
        tier: ActionTier::Tier2HumanApprovalRequired,
        recommended_action: "quarantine_principal(user:compromised)".to_owned(),
        rollback_hint: "Unquarantine principal after forensic verification".to_owned(),
        status: PrescriptionStatus::PendingApproval,
        approval_card_id: Some("card-001".to_owned()),
        verification: Some(VerificationOutcome::NotRequired),
        audit_seq: 11,
        created_at_ms: SAMPLE_TS_MS,
        features: cluster_feature_vector_populated.clone(),
        dossier: Some(dossier.clone()),
        ai_review: Some(tier2_ai_review_fallback.clone()),
    };

    AutopilotWireContractsFixture {
        cluster_feature_vector_populated,
        cluster_feature_vector_default,
        tier2_ai_review_approved,
        tier2_ai_review_fallback,
        tier2_evidence_dossier: dossier,
        decision_prescription,
    }
}

#[test]
fn autopilot_wire_contracts_match_committed_ts_fixture() {
    let fixture = build_fixture();
    let mut rendered = serde_json::to_string_pretty(&fixture).expect("serialize fixture");
    rendered.push('\n');

    let path = fixture_path();
    if std::env::var("UPDATE_TS_CONTRACTS").as_deref() == Ok("1") {
        model::fs::atomic_write(&path, rendered.as_bytes(), None).expect("write fixture");
    }

    let committed = model::fs::read_text(&path, MAX_FIXTURE_BYTES).unwrap_or_else(|err| {
        panic!(
            "failed to read committed autopilot TS wire-contract fixture {}: {err}\n\
             Run `UPDATE_TS_CONTRACTS=1 cargo test -p autopilot --lib autopilot_wire_contracts_match_committed_ts_fixture` to generate it.",
            path.display()
        )
    });

    assert_eq!(
        committed,
        rendered,
        "Rust Autopilot wire serialization drifted from {}.\n\
         If this contract change is intentional, run:\n\
         UPDATE_TS_CONTRACTS=1 cargo test -p autopilot --lib autopilot_wire_contracts_match_committed_ts_fixture\n\
         and update crates/dashboard/web/src/lib/types/autopilot.ts to match.",
        path.display()
    );
}
