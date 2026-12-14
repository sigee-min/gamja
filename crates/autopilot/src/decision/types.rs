//! Domain DTOs, contexts, and outcomes for [`super::DecisionEngine`].

use super::{
    dossier::Tier2EvidenceDossier, features::ClusterFeatureVector, review::Tier2AiReview,
    rules::DecisionRule,
};
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, IncidentCoalescer, MaintenanceConflictGuard, MaintenanceKind},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{ActionTier, HumanApprovalCard},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Lifecycle status of a [`DecisionPrescription`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrescriptionStatus {
    Executed,
    RolledBack,
    PendingApproval,
    InFlight,
    Approved,
    Rejected,
    SuppressedByMaintenance,
    DeniedByPolicy,
    Advisory,
    Failed,
}

/// Result of a post-action Tier-1 verification check from [`ClusterBackend::verify_tier1`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub passed: bool,
    pub reason: String,
}

/// Post-action verification and rollback status recorded on a [`DecisionPrescription`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum VerificationOutcome {
    NotRequired,
    Passed {
        detail: String,
    },
    RolledBack {
        reason: String,
    },
    RollbackFailed {
        reason: String,
        rollback_error: String,
    },
}

/// Deterministic remediation or diagnostic prescription produced by [`super::DecisionEngine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionPrescription {
    pub prescription_id: String,
    pub incident_id: String,
    pub rule_id: String,
    pub title: String,
    pub root_cause: String,
    pub confidence_pct: u8,
    pub tier: ActionTier,
    pub recommended_action: String,
    pub rollback_hint: String,
    pub status: PrescriptionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_card_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationOutcome>,
    pub audit_seq: u64,
    pub created_at_ms: u64,
    pub features: ClusterFeatureVector,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dossier: Option<Tier2EvidenceDossier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_review: Option<Tier2AiReview>,
}

/// Full result returned by [`super::DecisionEngine::evaluate_alert`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvalResult {
    pub prescription: DecisionPrescription,
    pub executed_tier1: Vec<String>,
    pub blocked_cards: Vec<HumanApprovalCard>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceBundle>,
    pub suppressed_by_maintenance: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance_marker_id: Option<String>,
}

/// Outcome of processing an alert through coalescer + maintenance guard + decision engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoalescedDecisionOutcome {
    CoalescedDuplicate {
        incident_id: String,
        suppressed_duplicates: usize,
    },
    SuppressedByMaintenance {
        incident_id: String,
        marker_id: String,
        kind: MaintenanceKind,
        prescription: DecisionPrescription,
    },
    Evaluated {
        incident_id: String,
        eval: DecisionEvalResult,
    },
}

/// Inputs and mutable runtime state for [`super::DecisionEngine::process_with_coalescer`].
pub struct CoalescedDecisionContext<'a> {
    pub alert: &'a AlertEvent,
    pub coalescer: &'a mut IncidentCoalescer,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub cards: &'a mut Vec<Arc<HumanApprovalCard>>,
    pub next_card_seq: &'a mut u64,
}

/// Inputs and mutable runtime state for [`super::DecisionEngine::evaluate_alert`].
pub struct EvaluateAlertContext<'a> {
    pub alert: &'a AlertEvent,
    pub incident_id: &'a str,
    pub snapshot: Option<&'a serde_json::Value>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub cards: &'a mut Vec<Arc<HumanApprovalCard>>,
    pub next_card_seq: &'a mut u64,
}

/// Shared evaluation envelope passed across matched-rule execution, Tier-1 verification,
/// and Tier-2 approval card issuance.
pub(super) struct RuleEvalContext<'a> {
    pub dispatch: Option<&'a mut crate::engine::outbox::Dispatch>,
    pub rule: &'a DecisionRule,
    pub alert: &'a AlertEvent,
    pub incident_id: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub maintenance_marker: Option<&'a crate::MaintenanceMarker>,
    pub backend: &'a dyn ClusterBackend,
    pub audit: &'a mut AuditLog,
    pub actor: &'a str,
    pub now_ms: u64,
    pub cards: &'a mut Vec<Arc<HumanApprovalCard>>,
    pub next_card_seq: &'a mut u64,
}

impl RuleEvalContext<'_> {
    pub(super) fn append_audit(
        &mut self,
        tier: ActionTier,
        action: impl Into<String>,
        status: impl Into<String>,
    ) -> u64 {
        self.audit
            .append(self.now_ms, self.actor, tier, action, status)
            .seq
    }

    pub(super) fn rollback_hint_or(&self, fallback: impl FnOnce() -> String) -> String {
        if !self.rule.rollback_hint.is_empty() {
            self.rule.rollback_hint.clone()
        } else {
            fallback()
        }
    }
}

/// Canonical owned execution outcome shared by Tier-1, Tier-2, combined, and advisory rules.
pub(super) struct RuleExecOutcome {
    pub recommended_action: String,
    pub rollback_hint: String,
    pub status: PrescriptionStatus,
    pub executed_tier1: Vec<String>,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub approval_card_id: Option<String>,
    pub dossier: Option<Tier2EvidenceDossier>,
    pub verification: Option<VerificationOutcome>,
    pub audit_seq: Option<u64>,
    pub suppressed_by_maintenance: bool,
}
