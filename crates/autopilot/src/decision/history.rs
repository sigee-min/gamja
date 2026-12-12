//! Bounded in-memory prescription history and approval-card synchronization.

use std::collections::VecDeque;
use std::sync::Arc;

use super::{
    features::ClusterFeatureVector,
    review::Tier2AiReview,
    types::{DecisionEvalResult, DecisionPrescription, PrescriptionStatus, VerificationOutcome},
};
use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, MaintenanceKind},
    playbooks::EvidenceBundle,
    policy::{ActionTier, ApprovalCardStatus},
    scrubber::scrub_outbound,
};

const MAX_RETAINED_PRESCRIPTIONS: usize = 512;

pub(super) struct MaintenanceSuppressionArgs<'a> {
    pub incident_id: &'a str,
    pub marker_id: &'a str,
    pub kind: MaintenanceKind,
    pub now_ms: u64,
    pub features: ClusterFeatureVector,
    pub audit: &'a mut AuditLog,
}

pub(super) struct DefaultAdvisoryArgs<'a> {
    pub prescription_id: String,
    pub incident_id: &'a str,
    pub alert: &'a AlertEvent,
    pub now_ms: u64,
    pub actor: &'a str,
    pub audit: &'a mut AuditLog,
    pub features: ClusterFeatureVector,
    pub evidence: Option<EvidenceBundle>,
    pub maintenance_marker_id: Option<String>,
}

/// Bounded ring buffer of recent [`DecisionPrescription`] records.
pub(super) struct PrescriptionHistory {
    prescriptions: VecDeque<Arc<DecisionPrescription>>,
    last_prescription_seq: u64,
}

impl PrescriptionHistory {
    pub(super) fn new() -> Self {
        Self {
            prescriptions: VecDeque::with_capacity(MAX_RETAINED_PRESCRIPTIONS),
            last_prescription_seq: 0,
        }
    }

    pub(super) fn entries(&self) -> &VecDeque<Arc<DecisionPrescription>> {
        &self.prescriptions
    }

    pub(super) fn clone_list(&self) -> Vec<DecisionPrescription> {
        self.prescriptions
            .iter()
            .map(|rx| rx.as_ref().clone())
            .collect()
    }

    pub(super) fn next_sequence(&self) -> Result<u64, String> {
        self.last_prescription_seq
            .checked_add(1)
            .ok_or_else(|| "prescription ID sequence exhausted".to_owned())
    }

    pub(super) fn allocate_id(&mut self) -> Result<String, String> {
        self.last_prescription_seq = self.next_sequence()?;
        Ok(format!("rx-{:06}", self.last_prescription_seq))
    }

    pub(super) fn push(&mut self, prescription: DecisionPrescription) {
        if self.prescriptions.len() == MAX_RETAINED_PRESCRIPTIONS {
            self.prescriptions.pop_front();
        }
        self.prescriptions.push_back(Arc::new(prescription));
    }

    pub(super) fn sync_card_status(&mut self, card_id: &str, status: ApprovalCardStatus) {
        let new_status = match status {
            ApprovalCardStatus::Pending => PrescriptionStatus::PendingApproval,
            ApprovalCardStatus::InFlight => PrescriptionStatus::InFlight,
            ApprovalCardStatus::Approved => PrescriptionStatus::Approved,
            ApprovalCardStatus::Rejected => PrescriptionStatus::Rejected,
        };
        self.set_card_prescription_status(card_id, new_status);
    }

    pub(super) fn set_card_prescription_status(
        &mut self,
        card_id: &str,
        new_status: PrescriptionStatus,
    ) {
        for rx in &mut self.prescriptions {
            if rx.approval_card_id.as_deref() == Some(card_id) {
                Arc::make_mut(rx).status = new_status;
            }
        }
    }

    pub(super) fn card_prescription_status(&self, card_id: &str) -> Option<PrescriptionStatus> {
        self.prescriptions
            .iter()
            .rev()
            .find(|rx| rx.approval_card_id.as_deref() == Some(card_id))
            .map(|rx| rx.status)
    }

    pub(super) fn restore(&mut self, prescriptions: Vec<DecisionPrescription>) {
        // Even an expired entry can hold the highest allocated ID.
        let max_seq = prescriptions
            .iter()
            .filter_map(|rx| rx.prescription_id.strip_prefix("rx-")?.parse::<u64>().ok())
            .max()
            .unwrap_or(0);
        self.last_prescription_seq = max_seq;
        let skip = prescriptions
            .len()
            .saturating_sub(MAX_RETAINED_PRESCRIPTIONS);
        self.prescriptions.clear();
        self.prescriptions
            .extend(prescriptions.into_iter().skip(skip).map(Arc::new));
    }

    pub(super) fn attach_card_review(&mut self, card_id: &str, review: Tier2AiReview) {
        for rx in &mut self.prescriptions {
            if rx.approval_card_id.as_deref() == Some(card_id) {
                Arc::make_mut(rx).ai_review = Some(review.clone());
            }
        }
    }

    pub(super) fn record_maintenance_suppression(
        &mut self,
        args: MaintenanceSuppressionArgs<'_>,
    ) -> Result<DecisionPrescription, String> {
        let rx_id = self.allocate_id()?;
        let audit_seq = args
            .audit
            .append(
                args.now_ms,
                "autopilot:maintenance_guard",
                ActionTier::Tier0ReadOnly,
                format!("suppress_ticket:{}:{}", args.incident_id, args.marker_id),
                "suppressed_maintenance",
            )
            .seq;
        let prescription = DecisionPrescription {
            prescription_id: rx_id,
            incident_id: args.incident_id.to_owned(),
            rule_id: "maintenance-conflict-guard".to_owned(),
            title: "Suppressed during active maintenance window".to_owned(),
            root_cause: format!(
                "Active {:?} maintenance marker '{}'",
                args.kind, args.marker_id
            ),
            confidence_pct: 100,
            tier: ActionTier::Tier0ReadOnly,
            recommended_action: "Defer remediation until maintenance window clears".to_owned(),
            rollback_hint: "No mutation executed".to_owned(),
            status: PrescriptionStatus::SuppressedByMaintenance,
            approval_card_id: None,
            verification: Some(VerificationOutcome::NotRequired),
            audit_seq,
            created_at_ms: args.now_ms,
            features: args.features,
            dossier: None,
            ai_review: None,
        };
        self.push(prescription.clone());
        Ok(prescription)
    }

    pub(super) fn record_default_advisory(
        &mut self,
        args: DefaultAdvisoryArgs<'_>,
    ) -> DecisionEvalResult {
        let audit_seq = args
            .audit
            .append(
                args.now_ms,
                args.actor,
                ActionTier::Tier0ReadOnly,
                format!("prescription:{}:default-advisory", args.prescription_id),
                "advisory_recorded",
            )
            .seq;
        let prescription = DecisionPrescription {
            prescription_id: args.prescription_id,
            incident_id: args.incident_id.to_owned(),
            rule_id: "builtin-default-advisory".to_owned(),
            title: "No automated remediation rule matched".to_owned(),
            root_cause: scrub_outbound(&args.alert.summary).sanitized,
            confidence_pct: 50,
            tier: ActionTier::Tier0ReadOnly,
            recommended_action: "Monitor telemetry and inspect Tier-0 diagnostics via Pilot"
                .to_owned(),
            rollback_hint: "Read-only advisory; no cluster mutation executed".to_owned(),
            status: PrescriptionStatus::Advisory,
            approval_card_id: None,
            verification: Some(VerificationOutcome::NotRequired),
            audit_seq,
            created_at_ms: args.now_ms,
            features: args.features,
            dossier: None,
            ai_review: None,
        };
        self.push(prescription.clone());
        DecisionEvalResult {
            prescription,
            executed_tier1: Vec::new(),
            blocked_cards: Vec::new(),
            evidence: args.evidence,
            suppressed_by_maintenance: false,
            maintenance_marker_id: args.maintenance_marker_id,
        }
    }
}
