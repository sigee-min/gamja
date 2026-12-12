//! Plane-2 native context grounding and offline fallback formatting.

use crate::{
    audit::AuditLog,
    decision::{DecisionPrescription, PrescriptionStatus},
    policy::{ApprovalCardStatus, HumanApprovalCard},
};
use std::sync::Arc;
use std::{collections::VecDeque, fmt::Write as _};

pub(in crate::engine) fn build_grounded_native_context(
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    cards: &[Arc<HumanApprovalCard>],
    audit: &AuditLog,
) -> String {
    let mut out = String::new();
    let recent = prescriptions.iter().rev().take(8);
    let _ = writeln!(out, "Active DecisionPrescriptions ({}):", recent.len());
    for rx in recent {
        let _ = writeln!(
            out,
            "- id={} incident={} rule={} tier={} status={:?} action=\"{}\" root_cause=\"{}\" card={}",
            rx.prescription_id,
            rx.incident_id,
            rx.rule_id,
            rx.tier,
            rx.status,
            rx.recommended_action,
            rx.root_cause,
            rx.approval_card_id.as_deref().unwrap_or("none")
        );
    }

    let pending: Vec<&HumanApprovalCard> = cards
        .iter()
        .map(Arc::as_ref)
        .filter(|c| c.status == ApprovalCardStatus::Pending)
        .collect();
    let _ = writeln!(out, "Pending HumanApprovalCards ({}):", pending.len());
    for card in pending {
        let _ = writeln!(
            out,
            "- card_id={} action={} blast_radius=\"{}\" rollback=\"{}\" command=\"confirm {}\"",
            card.card_id, card.action_name, card.blast_radius, card.rollback_hint, card.card_id
        );
    }

    let chain_valid = audit.is_chain_valid();
    let _ = writeln!(
        out,
        "BLAKE3 Audit Context: entries={} head_hash={} chain_valid={}",
        audit.len(),
        audit.head_hash(),
        chain_valid
    );
    out
}

pub(in crate::engine) fn build_native_fallback_answer(
    question: &str,
    prescriptions: &VecDeque<Arc<DecisionPrescription>>,
    pending_cards: &[&HumanApprovalCard],
    audit: &AuditLog,
) -> String {
    let mut out = String::from(
        "Native Decision Engine active (LLM Admin Pilot unconfigured; 0 background LLM calls).\n",
    );
    let _ = writeln!(out, "Question: {question}");

    if prescriptions.is_empty() {
        out.push_str("Active prescriptions: none recorded yet.\n");
    } else {
        let recent = prescriptions.iter().rev().take(5);
        let _ = writeln!(
            out,
            "Recent DecisionPrescriptions ({} total, showing {}):",
            prescriptions.len(),
            recent.len()
        );
        for rx in recent {
            let status_label = prescription_status_label(rx.status);
            let _ = writeln!(
                out,
                "- {} [{}] {} ({}) -> {}",
                rx.prescription_id, status_label, rx.title, rx.rule_id, rx.recommended_action
            );
        }
    }

    if !pending_cards.is_empty() {
        let _ = writeln!(out, "Pending Tier-2 approvals ({}):", pending_cards.len());
        for card in pending_cards {
            let _ = writeln!(
                out,
                "- {} ({}) -> run `confirm {}` or `reject {}`",
                card.card_id, card.action_name, card.card_id, card.card_id
            );
        }
    }

    let _ = write!(
        out,
        "Audit chain: {} entries (valid={}). Set GAMJA_AI_API_KEY to enable generative Pilot Q&A.",
        audit.len(),
        audit.is_chain_valid()
    );
    out
}

const fn prescription_status_label(status: PrescriptionStatus) -> &'static str {
    match status {
        PrescriptionStatus::Executed => "executed",
        PrescriptionStatus::RolledBack => "rolled_back",
        PrescriptionStatus::PendingApproval => "pending_approval",
        PrescriptionStatus::InFlight => "in_flight",
        PrescriptionStatus::Approved => "approved",
        PrescriptionStatus::Rejected => "rejected",
        PrescriptionStatus::SuppressedByMaintenance => "suppressed_by_maintenance",
        PrescriptionStatus::DeniedByPolicy => "denied_by_policy",
        PrescriptionStatus::Advisory => "advisory",
        PrescriptionStatus::Failed => "failed",
    }
}
