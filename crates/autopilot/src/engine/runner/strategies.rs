//! Policy-decision dispatch, runner hosts and audit recording for the LLM runner.

use super::LoopRunContext;
use crate::{
    engine::AutopilotEngine,
    playbooks::{ClusterBackend, ExecutionContext},
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, Tier2Action},
    scrubber::{ScrubReport, scrub_json_value, scrub_outbound},
};
use std::sync::Arc;

/// Deferred audit record captured during lock-free Phase 2 LLM execution and committed in Phase 3.
#[derive(Clone, Debug)]
pub(in crate::engine) struct PendingAuditEvent {
    pub(in crate::engine) timestamp_ms: u64,
    pub(in crate::engine) actor: String,
    pub(in crate::engine) tier: ActionTier,
    pub(in crate::engine) action: String,
    pub(in crate::engine) status: &'static str,
}

/// Deferred Tier-2 approval card draft captured during lock-free Phase 2 LLM execution.
#[derive(Clone, Debug)]
pub(in crate::engine) struct ApprovalCardDraft {
    pub(in crate::engine) incident_id: Option<String>,
    pub(in crate::engine) action: Tier2Action,
    pub(in crate::engine) blast_radius: String,
    pub(in crate::engine) rollback_hint: String,
    pub(in crate::engine) evidence_summary: String,
    pub(in crate::engine) now_ms: u64,
}

/// Host abstraction allowing decision dispatch to execute either directly against `&mut AutopilotEngine`
/// or lock-free against [`UnlockedRunnerHost`] with Phase-3 commit.
pub(super) trait RunnerHost {
    fn backend(&self) -> &dyn ClusterBackend;

    fn append_audit(
        &mut self,
        timestamp_ms: u64,
        actor: &str,
        tier: ActionTier,
        action: String,
        status: &'static str,
    );

    fn queue_approval_card(
        &mut self,
        draft: ApprovalCardDraft,
    ) -> (String, Option<HumanApprovalCard>);
}

impl RunnerHost for AutopilotEngine {
    fn backend(&self) -> &dyn ClusterBackend {
        self.backend.as_ref()
    }

    fn append_audit(
        &mut self,
        timestamp_ms: u64,
        actor: &str,
        tier: ActionTier,
        action: String,
        status: &'static str,
    ) {
        self.audit.append(timestamp_ms, actor, tier, action, status);
    }

    fn queue_approval_card(
        &mut self,
        draft: ApprovalCardDraft,
    ) -> (String, Option<HumanApprovalCard>) {
        let card = self.push_approval_card_draft(draft);
        (card.card_id.clone(), Some(card))
    }
}

/// Lock-free Phase 2 host that executes backend I/O directly and buffers engine mutations for Phase 3.
pub(super) struct UnlockedRunnerHost {
    backend: Arc<dyn ClusterBackend>,
    pub(super) pending_audits: Vec<PendingAuditEvent>,
    pub(super) pending_cards: Vec<ApprovalCardDraft>,
}

impl UnlockedRunnerHost {
    pub(super) fn new(backend: Arc<dyn ClusterBackend>) -> Self {
        Self {
            backend,
            pending_audits: Vec::new(),
            pending_cards: Vec::new(),
        }
    }
}

impl RunnerHost for UnlockedRunnerHost {
    fn backend(&self) -> &dyn ClusterBackend {
        self.backend.as_ref()
    }

    fn append_audit(
        &mut self,
        timestamp_ms: u64,
        actor: &str,
        tier: ActionTier,
        action: String,
        status: &'static str,
    ) {
        self.pending_audits.push(PendingAuditEvent {
            timestamp_ms,
            actor: actor.to_owned(),
            tier,
            action,
            status,
        });
    }

    fn queue_approval_card(
        &mut self,
        draft: ApprovalCardDraft,
    ) -> (String, Option<HumanApprovalCard>) {
        let idx = self.pending_cards.len() + 1;
        self.pending_cards.push(draft);
        (format!("pending-card-{idx}"), None)
    }
}

/// Execute one [`PolicyDecision`], record its BLAKE3 audit entry, and return the tool payload.
pub(super) async fn dispatch_policy_decision<H: RunnerHost + Send>(
    host: &mut H,
    decision: PolicyDecision,
    actor: &str,
    ctx: &mut LoopRunContext<'_>,
) -> String {
    let (tier, action_name, audit_status, payload) = match decision {
        PolicyDecision::ForbiddenDataRead { tool_name, reason } => {
            ctx.rejected_forbidden_tools.push(tool_name.clone());
            let payload = serde_json::json!({
                "error": "forbidden_data_read",
                "reason": reason,
            })
            .to_string();
            (
                ActionTier::Tier0ReadOnly,
                tool_name,
                "rejected_forbidden_tool",
                payload,
            )
        }
        PolicyDecision::ExecuteTier0(tool) => {
            let res = host.backend().execute_tier0(&tool).await;
            let (status, payload) = finalize_backend_result(res, &mut ctx.total_scrub);
            (
                ActionTier::Tier0ReadOnly,
                tool.name().to_owned(),
                status,
                payload,
            )
        }
        PolicyDecision::ExecuteTier1(action) => {
            let (status, payload) = if ctx.readonly_only {
                (
                    "rejected_readonly_mode",
                    r#"{"error":"read_only_mode"}"#.to_owned(),
                )
            } else {
                let exec_ctx = ExecutionContext::new(actor, actor, "autonomous tier-1 execution");
                let res = action.dispatch_backend(host.backend(), &exec_ctx).await;
                finalize_backend_result(res, &mut ctx.total_scrub)
            };
            (
                ActionTier::Tier1SafeAutonomous,
                action.name().to_owned(),
                status,
                payload,
            )
        }
        PolicyDecision::SuppressedByMaintenance {
            action_name,
            reason,
        } => {
            let payload = serde_json::json!({
                "status": "suppressed_maintenance",
                "reason": reason,
            })
            .to_string();
            (
                ActionTier::Tier1SafeAutonomous,
                action_name,
                "suppressed_maintenance",
                payload,
            )
        }
        PolicyDecision::DeniedBounds {
            action_name,
            reason,
        } => {
            let payload = serde_json::json!({
                "error": "denied_bounds",
                "reason": reason,
            })
            .to_string();
            (
                ActionTier::Tier1SafeAutonomous,
                action_name,
                "denied_bounds",
                payload,
            )
        }
        PolicyDecision::RequiresHumanApproval {
            action,
            blast_radius,
            rollback_hint,
        } => {
            let action_name = action.name().to_owned();
            let summary = ctx
                .evidence_summary
                .get_or_insert_with(|| Arc::from(scrub_outbound(ctx.user_prompt).sanitized));
            let (card_id, card) = host.queue_approval_card(ApprovalCardDraft {
                incident_id: ctx.incident_id.as_deref().map(str::to_owned),
                action,
                blast_radius,
                rollback_hint,
                evidence_summary: summary.as_ref().to_owned(),
                now_ms: ctx.now_ms,
            });
            ctx.blocked_cards.extend(card);
            let payload = serde_json::json!({
                "status": "blocked_requires_human_approval",
                "card_id": card_id,
                "message": "Tier-2 or unrecognized action blocked; queued for human approval.",
            })
            .to_string();
            (
                ActionTier::Tier2HumanApprovalRequired,
                action_name,
                "blocked_requires_human_approval",
                payload,
            )
        }
    };
    host.append_audit(ctx.now_ms, actor, tier, action_name, audit_status);
    payload
}

fn finalize_backend_result(
    res: Result<serde_json::Value, String>,
    total_scrub: &mut ScrubReport,
) -> (&'static str, String) {
    match res {
        Ok(val) => {
            let (scrubbed, report) = scrub_json_value(&val);
            total_scrub.merge(&report);
            ("executed", scrubbed.to_string())
        }
        Err(err) => (
            "backend_error",
            serde_json::json!({ "error": err }).to_string(),
        ),
    }
}

impl AutopilotEngine {
    pub(in crate::engine) fn push_approval_card_draft(
        &mut self,
        draft: ApprovalCardDraft,
    ) -> HumanApprovalCard {
        let card_id = format!("card-{:06}", self.next_card_seq);
        self.next_card_seq += 1;
        let action_name = draft.action.name().to_owned();
        let card = HumanApprovalCard {
            card_id,
            incident_id: draft.incident_id,
            action: draft.action,
            action_name,
            blast_radius: draft.blast_radius,
            rollback_hint: draft.rollback_hint,
            evidence_summary: draft.evidence_summary,
            status: ApprovalCardStatus::Pending,
            created_at_ms: draft.now_ms,
            decided_at_ms: None,
            decided_by: None,
            decision_reason: None,
            dossier: None,
            ai_review: None,
        };
        self.cards.push(card.clone().into());
        self.prune_cards();
        card
    }
}
