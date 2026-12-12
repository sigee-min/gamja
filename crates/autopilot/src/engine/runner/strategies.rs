//! Open/Closed per-decision execution strategies and unified audit recording for the LLM runner.

use super::LoopRunContext;
use crate::{
    engine::AutopilotEngine,
    playbooks::{BoxFuture, ClusterBackend, ExecutionContext},
    policy::{
        ActionTier, ApprovalCardStatus, HumanApprovalCard, PolicyDecision, Tier0Tool, Tier1Action,
        Tier2Action,
    },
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

/// Host abstraction allowing runner strategies to execute either directly against `&mut AutopilotEngine`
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

/// Structured result produced by every [`DecisionStrategy`] for unified BLAKE3 audit logging.
pub(super) struct DecisionOutcome {
    pub(super) tier: ActionTier,
    pub(super) action_name: String,
    pub(super) audit_status: &'static str,
    pub(super) payload: String,
}

impl DecisionOutcome {
    pub(super) fn new(
        tier: ActionTier,
        action_name: impl Into<String>,
        audit_status: &'static str,
        payload: impl Into<String>,
    ) -> Self {
        Self {
            tier,
            action_name: action_name.into(),
            audit_status,
            payload: payload.into(),
        }
    }
}

/// Strategy contract for executing a single [`PolicyDecision`] variant.
pub(super) trait DecisionStrategy<H: RunnerHost + Send = AutopilotEngine> {
    fn execute<'a, 'ctx>(
        self,
        host: &'a mut H,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a;
}

/// Execute any [`DecisionStrategy`], record its BLAKE3 audit entry, and return the tool payload.
pub(super) async fn execute_strategy<H: RunnerHost + Send, S: DecisionStrategy<H>>(
    strategy: S,
    host: &mut H,
    actor: &str,
    ctx: &mut LoopRunContext<'_>,
) -> String {
    let outcome = strategy.execute(host, ctx).await;
    host.append_audit(
        ctx.now_ms,
        actor,
        outcome.tier,
        outcome.action_name,
        outcome.audit_status,
    );
    outcome.payload
}

/// Dispatch a [`PolicyDecision`] to its dedicated [`DecisionStrategy`] handler.
pub(super) async fn dispatch_policy_decision<H: RunnerHost + Send>(
    host: &mut H,
    decision: PolicyDecision,
    actor: &str,
    ctx: &mut LoopRunContext<'_>,
) -> String {
    match decision {
        PolicyDecision::ForbiddenDataRead { tool_name, reason } => {
            execute_strategy(
                ForbiddenDataReadStrategy { tool_name, reason },
                host,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::ExecuteTier0(tool) => {
            execute_strategy(ExecuteTier0Strategy { tool }, host, actor, ctx).await
        }
        PolicyDecision::ExecuteTier1(action) => {
            execute_strategy(
                ExecuteTier1Strategy {
                    action,
                    actor: actor.to_owned(),
                },
                host,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::SuppressedByMaintenance {
            action_name,
            reason,
        } => {
            execute_strategy(
                SuppressedByMaintenanceStrategy {
                    action_name,
                    reason,
                },
                host,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::DeniedBounds {
            action_name,
            reason,
        } => {
            execute_strategy(
                DeniedBoundsStrategy {
                    action_name,
                    reason,
                },
                host,
                actor,
                ctx,
            )
            .await
        }
        PolicyDecision::RequiresHumanApproval {
            action,
            blast_radius,
            rollback_hint,
        } => {
            execute_strategy(
                RequiresHumanApprovalStrategy {
                    action,
                    blast_radius,
                    rollback_hint,
                },
                host,
                actor,
                ctx,
            )
            .await
        }
    }
}

struct ForbiddenDataReadStrategy {
    tool_name: String,
    reason: String,
}

impl<H: RunnerHost + Send> DecisionStrategy<H> for ForbiddenDataReadStrategy {
    fn execute<'a, 'ctx>(
        self,
        _host: &'a mut H,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            ctx.rejected_forbidden_tools.push(self.tool_name.clone());
            let payload = serde_json::json!({
                "error": "forbidden_data_read",
                "reason": self.reason,
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier0ReadOnly,
                self.tool_name,
                "rejected_forbidden_tool",
                payload,
            )
        })
    }
}

struct ExecuteTier0Strategy {
    tool: Tier0Tool,
}

impl<H: RunnerHost + Send> DecisionStrategy<H> for ExecuteTier0Strategy {
    fn execute<'a, 'ctx>(
        self,
        host: &'a mut H,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let res = host.backend().execute_tier0(&self.tool).await;
            let (status, payload) = finalize_backend_result(res, &mut ctx.total_scrub);
            DecisionOutcome::new(ActionTier::Tier0ReadOnly, self.tool.name(), status, payload)
        })
    }
}

struct ExecuteTier1Strategy {
    action: Tier1Action,
    actor: String,
}

impl<H: RunnerHost + Send> DecisionStrategy<H> for ExecuteTier1Strategy {
    fn execute<'a, 'ctx>(
        self,
        host: &'a mut H,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let action_name = self.action.name();
            if ctx.readonly_only {
                return DecisionOutcome::new(
                    ActionTier::Tier1SafeAutonomous,
                    action_name,
                    "rejected_readonly_mode",
                    r#"{"error":"read_only_mode"}"#,
                );
            }

            let exec_ctx = ExecutionContext::new(
                self.actor.as_str(),
                self.actor.as_str(),
                "autonomous tier-1 execution",
            );
            let res = self
                .action
                .dispatch_backend(host.backend(), &exec_ctx)
                .await;
            let (status, payload) = finalize_backend_result(res, &mut ctx.total_scrub);
            DecisionOutcome::new(
                ActionTier::Tier1SafeAutonomous,
                action_name,
                status,
                payload,
            )
        })
    }
}

struct SuppressedByMaintenanceStrategy {
    action_name: String,
    reason: String,
}

impl<H: RunnerHost + Send> DecisionStrategy<H> for SuppressedByMaintenanceStrategy {
    fn execute<'a, 'ctx>(
        self,
        _host: &'a mut H,
        _ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let payload = serde_json::json!({
                "status": "suppressed_maintenance",
                "reason": self.reason,
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier1SafeAutonomous,
                self.action_name,
                "suppressed_maintenance",
                payload,
            )
        })
    }
}

struct DeniedBoundsStrategy {
    action_name: String,
    reason: String,
}

impl<H: RunnerHost + Send> DecisionStrategy<H> for DeniedBoundsStrategy {
    fn execute<'a, 'ctx>(
        self,
        _host: &'a mut H,
        _ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let payload = serde_json::json!({
                "error": "denied_bounds",
                "reason": self.reason,
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier1SafeAutonomous,
                self.action_name,
                "denied_bounds",
                payload,
            )
        })
    }
}

struct RequiresHumanApprovalStrategy {
    action: Tier2Action,
    blast_radius: String,
    rollback_hint: String,
}

impl<H: RunnerHost + Send> DecisionStrategy<H> for RequiresHumanApprovalStrategy {
    fn execute<'a, 'ctx>(
        self,
        host: &'a mut H,
        ctx: &'a mut LoopRunContext<'ctx>,
    ) -> BoxFuture<'a, DecisionOutcome>
    where
        'ctx: 'a,
    {
        Box::pin(async move {
            let (card_id, action_name) = queue_human_approval_card(host, ctx, self);
            let payload = serde_json::json!({
                "status": "blocked_requires_human_approval",
                "card_id": card_id,
                "message": "Tier-2 or unrecognized action blocked; queued for human approval.",
            })
            .to_string();
            DecisionOutcome::new(
                ActionTier::Tier2HumanApprovalRequired,
                action_name,
                "blocked_requires_human_approval",
                payload,
            )
        })
    }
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

fn queue_human_approval_card<H: RunnerHost>(
    host: &mut H,
    ctx: &mut LoopRunContext<'_>,
    req: RequiresHumanApprovalStrategy,
) -> (String, String) {
    let action_name = req.action.name().to_owned();
    let summary = ctx
        .evidence_summary
        .get_or_insert_with(|| Arc::from(scrub_outbound(ctx.user_prompt).sanitized));
    let draft = ApprovalCardDraft {
        incident_id: ctx.incident_id.as_deref().map(str::to_owned),
        action: req.action,
        blast_radius: req.blast_radius,
        rollback_hint: req.rollback_hint,
        evidence_summary: summary.as_ref().to_owned(),
        now_ms: ctx.now_ms,
    };
    let (card_id, card) = host.queue_approval_card(draft);
    if let Some(card) = card {
        ctx.blocked_cards.push(card);
    }
    (card_id, action_name)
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
