//! 3-phase Snapshot-Release-Commit execution for Plane 2 `ask_operator` Q&A.

use super::{
    AutopilotEngine, AutopilotError, OperatorAnswer,
    runner::{
        LlmLoopPlan, UnlockedLoopOutcome, build_grounded_native_context,
        build_native_fallback_answer, execute_unlocked_llm_loop,
    },
};
use crate::{
    policy::{ActionTier, ToolRegistry},
    provider::ModelTier,
    scrubber::{ScrubReport, scrub_outbound},
};
use std::sync::Arc;

const ASK_SYSTEM_PROMPT: &str = concat!(
    "You are Gamja Autopilot On-Demand Admin Pilot (Plane 2). ",
    "Explain native DecisionPrescriptions, root causes, and BLAKE3 audit status concisely using ONLY Tier-0 metadata tools. ",
    "Whenever a pending HumanApprovalCard exists, tell the operator the exact 'confirm <card_id>' command to approve it. ",
    "Never request data-body reads."
);

/// Result of Phase 1 (`AutopilotEngine::prepare_ask`).
pub enum PreparedAsk {
    /// Offline deterministic fallback already audited and ready to return with zero LLM I/O.
    Immediate(OperatorAnswer),
    /// Owned Phase 2 plan that executes external LLM I/O completely without holding any engine lock.
    Execute(AskExecutionPlan),
}

/// Owned Phase 2 plan carrying cloned `Arc<LlmClient>` and scrubbed prompts for lock-free LLM I/O.
pub struct AskExecutionPlan {
    loop_plan: LlmLoopPlan,
    phase1_scrub: ScrubReport,
    attempt: Option<crate::CommitFence>,
}

impl AskExecutionPlan {
    /// Phase 2 (Unlocked Async I/O): execute `chat_completion` and read-only Tier-0 tools lock-free.
    pub async fn execute(self) -> Result<CompletedAskExecution, AutopilotError> {
        let outcome = execute_unlocked_llm_loop(self.loop_plan).await?;
        Ok(CompletedAskExecution {
            outcome,
            phase1_scrub: self.phase1_scrub,
            attempt: self.attempt,
        })
    }
}

/// Result of Phase 2 (`AskExecutionPlan::execute`) ready to commit in Phase 3 (`commit_ask`).
pub struct CompletedAskExecution {
    outcome: UnlockedLoopOutcome,
    phase1_scrub: ScrubReport,
    attempt: Option<crate::CommitFence>,
}

impl AutopilotEngine {
    /// Phase 1 (Short Lock): scrub inputs & grounded native context, returning either an immediate
    /// offline fallback answer or an owned [`AskExecutionPlan`] for unlocked Phase 2 LLM I/O.
    pub fn prepare_ask(
        &mut self,
        question: &str,
        context: &str,
        now_ms: u64,
    ) -> Result<PreparedAsk, AutopilotError> {
        self.begin_mutation()?;
        let q_out = scrub_outbound(question);
        let c_out = scrub_outbound(context);
        let mut scrub_report = q_out.report;
        scrub_report.merge(&c_out.report);

        let native_brief =
            build_grounded_native_context(self.decision.prescriptions(), &self.cards, &self.audit);
        let brief_out = scrub_outbound(&native_brief);
        scrub_report.merge(&brief_out.report);

        if !self.is_llm_enabled() {
            self.audit.append(
                now_ms,
                "autopilot:native-decision-fallback",
                ActionTier::Tier0ReadOnly,
                "ask_operator",
                "native_decision_fallback",
            );
            let pending = self.pending_cards();
            let answer = build_native_fallback_answer(
                &q_out.sanitized,
                self.decision.prescriptions(),
                &pending,
                &self.audit,
            );
            self.persist_engine_state()?;
            return Ok(PreparedAsk::Immediate(OperatorAnswer {
                model_used: "native-decision-fallback".to_owned(),
                escalated_to_deep: false,
                steps_taken: 0,
                step_cap_reached: false,
                answer,
                rejected_forbidden_tools: Vec::new(),
                blocked_cards: Vec::new(),
                scrub_report,
            }));
        }

        let user_prompt = format!(
            "Operator question: {}\nScrubbed cluster context: {}\n{}",
            q_out.sanitized, c_out.sanitized, brief_out.sanitized
        );
        let tools = ToolRegistry::tier0_only_definitions();
        Ok(PreparedAsk::Execute(AskExecutionPlan {
            attempt: self.attempt.clone(),
            loop_plan: LlmLoopPlan {
                client: Arc::clone(&self.client),
                backend: Arc::clone(&self.backend),
                incident_id: None,
                system_prompt: ASK_SYSTEM_PROMPT,
                user_prompt,
                tools,
                initial_tier: ModelTier::Fast,
                readonly_only: true,
                maintenance_active: false,
                now_ms,
            },
            phase1_scrub: scrub_report,
        }))
    }

    /// Phase 3 (Short Lock): commit deferred audit entries and approval cards from unlocked Phase 2.
    pub fn commit_ask(
        &mut self,
        completed: CompletedAskExecution,
    ) -> Result<OperatorAnswer, AutopilotError> {
        self.validate_attempt(&completed.attempt)?;
        let CompletedAskExecution {
            outcome,
            mut phase1_scrub,
            attempt,
        } = completed;
        self.attempt = attempt;
        phase1_scrub.merge(&outcome.scrub_report);

        for ev in outcome.pending_audits {
            self.audit
                .append(ev.timestamp_ms, ev.actor, ev.tier, ev.action, ev.status);
        }
        let mut blocked_cards = Vec::with_capacity(outcome.pending_cards.len());
        for draft in outcome.pending_cards {
            blocked_cards.push(self.push_approval_card_draft(draft));
        }

        self.persist_engine_state()?;
        Ok(OperatorAnswer {
            model_used: outcome.model_used,
            escalated_to_deep: outcome.escalated_to_deep,
            steps_taken: outcome.steps_taken,
            step_cap_reached: outcome.step_cap_reached,
            answer: outcome.final_text,
            rejected_forbidden_tools: outcome.rejected_forbidden_tools,
            blocked_cards,
            scrub_report: phase1_scrub,
        })
    }

    /// Plane 2: On-demand Admin Pilot Q&A grounded with active [`DecisionPrescription`]s,
    /// pending [`HumanApprovalCard`]s, and BLAKE3 audit context.
    ///
    /// When LLM execution is disabled (`GAMJA_AI_API_KEY` unset), cleanly falls back to a
    /// deterministic native prescription-feed summary (`model_used: "native-decision-fallback"`).
    pub async fn ask_operator(
        &mut self,
        question: &str,
        context: &str,
        now_ms: u64,
    ) -> Result<OperatorAnswer, AutopilotError> {
        match self.prepare_ask(question, context, now_ms)? {
            PreparedAsk::Immediate(ans) => Ok(ans),
            PreparedAsk::Execute(plan) => {
                let completed = plan.execute().await?;
                self.commit_ask(completed)
            }
        }
    }
}
