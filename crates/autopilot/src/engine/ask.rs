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
pub enum PreparedAsk<T = OperatorAnswer> {
    /// Offline deterministic fallback already audited and ready to return with zero LLM I/O.
    Immediate(T),
    /// Owned Phase 2 plan that executes external LLM I/O completely without holding any engine lock.
    Execute(AskExecutionPlan),
}

/// Owned Phase 2 plan carrying cloned `Arc<LlmClient>` and scrubbed prompts for lock-free LLM I/O.
pub struct AskExecutionPlan {
    op: AskOperation,
    loop_plan: Box<LlmLoopPlan>,
    phase1_scrub: ScrubReport,
    attempt: Option<crate::CommitFence>,
}

impl AskExecutionPlan {
    /// Phase 2 (Unlocked Async I/O): execute `chat_completion` and read-only Tier-0 tools lock-free.
    pub async fn execute(self) -> Result<CompletedAskExecution, AutopilotError> {
        let outcome = execute_unlocked_llm_loop(*self.loop_plan).await?;
        Ok(CompletedAskExecution {
            op: self.op,
            outcome,
            phase1_scrub: self.phase1_scrub,
            attempt: self.attempt,
        })
    }
}

/// Result of Phase 2 (`AskExecutionPlan::execute`) ready to commit in Phase 3 (`commit_ask`).
pub struct CompletedAskExecution {
    op: AskOperation,
    outcome: UnlockedLoopOutcome,
    phase1_scrub: ScrubReport,
    attempt: Option<crate::CommitFence>,
}

use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskOperation {
    key: [u8; 32],
    input: [u8; 32],
}

impl AskOperation {
    pub fn new(
        actor: Option<&str>,
        id: Option<&str>,
        question: &str,
        context: Option<&str>,
    ) -> Result<Self, AutopilotError> {
        let mut key = [0; 32];
        if let Some(id) = id {
            let actor = actor.filter(|s| !s.is_empty()).ok_or_else(|| {
                AutopilotError::InvalidConfig("authenticated ask principal required".into())
            })?;
            if id.trim().is_empty() || id.len() > 128 {
                return Err(AutopilotError::InvalidConfig(
                    "request_id must be nonblank and at most 128 bytes".into(),
                ));
            }
            key = *blake3::hash(&serde_json::to_vec(&(actor, id)).map_err(json_error)?).as_bytes();
        } else {
            getrandom::fill(&mut key).map_err(|e| AutopilotError::Backend(e.to_string()))?;
        }
        let mut hash = blake3::Hasher::new();
        serde_json::to_writer(&mut hash, &(question, context)).map_err(json_error)?;
        Ok(Self {
            key,
            input: *hash.finalize().as_bytes(),
        })
    }
}

fn json_error(e: serde_json::Error) -> AutopilotError {
    AutopilotError::Backend(e.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskReceipt {
    operation: AskOperation,
    response: serde_json::Value,
}

impl AutopilotEngine {
    fn replay_ask<T: DeserializeOwned>(
        &self,
        op: &AskOperation,
    ) -> Result<Option<T>, AutopilotError> {
        self.require_leader()?;
        let Some(r) = self.asks.iter().find(|r| r.operation.key == op.key) else {
            return Ok(None);
        };
        if r.operation.input != op.input {
            return Err(AutopilotError::InvalidConfig(
                "request_id already used with different ask inputs".into(),
            ));
        }
        serde_json::from_value(r.response.clone())
            .map(Some)
            .map_err(json_error)
    }

    // Exclusive engine access keeps staged mutations private until publication.
    // Only completed operations enter this window. An ambiguous CAS must be
    // resolved against the committed checkpoint before another mutation.
    fn publish_ask<T: Serialize + DeserializeOwned>(
        &mut self,
        op: AskOperation,
        stage: impl FnOnce(&mut Self) -> Result<T, AutopilotError>,
    ) -> Result<T, AutopilotError> {
        let local = self
            .durability
            .is_none()
            .then(|| (self.audit.clone(), self.cards.clone(), self.next_card_seq));
        let result = (|| {
            let answer = stage(self)?;
            let response = serde_json::to_value(&answer).map_err(json_error)?;
            let mut size = blake3::Hasher::new();
            serde_json::to_writer(&mut size, &response).map_err(json_error)?;
            if size.count() > 256 * 1024 {
                return Err(AutopilotError::Unavailable(
                    "ask response exceeds replay capacity".into(),
                ));
            }
            while self.asks.len() >= 64 {
                self.asks.pop_front();
            }
            self.asks.push_back(AskReceipt {
                operation: op.clone(),
                response,
            });
            self.persist_engine_state()?;
            Ok(answer)
        })();
        if let Err(err) = result {
            if let Some((audit, cards, seq)) = local {
                self.audit = audit;
                self.cards = cards;
                self.next_card_seq = seq;
                return Err(err);
            }
            self.reload_from_durability()?;
            return self.replay_ask(&op)?.ok_or(err);
        }
        result
    }

    pub fn prepare_ask(
        &mut self,
        question: &str,
        context: &str,
        now_ms: u64,
    ) -> Result<PreparedAsk, AutopilotError> {
        self.prepare_request(
            AskOperation::new(None, None, question, Some(context))?,
            question,
            context,
            now_ms,
            |_, a| Ok(a),
        )
    }

    pub fn commit_ask(
        &mut self,
        completed: CompletedAskExecution,
    ) -> Result<OperatorAnswer, AutopilotError> {
        self.commit_request(completed, |_, a| Ok(a))
    }

    /// Phase 1 (Short Lock): scrub inputs & grounded native context, returning either an immediate
    /// offline fallback answer or an owned [`AskExecutionPlan`] for unlocked Phase 2 LLM I/O.
    pub fn prepare_request<T: Serialize + DeserializeOwned>(
        &mut self,
        op: AskOperation,
        question: &str,
        context: &str,
        now_ms: u64,
        render: impl FnOnce(&Self, OperatorAnswer) -> Result<T, AutopilotError>,
    ) -> Result<PreparedAsk<T>, AutopilotError> {
        if let Some(existing) = self.replay_ask(&op)? {
            return Ok(PreparedAsk::Immediate(existing));
        }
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
            return self
                .publish_ask(op, move |engine| {
                    engine.audit.append(
                        now_ms,
                        "autopilot:native-decision-fallback",
                        ActionTier::Tier0ReadOnly,
                        "ask_operator",
                        "native_decision_fallback",
                    );
                    let pending = engine.pending_cards();
                    let answer = build_native_fallback_answer(
                        &q_out.sanitized,
                        engine.decision.prescriptions(),
                        &pending,
                        &engine.audit,
                    );

                    render(
                        engine,
                        OperatorAnswer {
                            model_used: "native-decision-fallback".to_owned(),
                            escalated_to_deep: false,
                            steps_taken: 0,
                            step_cap_reached: false,
                            answer,
                            rejected_forbidden_tools: Vec::new(),
                            blocked_cards: Vec::new(),
                            scrub_report,
                        },
                    )
                })
                .map(PreparedAsk::Immediate);
        }
        let user_prompt = format!(
            "Operator question: {}\nScrubbed cluster context: {}\n{}",
            q_out.sanitized, c_out.sanitized, brief_out.sanitized
        );
        let tools = ToolRegistry::tier0_only_definitions();
        Ok(PreparedAsk::Execute(AskExecutionPlan {
            attempt: self.attempt.clone(),
            op,
            loop_plan: Box::new(LlmLoopPlan {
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
            }),
            phase1_scrub: scrub_report,
        }))
    }

    /// Phase 3 (Short Lock): commit deferred audit entries and approval cards from unlocked Phase 2.
    pub fn commit_request<T: Serialize + DeserializeOwned>(
        &mut self,
        completed: CompletedAskExecution,
        render: impl FnOnce(&Self, OperatorAnswer) -> Result<T, AutopilotError>,
    ) -> Result<T, AutopilotError> {
        let op = completed.op.clone();
        if let Some(existing) = self.replay_ask(&op)? {
            return Ok(existing);
        }
        self.validate_attempt(&completed.attempt)?;
        self.publish_ask(op, move |engine| {
            let CompletedAskExecution {
                outcome,
                mut phase1_scrub,
                attempt,
                ..
            } = completed;
            engine.attempt = attempt;
            phase1_scrub.merge(&outcome.scrub_report);

            for ev in outcome.pending_audits {
                engine
                    .audit
                    .append(ev.timestamp_ms, ev.actor, ev.tier, ev.action, ev.status);
            }
            let mut blocked_cards = Vec::with_capacity(outcome.pending_cards.len());
            for draft in outcome.pending_cards {
                blocked_cards.push(engine.push_approval_card_draft(draft));
            }

            render(
                engine,
                OperatorAnswer {
                    model_used: outcome.model_used,
                    escalated_to_deep: outcome.escalated_to_deep,
                    steps_taken: outcome.steps_taken,
                    step_cap_reached: outcome.step_cap_reached,
                    answer: outcome.final_text,
                    rejected_forbidden_tools: outcome.rejected_forbidden_tools,
                    blocked_cards,
                    scrub_report: phase1_scrub,
                },
            )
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

#[cfg(test)]
impl AutopilotEngine {
    pub(crate) fn test_ask_completion(&mut self, op: AskOperation) -> CompletedAskExecution {
        use super::runner::{ApprovalCardDraft, PendingAuditEvent};
        self.begin_mutation().unwrap();
        CompletedAskExecution {
            op,
            attempt: self.attempt.clone(),
            phase1_scrub: Default::default(),
            outcome: UnlockedLoopOutcome {
                model_used: "test".into(),
                escalated_to_deep: false,
                steps_taken: 1,
                step_cap_reached: false,
                final_text: "action requested".into(),
                rejected_forbidden_tools: vec![],
                scrub_report: Default::default(),
                pending_audits: vec![PendingAuditEvent {
                    timestamp_ms: 1,
                    actor: "test".into(),
                    tier: ActionTier::Tier0ReadOnly,
                    action: "ask".into(),
                    status: "pending",
                }],
                pending_cards: vec![ApprovalCardDraft {
                    incident_id: None,
                    action: crate::policy::Tier2Action::ForceFailover {
                        group_id: "rg-1".into(),
                        target_replica_id: "node-2".into(),
                        reason: "quorum loss".into(),
                    },
                    blast_radius: String::new(),
                    rollback_hint: String::new(),
                    evidence_summary: String::new(),
                    now_ms: 1,
                }],
            },
        }
    }
}
