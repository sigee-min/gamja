//! Decision AI Tier-2 OpenRouter JSON review, circuit-breaker gating, and safe fallbacks.
//!
//! Decomposed into 3-phase Snapshot-Release-Commit:
//! - Phase 1 (`prepare_tier2_reviews`): short lock, build scrubbed review messages + clone `Arc<LlmClient>`.
//! - Phase 2 (`Tier2ReviewPlan::execute`): unlocked async `complete_tier` LLM HTTP calls.
//! - Phase 3 (`commit_tier2_reviews`): short lock, re-validate mode/card state/circuit breaker & apply.

use super::AutopilotEngine;
use crate::{
    audit::AuditLog,
    config::Tier2ApprovalMode,
    decision::{
        DecisionEvalResult, DecisionPrescription, PrescriptionStatus, ReviewVerdict, Tier2AiReview,
        build_tier2_review_messages, parse_tier2_review_response,
    },
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard},
    provider::{ChatMessage, LlmClient, ModelTier},
    scrubber::scrub_outbound,
};
use std::sync::Arc;

#[derive(Clone)]
pub(super) struct ReviewContext {
    pub(super) attempt: Option<crate::CommitFence>,
    mode: Tier2ApprovalMode,
    model: String,
    actor: String,
    min_confidence: u8,
    now_ms: u64,
}

struct ReviewFetchError {
    reasoning: String,
    fallback_reason: &'static str,
    audit_detail: String,
}

struct Tier2ReviewJob {
    card_index: usize,
    card_id: String,
    evidence_hash: String,
    messages: Vec<ChatMessage>,
}

/// Owned Phase 2 plan for unlocked Tier-2 Decision AI LLM review calls.
pub(super) struct Tier2ReviewPlan {
    client: Arc<LlmClient>,
    store: Option<Arc<dyn crate::AutopilotDurabilityPort>>,
    pub(super) ctx: ReviewContext,
    jobs: Vec<Tier2ReviewJob>,
}

struct CompletedCardReview {
    card_index: usize,
    card_id: String,
    evidence_hash: String,
    result: Result<Tier2AiReview, ReviewFetchError>,
}

/// Phase 2 output ready for Phase 3 re-validation and commit under a short engine lock.
pub(super) struct CompletedTier2Reviews {
    ctx: ReviewContext,
    reviews: Vec<CompletedCardReview>,
    stale: bool,
}

#[cfg(test)]
impl super::PendingDecideReview {
    pub(crate) fn approving_review(&self) -> super::CompletedDecideReview {
        let plan = &self.review_plan;
        let ctx = &plan.ctx;
        super::CompletedDecideReview {
            eval: self.eval.clone(),
            completed_reviews: CompletedTier2Reviews {
                ctx: ctx.clone(),
                stale: false,
                reviews: plan
                    .jobs
                    .iter()
                    .map(|job| CompletedCardReview {
                        card_index: job.card_index,
                        card_id: job.card_id.clone(),
                        evidence_hash: job.evidence_hash.clone(),
                        result: Ok(Tier2AiReview {
                            decision: ReviewVerdict::Approve,
                            confidence_pct: 100,
                            reasoning: "approved".into(),
                            risk_checks: vec![],
                            model: ctx.model.clone(),
                            actor: ctx.actor.clone(),
                            evidence_hash: job.evidence_hash.clone(),
                            fallback_reason: None,
                        }),
                    })
                    .collect(),
            },
        }
    }
}

impl Tier2ReviewPlan {
    /// Phase 2 (Unlocked Async I/O): invoke `LlmClient::complete_tier` without holding any lock.
    pub(super) async fn execute(self) -> CompletedTier2Reviews {
        let mut reviews = Vec::with_capacity(self.jobs.len());
        for job in self.jobs {
            if let Some(store) = &self.store {
                let store = Arc::clone(store);
                let attempt = self.ctx.attempt.clone();
                let valid = tokio::task::spawn_blocking(move || {
                    attempt.is_some_and(|expected| store.capture(expected.revision) == Ok(expected))
                })
                .await;
                if !matches!(valid, Ok(true)) {
                    return CompletedTier2Reviews {
                        ctx: self.ctx,
                        reviews: Vec::new(),
                        stale: true,
                    };
                }
            }
            let result =
                fetch_and_parse_review(&self.client, &job.messages, &job.evidence_hash, &self.ctx)
                    .await;
            reviews.push(CompletedCardReview {
                card_index: job.card_index,
                card_id: job.card_id,
                evidence_hash: job.evidence_hash,
                result,
            });
        }
        CompletedTier2Reviews {
            ctx: self.ctx,
            reviews,
            stale: false,
        }
    }
}

async fn fetch_and_parse_review(
    client: &LlmClient,
    messages: &[ChatMessage],
    evidence_hash: &str,
    ctx: &ReviewContext,
) -> Result<Tier2AiReview, ReviewFetchError> {
    let resp = client
        .complete_tier(ModelTier::Deep, messages, true)
        .await
        .map_err(|err| {
            let clean_err = scrub_outbound(&err.to_string()).sanitized;
            ReviewFetchError {
                reasoning: format!(
                    "Decision AI review call failed ({clean_err}); awaiting human operator approval"
                ),
                fallback_reason: "llm_error",
                audit_detail: format!(
                    "evidence_hash={evidence_hash} reason=llm_error error={clean_err}"
                ),
            }
        })?
        .0;

    let raw_content = resp
        .choices
        .into_iter()
        .next()
        .and_then(|c| c.message.content)
        .unwrap_or_default();

    parse_tier2_review_response(&raw_content, &ctx.model, &ctx.actor, evidence_hash)
    .map_err(|parse_err| {
        let clean_err = scrub_outbound(&parse_err).sanitized;
        ReviewFetchError {
            reasoning: format!(
                "Decision AI review JSON invalid ({clean_err}); awaiting human operator approval"
            ),
            fallback_reason: "invalid_json",
            audit_detail: format!(
                "evidence_hash={evidence_hash} reason=invalid_json error={clean_err}"
            ),
        }
    })
}

impl AutopilotEngine {
    pub(super) fn require_loaded_policy(&self) -> Result<(), super::AutopilotError> {
        if let Some(store) = &self.durability
            && (self.policy_epoch.is_none() || self.policy_epoch != store.held_epoch())
        {
            return Err(super::AutopilotError::Unavailable(
                "autopilot policy reload pending".into(),
            ));
        }
        Ok(())
    }

    /// Phase 1 (Short Lock): inspect emitted Tier-2 cards, handle immediate air-gapped fallback,
    /// or return an owned [`Tier2ReviewPlan`] for unlocked Phase 2 LLM I/O.
    pub(super) async fn prepare_tier2_reviews(
        &mut self,
        eval: &mut DecisionEvalResult,
        now_ms: u64,
    ) -> Option<Tier2ReviewPlan> {
        if eval.blocked_cards.is_empty()
            || self.tier2_approval_mode == Tier2ApprovalMode::ManualOnly
        {
            return None;
        }

        let cfg = self.client.config().clone();
        let ctx = ReviewContext {
            attempt: self.attempt.clone(),
            mode: self.tier2_approval_mode,
            model: cfg.deep_model.clone(),
            actor: AuditLog::decision_ai_actor(cfg.provider, &cfg.deep_model),
            min_confidence: cfg.tier2_auto_approve_min_confidence,
            now_ms,
        };

        if !self.is_llm_enabled() {
            if ctx.mode == Tier2ApprovalMode::AutoApprove {
                for card in &mut eval.blocked_cards {
                    let Some(dossier) = card.dossier.as_ref() else {
                        continue;
                    };
                    let evidence_hash = dossier.evidence_hash.clone();
                    let fallback = make_fallback_review(
                        &ctx.model,
                        &ctx.actor,
                        &evidence_hash,
                        "Decision AI LLM unconfigured (air-gapped); awaiting human operator approval",
                        "llm_unconfigured",
                    );
                    let detail = format!("evidence_hash={evidence_hash} reason=llm_unconfigured");
                    self.attach_review_and_audit(
                        card,
                        &mut eval.prescription,
                        fallback,
                        &ctx,
                        "fallback_pending_human",
                        detail,
                    );
                }
            }
            return None;
        }

        let rule_id = &eval.prescription.rule_id;
        let title = &eval.prescription.title;
        let mut jobs = Vec::with_capacity(eval.blocked_cards.len());
        for (card_index, card) in eval.blocked_cards.iter().enumerate() {
            let Some(dossier) = card.dossier.as_ref() else {
                continue;
            };
            let messages = build_tier2_review_messages(&card.action, rule_id, title, dossier);
            jobs.push(Tier2ReviewJob {
                card_index,
                card_id: card.card_id.clone(),
                evidence_hash: dossier.evidence_hash.clone(),
                messages,
            });
        }
        if jobs.is_empty() {
            return None;
        }

        Some(Tier2ReviewPlan {
            client: Arc::clone(&self.client),
            store: self.durability.clone(),
            ctx,
            jobs,
        })
    }

    /// Phase 3 (Short Lock): re-validate current `tier2_approval_mode`, pending card status,
    /// and `HourlyCircuitBreaker`, then commit review outcomes and audit entries.
    pub(super) async fn commit_tier2_reviews(
        &mut self,
        eval: &mut DecisionEvalResult,
        completed: CompletedTier2Reviews,
    ) -> Result<(), super::AutopilotError> {
        if completed.stale {
            return Err(super::AutopilotError::Unavailable(
                "stale Tier-2 work".into(),
            ));
        }
        self.validate_attempt(&completed.ctx.attempt)?;
        self.attempt = completed.ctx.attempt.clone();
        let current_mode = self.tier2_approval_mode;
        if current_mode == Tier2ApprovalMode::ManualOnly {
            self.sync_eval_from_stored_state(eval);
            self.prune_cards();
            return Ok(());
        }

        let mut ctx = completed.ctx;
        ctx.mode = current_mode;

        for item in completed.reviews {
            self.validate_attempt(&self.attempt)?;
            let Some(card) = eval.blocked_cards.get_mut(item.card_index) else {
                continue;
            };
            // Re-validate card is still Pending (human operator may have decided it while LLM was in-flight).
            if !self.is_card_still_pending(&item.card_id) {
                if let Some(stored) = self.cards.iter().find(|c| c.card_id == item.card_id) {
                    *card = stored.as_ref().clone();
                }
                self.sync_prescription_from_history(&mut eval.prescription);
                continue;
            }

            let review = match item.result {
                Ok(parsed) => parsed,
                Err(err) => {
                    let fallback = make_fallback_review(
                        &ctx.model,
                        &ctx.actor,
                        &item.evidence_hash,
                        &err.reasoning,
                        err.fallback_reason,
                    );
                    self.attach_review_and_audit(
                        card,
                        &mut eval.prescription,
                        fallback,
                        &ctx,
                        "fallback_pending_human",
                        err.audit_detail,
                    );
                    continue;
                }
            };

            if ctx.mode == Tier2ApprovalMode::Advisory {
                let detail = format_review_audit_detail(&item.evidence_hash, &review, None);
                self.attach_review_and_audit(
                    card,
                    &mut eval.prescription,
                    review,
                    &ctx,
                    "advisory_review_attached",
                    detail,
                );
                continue;
            }

            self.apply_review_verdict(
                card,
                &mut eval.prescription,
                review,
                &item.evidence_hash,
                &ctx,
            )
            .await?;
        }

        self.prune_cards();
        Ok(())
    }

    fn is_card_still_pending(&self, card_id: &str) -> bool {
        self.cards
            .iter()
            .any(|c| c.card_id == card_id && c.status == ApprovalCardStatus::Pending)
    }

    fn sync_eval_from_stored_state(&self, eval: &mut DecisionEvalResult) {
        for card in &mut eval.blocked_cards {
            if let Some(stored) = self.cards.iter().find(|c| c.card_id == card.card_id) {
                *card = stored.as_ref().clone();
            }
        }
        self.sync_prescription_from_history(&mut eval.prescription);
    }

    fn sync_prescription_from_history(&self, prescription: &mut DecisionPrescription) {
        if let Some(stored) = self
            .decision
            .prescriptions()
            .iter()
            .rev()
            .find(|rx| rx.prescription_id == prescription.prescription_id)
        {
            prescription.status = stored.status;
            prescription.ai_review = stored.ai_review.clone();
        }
    }

    async fn apply_review_verdict(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        mut review: Tier2AiReview,
        evidence_hash: &str,
        ctx: &ReviewContext,
    ) -> Result<(), super::AutopilotError> {
        match review.decision {
            ReviewVerdict::Approve if review.confidence_pct >= ctx.min_confidence => {
                self.try_auto_approve_card(card, prescription, review, evidence_hash, ctx)
                    .await?;
            }
            ReviewVerdict::Approve => {
                let reason = format!(
                    "low_confidence:{}<{}",
                    review.confidence_pct, ctx.min_confidence
                );
                review.fallback_reason = Some(reason.clone());
                let detail = format_review_audit_detail(evidence_hash, &review, Some(&reason));
                self.attach_review_and_audit(
                    card,
                    prescription,
                    review,
                    ctx,
                    "escalated_low_confidence",
                    detail,
                );
            }
            ReviewVerdict::EscalateToHuman => {
                review.fallback_reason = Some("escalate_to_human".to_owned());
                let detail =
                    format_review_audit_detail(evidence_hash, &review, Some("escalate_to_human"));
                self.attach_review_and_audit(
                    card,
                    prescription,
                    review,
                    ctx,
                    "escalated_to_human",
                    detail,
                );
            }
            ReviewVerdict::Reject => {
                let card_id = card.card_id.clone();
                self.store_card_review(&card_id, review.clone());
                let rejected_card = self.reject_card_with_actor(
                    &card_id,
                    &ctx.actor,
                    &review.reasoning,
                    ctx.now_ms,
                )?;
                *card = rejected_card;
                prescription.status = PrescriptionStatus::Rejected;
                prescription.ai_review = Some(review);
            }
        }
        Ok(())
    }

    async fn try_auto_approve_card(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        mut review: Tier2AiReview,
        evidence_hash: &str,
        ctx: &ReviewContext,
    ) -> Result<(), super::AutopilotError> {
        let card_id = card.card_id.clone();
        let mut reservation = self.circuit_breaker.clone();
        match reservation.reserve(Some(&card_id), super::now_ms()) {
            Ok(_) => {
                self.store_card_review(&card_id, review.clone());
                match self
                    .approve_card_with_actor(
                        &card_id,
                        reservation,
                        &ctx.actor,
                        &review.reasoning,
                        ctx.now_ms,
                    )
                    .await
                {
                    Ok(exec) => {
                        *card = exec.card;
                        prescription.status = PrescriptionStatus::Approved;
                        prescription.ai_review = Some(review);
                    }
                    Err(err @ super::AutopilotError::Unavailable(_)) => return Err(err),
                    Err(err) => {
                        let clean_err = scrub_outbound(&err.to_string()).sanitized;
                        review.fallback_reason = Some(format!("backend_error:{clean_err}"));
                        let detail = format_review_audit_detail(
                            evidence_hash,
                            &review,
                            Some("backend_error"),
                        );
                        self.attach_review_and_audit(
                            card,
                            prescription,
                            review,
                            ctx,
                            "fallback_pending_human",
                            detail,
                        );
                        if let Some(stored) = self.cards.iter().find(|c| c.card_id == card_id) {
                            *card = stored.as_ref().clone();
                        }
                        self.sync_prescription_from_history(prescription);
                    }
                }
            }
            Err(breaker) => {
                let reason = format!(
                    "circuit_breaker_tripped:{}/{}",
                    breaker.count, breaker.limit
                );
                review.fallback_reason = Some(reason.clone());
                let detail = format_review_audit_detail(evidence_hash, &review, Some(&reason));
                self.attach_review_and_audit(
                    card,
                    prescription,
                    review,
                    ctx,
                    "circuit_breaker_tripped",
                    detail,
                );
            }
        }
        Ok(())
    }

    fn attach_review_and_audit(
        &mut self,
        card: &mut HumanApprovalCard,
        prescription: &mut DecisionPrescription,
        review: Tier2AiReview,
        ctx: &ReviewContext,
        audit_outcome: &str,
        audit_detail: String,
    ) {
        self.store_card_review(&card.card_id, review.clone());
        card.ai_review = Some(review.clone());
        prescription.ai_review = Some(review);
        self.audit.append_with_detail(
            ctx.now_ms,
            ctx.actor.as_str(),
            ActionTier::Tier2HumanApprovalRequired,
            card.action_name.as_str(),
            audit_outcome,
            audit_detail,
        );
    }

    fn store_card_review(&mut self, card_id: &str, review: Tier2AiReview) {
        if let Some(stored) = self.cards.iter_mut().find(|c| c.card_id == card_id) {
            Arc::make_mut(stored).ai_review = Some(review.clone());
        }
        self.decision.attach_card_review(card_id, review);
    }
}

fn make_fallback_review(
    model: &str,
    actor: &str,
    evidence_hash: &str,
    reasoning: &str,
    fallback_reason: &str,
) -> Tier2AiReview {
    Tier2AiReview {
        decision: ReviewVerdict::EscalateToHuman,
        confidence_pct: 0,
        reasoning: scrub_outbound(reasoning).sanitized,
        risk_checks: vec![fallback_reason.to_owned()],
        model: model.to_owned(),
        actor: actor.to_owned(),
        evidence_hash: evidence_hash.to_owned(),
        fallback_reason: Some(fallback_reason.to_owned()),
    }
}

pub(super) fn format_review_audit_detail(
    evidence_hash: &str,
    review: &Tier2AiReview,
    extra_reason: Option<&str>,
) -> String {
    match extra_reason {
        Some(reason) => format!(
            "evidence_hash={evidence_hash} confidence_pct={} reason={reason} reasoning={}",
            review.confidence_pct, review.reasoning
        ),
        None => format!(
            "evidence_hash={evidence_hash} confidence_pct={} reasoning={}",
            review.confidence_pct, review.reasoning
        ),
    }
}
