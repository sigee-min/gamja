//! AutopilotEngine orchestrating Plane 1 (Pure-Rust Decision AI) & Plane 2 (On-Demand LLM Pilot).

mod ask;
mod cards;
mod error;
pub mod outbox;
mod runner;
mod tier2_review;

pub use ask::{AskExecutionPlan, AskOperation, AskReceipt, CompletedAskExecution, PreparedAsk};
pub use error::AutopilotError;

use crate::{
    audit::AuditLog,
    coalescer::{AlertEvent, IncidentCoalescer, MaintenanceConflictGuard, MaintenanceKind},
    config::{AutopilotConfig, Tier2ApprovalMode},
    decision::{
        CircuitBreakerStatus, CoalescedDecisionOutcome, DecisionEngine, DecisionEvalResult,
        DecisionPrescription, HourlyCircuitBreaker, RuleSet, VerificationOutcome,
    },
    persistence::AutopilotDurabilityPort,
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::{ApprovalCardStatus, HumanApprovalCard},
    provider::LlmClient,
    scrubber::{ScrubReport, scrub_json_value, scrub_outbound},
};
use serde::{Deserialize, Serialize};
use std::{collections::VecDeque, fmt::Write as _, sync::Arc};
use tier2_review::{CompletedTier2Reviews, Tier2ReviewPlan};

/// Outcome returned by [`AutopilotEngine::handle_ticket`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketOutcome {
    CoalescedDuplicate {
        incident_id: String,
        suppressed_duplicates: usize,
    },
    SuppressedByMaintenance {
        incident_id: String,
        marker_id: String,
        kind: MaintenanceKind,
    },
    DisabledPreflightOnly {
        incident_id: String,
        evidence: Option<EvidenceBundle>,
        scrub_report: ScrubReport,
    },
    Completed {
        incident_id: String,
        model_used: String,
        escalated_to_deep: bool,
        steps_taken: usize,
        step_cap_reached: bool,
        summary: String,
        executed_tier1: Vec<String>,
        blocked_cards: Vec<HumanApprovalCard>,
        rejected_forbidden_tools: Vec<String>,
        evidence: Option<EvidenceBundle>,
        scrub_report: ScrubReport,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prescription: Option<Box<DecisionPrescription>>,
    },
}

/// Result of Phase 1 (`AutopilotEngine::prepare_ticket`).
pub enum PreparedTicket {
    /// Ticket completed without external LLM review (coalesced, maintenance, Tier-0/1, manual/offline).
    Done(Box<TicketOutcome>),
    /// Tier-2 card(s) issued and ready for unlocked Phase 2 Decision AI LLM review.
    NeedsTier2Review(Box<PendingTicketReview>),
}

/// Owned Phase 2 plan for unlocked Tier-2 LLM review triggered by `handle_ticket`.
pub struct PendingTicketReview {
    incident_id: String,
    eval: DecisionEvalResult,
    scrub_report: ScrubReport,
    review_plan: Tier2ReviewPlan,
}

impl PendingTicketReview {
    /// Phase 2 (Unlocked Async I/O): run Decision AI Tier-2 LLM review calls without holding any lock.
    pub async fn execute_review(self) -> CompletedTicketReview {
        let completed_reviews = self.review_plan.execute().await;
        CompletedTicketReview {
            incident_id: self.incident_id,
            eval: self.eval,
            scrub_report: self.scrub_report,
            completed_reviews,
        }
    }
}

/// Output of Phase 2 (`PendingTicketReview::execute_review`) ready for Phase 3 (`commit_ticket`).
pub struct CompletedTicketReview {
    incident_id: String,
    eval: DecisionEvalResult,
    scrub_report: ScrubReport,
    completed_reviews: CompletedTier2Reviews,
}

/// Result of Phase 1 (`AutopilotEngine::prepare_decide`).
pub enum PreparedDecide {
    /// Decision evaluation completed without external LLM review.
    Done(Box<DecisionEvalResult>),
    /// Tier-2 card(s) issued and ready for unlocked Phase 2 Decision AI LLM review.
    NeedsTier2Review(Box<PendingDecideReview>),
}

/// Owned Phase 2 plan for unlocked Tier-2 LLM review triggered by `decide_now`.
pub struct PendingDecideReview {
    eval: DecisionEvalResult,
    review_plan: Tier2ReviewPlan,
}

impl PendingDecideReview {
    /// Phase 2 (Unlocked Async I/O): run Decision AI Tier-2 LLM review calls without holding any lock.
    pub async fn execute_review(self) -> CompletedDecideReview {
        let completed_reviews = self.review_plan.execute().await;
        CompletedDecideReview {
            eval: self.eval,
            completed_reviews,
        }
    }
}

/// Output of Phase 2 (`PendingDecideReview::execute_review`) ready for Phase 3 (`commit_decide`).
pub struct CompletedDecideReview {
    eval: DecisionEvalResult,
    completed_reviews: CompletedTier2Reviews,
}

/// Outcome returned by [`AutopilotEngine::ask_operator`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorAnswer {
    pub model_used: String,
    pub escalated_to_deep: bool,
    pub steps_taken: usize,
    pub step_cap_reached: bool,
    pub answer: String,
    pub rejected_forbidden_tools: Vec<String>,
    pub blocked_cards: Vec<HumanApprovalCard>,
    pub scrub_report: ScrubReport,
}

/// Result of approving a pending [`HumanApprovalCard`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedCardExecution {
    pub card: HumanApprovalCard,
    pub execution_result: serde_json::Value,
}

/// Maximum number of [`HumanApprovalCard`] entries retained in memory by [`AutopilotEngine`].
pub const MAX_RETAINED_CARDS: usize = 2_048;

/// Core 2-plane AI Ops Harness runtime.
///
/// - Plane 1 (`handle_ticket`, `ingest_ticket`, `decide_now`): pure-Rust deterministic Decision AI
///   (`0` LLM calls for Tier-0/1, works offline with `api_key: None`).
/// - Plane 2 (`ask_operator`): on-demand generative LLM Admin Pilot grounded with active
///   `DecisionPrescription`s & BLAKE3 audit context, with native prescription-feed fallback.
pub struct AutopilotEngine {
    pub(super) client: Arc<LlmClient>,
    coalescer: IncidentCoalescer,
    maintenance: MaintenanceConflictGuard,
    pub(super) decision: DecisionEngine,
    pub(super) audit: AuditLog,
    pub(super) cards: Vec<Arc<HumanApprovalCard>>,
    pub(super) next_card_seq: u64,
    pub(super) backend: Arc<dyn ClusterBackend>,
    pub(super) durability: Option<Arc<dyn AutopilotDurabilityPort>>,
    policy_epoch: Option<u64>,
    revision: u64,
    pub(crate) asks: std::collections::VecDeque<AskReceipt>,
    pub(crate) outbox: Option<outbox::Event>,
    attempt: Option<crate::CommitFence>,
    pub(super) tier2_approval_mode: Tier2ApprovalMode,
    pub(super) circuit_breaker: HourlyCircuitBreaker,
}

impl AutopilotEngine {
    pub fn new(
        config: AutopilotConfig,
        backend: Arc<dyn ClusterBackend>,
    ) -> Result<Self, AutopilotError> {
        Self::create_internal(config, backend, None)
    }

    /// Construct an [`AutopilotEngine`] backed by a durable [`AutopilotDurabilityPort`],
    /// recovering persisted approval cards, prescriptions, and BLAKE3 audit chain on startup.
    pub fn with_durability(
        config: AutopilotConfig,
        backend: Arc<dyn ClusterBackend>,
        durability: Arc<dyn AutopilotDurabilityPort>,
    ) -> Result<Self, AutopilotError> {
        Self::create_internal(config, backend, Some(durability))
    }

    fn create_internal(
        config: AutopilotConfig,
        backend: Arc<dyn ClusterBackend>,
        durability: Option<Arc<dyn AutopilotDurabilityPort>>,
    ) -> Result<Self, AutopilotError> {
        let coalesce_secs = config.coalesce_window_secs;
        let tier2_approval_mode = config.tier2_approval_mode;
        let hourly_cap = config.tier2_max_auto_approvals_per_hour;
        let client = Arc::new(LlmClient::new(config)?);
        let mut engine = Self {
            client,
            coalescer: IncidentCoalescer::new(coalesce_secs),
            maintenance: MaintenanceConflictGuard::new(),
            decision: DecisionEngine::with_builtin_rules(),
            audit: AuditLog::new(),
            cards: Vec::new(),
            next_card_seq: 1,
            backend,
            durability,
            policy_epoch: None,
            revision: 0,
            asks: Default::default(),
            outbox: None,
            attempt: None,
            tier2_approval_mode,
            circuit_breaker: HourlyCircuitBreaker::new(hourly_cap),
        };
        engine.reload_from_durability()?;
        Ok(engine)
    }

    pub fn config(&self) -> &AutopilotConfig {
        self.client.config()
    }

    pub fn is_llm_enabled(&self) -> bool {
        self.client.is_enabled()
    }

    /// Close the write gate until a complete state and cursor refresh succeeds.
    pub fn suspend_writes(&mut self) {
        self.policy_epoch = None;
        self.attempt = None;
    }

    pub fn policy_epoch(&self) -> Option<u64> {
        self.policy_epoch
    }

    pub fn tier2_approval_mode(&self) -> Tier2ApprovalMode {
        self.tier2_approval_mode
    }

    pub fn set_tier2_approval_mode(
        &mut self,
        mode: Tier2ApprovalMode,
    ) -> Result<(), AutopilotError> {
        if let Some(store) = &self.durability {
            self.require_loaded_policy()?;
            let epoch = self.policy_epoch.ok_or_else(|| {
                AutopilotError::Backend("autopilot policy requires active leadership".into())
            })?;
            // Withhold automatic reviews until the subscriber reloads the
            // authoritative selection, including on a lost acknowledgment.
            self.policy_epoch = None;
            self.tier2_approval_mode = Tier2ApprovalMode::ManualOnly;
            store.save_mode(mode).map_err(AutopilotError::Unavailable)?;
            if store
                .verify_replica_fence()
                .map_err(AutopilotError::Unavailable)?
                != epoch
            {
                return Err(AutopilotError::Backend(
                    "autopilot policy epoch changed".into(),
                ));
            }
            self.policy_epoch = Some(epoch);
        }
        self.tier2_approval_mode = mode;
        Ok(())
    }

    pub fn circuit_breaker(&self) -> &HourlyCircuitBreaker {
        &self.circuit_breaker
    }

    pub fn circuit_breaker_status(&self) -> CircuitBreakerStatus {
        self.circuit_breaker.status(now_ms())
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    pub fn set_audit_max_entries(&mut self, max_entries: usize) {
        self.audit.set_max_entries(max_entries);
    }

    pub fn coalescer(&self) -> &IncidentCoalescer {
        &self.coalescer
    }

    pub fn maintenance_guard(&self) -> &MaintenanceConflictGuard {
        &self.maintenance
    }

    pub fn maintenance_guard_mut(&mut self) -> &mut MaintenanceConflictGuard {
        &mut self.maintenance
    }

    pub fn prescriptions(&self) -> &VecDeque<Arc<DecisionPrescription>> {
        self.decision.prescriptions()
    }

    pub fn list_prescriptions(&self) -> Vec<DecisionPrescription> {
        self.decision.list_prescriptions()
    }

    pub fn reload_rules(&mut self, rules: RuleSet) -> Result<usize, AutopilotError> {
        self.decision
            .reload_rules(rules)
            .map_err(AutopilotError::InvalidConfig)
    }

    pub fn approval_cards(&self) -> &[Arc<HumanApprovalCard>] {
        &self.cards
    }

    pub fn pending_cards(&self) -> Vec<&HumanApprovalCard> {
        self.cards
            .iter()
            .map(Arc::as_ref)
            .filter(|c| c.status == ApprovalCardStatus::Pending)
            .collect()
    }

    pub(super) fn prune_cards(&mut self) {
        self.prune_cards_with_limit(MAX_RETAINED_CARDS);
    }

    /// Evict the oldest non-`Pending`/non-`InFlight` approval cards while `self.cards.len() > max_retained`.
    pub fn prune_cards_with_limit(&mut self, max_retained: usize) {
        if self.cards.len() <= max_retained {
            return;
        }
        let mut to_evict = self.cards.len() - max_retained;
        self.cards.retain(|card| {
            if to_evict > 0
                && !matches!(
                    card.status,
                    ApprovalCardStatus::Pending | ApprovalCardStatus::InFlight
                )
            {
                to_evict -= 1;
                false
            } else {
                true
            }
        });
    }

    /// Phase 1 (Short Lock) for `handle_ticket`: coalesce, evaluate Plane 1 rules, and either
    /// finish immediately or return a [`PendingTicketReview`] for unlocked Phase 2 LLM I/O.
    pub async fn prepare_ticket(
        &mut self,
        alert: AlertEvent,
    ) -> Result<PreparedTicket, AutopilotError> {
        self.prepare_event(alert, None).await
    }

    pub async fn prepare_event(
        &mut self,
        alert: AlertEvent,
        position: Option<(u64, u64)>,
    ) -> Result<PreparedTicket, AutopilotError> {
        self.begin_mutation()?;
        if let Some((previous, seq)) = position
            && self.outbox_replay(previous, seq)?
        {
            return Err(AutopilotError::Unavailable(
                "already committed outbox record".into(),
            ));
        }
        let mut dispatch = position.and_then(|(_, seq)| {
            Some(outbox::Dispatch {
                store: self.durability.clone()?,
                fence: self.attempt.clone()?,
                event: outbox::Event {
                    stream: "controller".into(),
                    seq,
                    outcome: outbox::Outcome::InFlight(Vec::new()),
                },
                blocked: false,
            })
        });
        let mut scrub_report = scrub_outbound(&alert.summary).report;
        let (_, details_report) = scrub_json_value(&alert.details);
        scrub_report.merge(&details_report);

        let outcome = self
            .decision
            .process_event(
                crate::decision::CoalescedDecisionContext {
                    alert: &alert,
                    coalescer: &mut self.coalescer,
                    maintenance: &self.maintenance,
                    backend: self.backend.as_ref(),
                    audit: &mut self.audit,
                    cards: &mut self.cards,
                    next_card_seq: &mut self.next_card_seq,
                },
                dispatch.as_mut(),
            )
            .await;
        if let Some(mut gate) = dispatch {
            if gate.blocked || outcome.is_err() {
                self.suspend_writes();
                return Err(AutopilotError::Unavailable(
                    "outcome_unknown: reload outbox reservation".into(),
                ));
            }
            self.revision = gate.fence.revision;
            self.attempt = Some(gate.fence);
            gate.event.outcome = outbox::Outcome::Completed;
            self.outbox = Some(gate.event);
        }
        let outcome = outcome.map_err(AutopilotError::Backend)?;
        if !matches!(outcome, CoalescedDecisionOutcome::Evaluated { .. }) {
            self.persist_engine_state()?;
        }
        match outcome {
            CoalescedDecisionOutcome::CoalescedDuplicate {
                incident_id,
                suppressed_duplicates,
            } => Ok(PreparedTicket::Done(Box::new(
                TicketOutcome::CoalescedDuplicate {
                    incident_id,
                    suppressed_duplicates,
                },
            ))),
            CoalescedDecisionOutcome::SuppressedByMaintenance {
                incident_id,
                marker_id,
                kind,
                ..
            } => Ok(PreparedTicket::Done(Box::new(
                TicketOutcome::SuppressedByMaintenance {
                    incident_id,
                    marker_id,
                    kind,
                },
            ))),
            CoalescedDecisionOutcome::Evaluated {
                incident_id,
                mut eval,
            } => {
                let review_now_ms = eval.prescription.created_at_ms;
                if let Some(mut review_plan) =
                    self.prepare_tier2_reviews(&mut eval, review_now_ms).await
                {
                    self.prune_cards();
                    self.persist_engine_state()?;
                    review_plan.ctx.attempt = self.attempt.clone();
                    return Ok(PreparedTicket::NeedsTier2Review(Box::new(
                        PendingTicketReview {
                            incident_id,
                            eval,
                            scrub_report,
                            review_plan,
                        },
                    )));
                }
                self.prune_cards();
                self.persist_engine_state()?;
                Ok(PreparedTicket::Done(Box::new(
                    build_completed_ticket_outcome(incident_id, eval, scrub_report),
                )))
            }
        }
    }

    /// Phase 3 (Short Lock) for `handle_ticket`: re-validate mode/card/circuit-breaker and commit.
    pub async fn commit_ticket(
        &mut self,
        completed: CompletedTicketReview,
    ) -> Result<TicketOutcome, AutopilotError> {
        let CompletedTicketReview {
            incident_id,
            mut eval,
            scrub_report,
            completed_reviews,
        } = completed;
        self.commit_tier2_reviews(&mut eval, completed_reviews)
            .await?;
        self.persist_engine_state()?;
        Ok(build_completed_ticket_outcome(
            incident_id,
            eval,
            scrub_report,
        ))
    }

    /// Process an incoming operational alert deterministically through Plane 1 Decision AI
    /// (Coalescer -> Maintenance Guard -> Pre-Flight Playbook -> Feature Extraction -> Rule Engine
    /// -> PolicyGate -> Tier-1 Exec/Verify/Rollback or Tier-2 Approval Card -> BLAKE3 Audit).
    /// Makes ZERO LLM calls for Tier-0/Tier-1 rules even when an LLM provider is configured.
    pub async fn handle_ticket(
        &mut self,
        alert: AlertEvent,
    ) -> Result<TicketOutcome, AutopilotError> {
        match self.prepare_ticket(alert).await? {
            PreparedTicket::Done(outcome) => Ok(*outcome),
            PreparedTicket::NeedsTier2Review(pending) => {
                let completed = (*pending).execute_review().await;
                self.commit_ticket(completed).await
            }
        }
    }

    /// Alias for [`AutopilotEngine::handle_ticket`] matching ticket ingestion terminology.
    pub async fn ingest_ticket(
        &mut self,
        alert: AlertEvent,
    ) -> Result<TicketOutcome, AutopilotError> {
        self.handle_ticket(alert).await
    }

    /// Phase 1 (Short Lock) for `decide_now`: run Plane 1 rule evaluation and either finish
    /// immediately or return a [`PendingDecideReview`] for unlocked Phase 2 LLM I/O.
    pub async fn prepare_decide(
        &mut self,
        alert: AlertEvent,
    ) -> Result<PreparedDecide, AutopilotError> {
        self.begin_mutation()?;
        let incident_id = if alert.event_id.trim().is_empty() {
            format!("decide-{}", alert.timestamp_ms)
        } else {
            format!("decide-{}", alert.event_id)
        };
        let review_now_ms = alert.timestamp_ms;
        let mut eval = self
            .decision
            .evaluate_alert(crate::decision::EvaluateAlertContext {
                alert: &alert,
                incident_id: &incident_id,
                snapshot: None,
                maintenance: &self.maintenance,
                backend: self.backend.as_ref(),
                audit: &mut self.audit,
                cards: &mut self.cards,
                next_card_seq: &mut self.next_card_seq,
            })
            .await
            .map_err(AutopilotError::Backend)?;
        if let Some(mut review_plan) = self.prepare_tier2_reviews(&mut eval, review_now_ms).await {
            self.prune_cards();
            self.persist_engine_state()?;
            review_plan.ctx.attempt = self.attempt.clone();
            return Ok(PreparedDecide::NeedsTier2Review(Box::new(
                PendingDecideReview { eval, review_plan },
            )));
        }
        self.prune_cards();
        self.persist_engine_state()?;
        Ok(PreparedDecide::Done(Box::new(eval)))
    }

    /// Phase 3 (Short Lock) for `decide_now`: re-validate mode/card/circuit-breaker and commit.
    pub async fn commit_decide(
        &mut self,
        completed: CompletedDecideReview,
    ) -> Result<DecisionEvalResult, AutopilotError> {
        let CompletedDecideReview {
            mut eval,
            completed_reviews,
        } = completed;
        self.commit_tier2_reviews(&mut eval, completed_reviews)
            .await?;
        self.persist_engine_state()?;
        Ok(eval)
    }

    /// Immediately evaluate an alert via Plane 1 [`DecisionEngine`] (bypasses 60s coalescer dedup
    /// for on-demand `POST /v1/autopilot/decide`, while still enforcing `MaintenanceConflictGuard`
    /// and `PolicyGate`). Makes ZERO LLM calls for Tier-0/Tier-1 rules; runs Decision AI review
    /// on newly emitted Tier-2 cards according to [`Tier2ApprovalMode`].
    pub async fn decide_now(
        &mut self,
        alert: AlertEvent,
    ) -> Result<DecisionEvalResult, AutopilotError> {
        match self.prepare_decide(alert).await? {
            PreparedDecide::Done(eval) => Ok(*eval),
            PreparedDecide::NeedsTier2Review(pending) => {
                let completed = (*pending).execute_review().await;
                self.commit_decide(completed).await
            }
        }
    }
}

fn build_completed_ticket_outcome(
    incident_id: String,
    eval: DecisionEvalResult,
    scrub_report: ScrubReport,
) -> TicketOutcome {
    let summary = format_prescription_summary(&eval.prescription);
    TicketOutcome::Completed {
        incident_id,
        model_used: "native-decision-engine".to_owned(),
        escalated_to_deep: false,
        steps_taken: 0,
        step_cap_reached: false,
        summary,
        executed_tier1: eval.executed_tier1,
        blocked_cards: eval.blocked_cards,
        rejected_forbidden_tools: Vec::new(),
        evidence: eval.evidence,
        scrub_report,
        prescription: Some(Box::new(eval.prescription)),
    }
}

fn format_prescription_summary(rx: &DecisionPrescription) -> String {
    let mut out = format!(
        "[{}] {} ({}): {} -> {} [status={:?}]",
        rx.prescription_id, rx.title, rx.rule_id, rx.root_cause, rx.recommended_action, rx.status
    );
    if let Some(VerificationOutcome::RolledBack { reason }) = &rx.verification {
        let _ = write!(out, " (rolled back: {reason})");
    }
    if let Some(card_id) = &rx.approval_card_id {
        let _ = write!(out, " | approve via: confirm {card_id}");
    }
    out
}

/// Current UNIX timestamp in milliseconds.
pub use model::time::now_ms;

#[cfg(test)]
mod test_support {
    use crate::{
        playbooks::{BoxFuture, ClusterBackend},
        policy::{Tier0Tool, Tier1Action, Tier2Action},
    };

    pub(super) struct NoopBackend;
    impl ClusterBackend for NoopBackend {
        fn execute_tier0<'a>(
            &'a self,
            _: &'a Tier0Tool,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn execute_tier1<'a>(
            &'a self,
            _: &'a Tier1Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
        fn execute_tier2_approved<'a>(
            &'a self,
            _: &'a Tier2Action,
            _: &'a crate::playbooks::ExecutionContext,
        ) -> BoxFuture<'a, Result<serde_json::Value, String>> {
            Box::pin(async { Ok(serde_json::json!({})) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{test_support::NoopBackend, *};
    use crate::policy::Tier2Action;

    async fn advisory_engine() -> (AutopilotEngine, AlertEvent) {
        let mut engine =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        let event = AlertEvent {
            event_id: "brief".into(),
            cluster: "cluster".into(),
            zone: "zone".into(),
            subject: "node".into(),
            event_type: "custom.observation".into(),
            severity: Default::default(),
            timestamp_ms: 1234,
            summary: String::new(),
            details: serde_json::Value::Null,
        };
        engine.decide_now(event.clone()).await.unwrap();
        (engine, event)
    }

    #[tokio::test]
    async fn grounded_brief_reads_eight_newest_across_wrap() {
        let (mut engine, event) = advisory_engine().await;
        for _ in 2..=514 {
            engine.decide_now(event.clone()).await.unwrap();
        }
        let history = engine.prescriptions();
        assert_eq!(history.as_slices().1.len(), 2);
        let brief = runner::build_grounded_native_context(history, &[], engine.audit_log());
        let ids: Vec<_> = brief
            .lines()
            .filter_map(|line| line.strip_prefix("- id=")?.split_whitespace().next())
            .collect();
        assert_eq!(
            ids,
            [
                "rx-000514",
                "rx-000513",
                "rx-000512",
                "rx-000511",
                "rx-000510",
                "rx-000509",
                "rx-000508",
                "rx-000507"
            ]
        );
        assert!(!brief.contains("rx-000506"));
    }

    #[tokio::test]
    async fn discarded_maximum_exhausts_prescription_ids_without_mutation() {
        let (mut engine, event) = advisory_engine().await;
        let template = engine.prescriptions()[0].as_ref().clone();
        let restored = std::iter::once(u64::MAX)
            .chain(1..=512)
            .map(|id| DecisionPrescription {
                prescription_id: format!("rx-{id:06}"),
                ..template.clone()
            })
            .collect();
        engine.decision.restore_history(restored);
        let retained = engine.list_prescriptions();
        assert_eq!(retained.len(), 512);
        assert_eq!(retained[0].prescription_id, "rx-000001");
        let audit_len = engine.audit_log().len();
        for err in [
            engine.prepare_decide(event.clone()).await.err(),
            engine.prepare_ticket(event.clone()).await.err(),
        ] {
            assert_eq!(
                err,
                Some(AutopilotError::Backend(
                    "prescription ID sequence exhausted".into()
                ))
            );
        }
        assert_eq!(engine.list_prescriptions(), retained);
        assert_eq!(engine.audit_log().len(), audit_len);

        engine.decision.restore_history(vec![DecisionPrescription {
            prescription_id: format!("rx-{}", u64::MAX - 1),
            ..template
        }]);
        let last = engine.decide_now(event.clone()).await.unwrap();
        assert_eq!(
            last.prescription.prescription_id,
            format!("rx-{}", u64::MAX)
        );
        assert!(engine.decide_now(event).await.is_err());
    }

    fn card(id: &str, status: ApprovalCardStatus, ts: u64) -> HumanApprovalCard {
        HumanApprovalCard {
            card_id: id.into(),
            incident_id: Some(format!("inc-{id}")),
            action: Tier2Action::ForceFailover {
                group_id: "g1".into(),
                target_replica_id: "r2".into(),
                reason: "t".into(),
            },
            action_name: "ForceFailover".into(),
            blast_radius: "g".into(),
            rollback_hint: "fb".into(),
            evidence_summary: "t".into(),
            status,
            created_at_ms: ts,
            decided_at_ms: (status != ApprovalCardStatus::Pending).then_some(ts + 1),
            decided_by: None,
            decision_reason: None,
            dossier: None,
            ai_review: None,
        }
    }

    #[test]
    fn prune_cards_evicts_oldest_decided_while_preserving_pending() {
        let mut eng =
            AutopilotEngine::new(AutopilotConfig::default(), Arc::new(NoopBackend)).unwrap();
        use ApprovalCardStatus as S;
        eng.cards = vec![
            card("c-0-pending", S::Pending, 1),
            card("c-1-approved", S::Approved, 2),
            card("c-2-rejected", S::Rejected, 3),
            card("c-3-pending", S::Pending, 4),
            card("c-4-approved", S::Approved, 5),
        ]
        .into_iter()
        .map(Arc::new)
        .collect();
        eng.prune_cards_with_limit(3);
        let ids: Vec<_> = eng
            .approval_cards()
            .iter()
            .map(|c| c.card_id.as_str())
            .collect();
        assert_eq!(ids, ["c-0-pending", "c-3-pending", "c-4-approved"]);

        eng.cards = (0..MAX_RETAINED_CARDS)
            .map(|i| {
                card(
                    &format!("card-{i:04}"),
                    if i == 10 || i == 500 {
                        S::Pending
                    } else if i % 2 == 0 {
                        S::Approved
                    } else {
                        S::Rejected
                    },
                    i as u64,
                )
            })
            .map(Arc::new)
            .collect();
        eng.cards.push(card("card-extra", S::Pending, 9_999).into());
        eng.reject_card("card-extra", "alice", "superseded", 10_000)
            .unwrap();
        assert_eq!(eng.approval_cards().len(), MAX_RETAINED_CARDS);
        assert!(
            eng.approval_cards()
                .iter()
                .all(|c| c.card_id != "card-0000")
        );
        assert_eq!(
            eng.pending_cards()
                .iter()
                .map(|c| c.card_id.as_str())
                .collect::<Vec<_>>(),
            ["card-0010", "card-0500"]
        );
    }
}

#[cfg(test)]
mod error_mapping_tests {
    use super::AutopilotError;
    use model::{Error, ErrorKind};

    #[test]
    fn autopilot_errors_map_to_model_kinds_and_keep_messages() {
        let cases = [
            (
                AutopilotError::InvalidConfig("bad tier".into()),
                ErrorKind::InvalidArgument,
                Some("invalid autopilot config: bad tier"),
            ),
            (
                AutopilotError::LlmDisabled,
                ErrorKind::InvalidArgument,
                Some("autopilot LLM execution is disabled"),
            ),
            (
                AutopilotError::CardNotFound("c1".into()),
                ErrorKind::NotFound,
                None,
            ),
            (
                AutopilotError::CardAlreadyDecided("c1".into()),
                ErrorKind::Conflict,
                Some("approval card already decided"),
            ),
        ];
        for (src, kind, msg) in cases {
            let err = Error::from(src);
            assert_eq!(err.kind(), kind);
            assert_eq!(err.message(), msg);
        }
        for src in [
            AutopilotError::Provider("upstream 500".into()),
            AutopilotError::Backend("upstream 500".into()),
        ] {
            let err = Error::from(src);
            assert_eq!(err.kind(), ErrorKind::Backend);
            assert!(err.to_string().contains("upstream 500"));
        }
    }

    #[test]
    fn provider_errors_lift_into_engine_errors() {
        use crate::provider::ProviderError;
        assert_eq!(
            AutopilotError::from(ProviderError::Config("no model".into())),
            AutopilotError::InvalidConfig("no model".into())
        );
        assert_eq!(
            AutopilotError::from(ProviderError::Disabled),
            AutopilotError::Provider("autopilot LLM execution is disabled".into())
        );
        assert_eq!(
            AutopilotError::from(ProviderError::Http("503".into())),
            AutopilotError::Provider("autopilot HTTP error: 503".into())
        );
    }
}
