//! Tier-2 [`HumanApprovalCard`] approval/rejection execution and BLAKE3 audit recording.

use super::{
    ApprovedCardExecution, AutopilotEngine, AutopilotError,
    tier2_review::format_review_audit_detail,
};
use crate::{
    audit::AuditLog,
    playbooks::ExecutionContext,
    policy::{ActionTier, ApprovalCardStatus, HumanApprovalCard, check_maintenance_gate},
};
use std::sync::Arc;

struct CardDecisionParams<'a> {
    card_id: &'a str,
    decided_by: &'a str,
    audit_actor: &'a str,
    reason: &'a str,
    audit_status: &'a str,
    audit_detail: Option<String>,
    now_ms: u64,
}

impl HumanApprovalCard {
    pub(crate) fn sequence(&self) -> Option<u64> {
        self.card_id.strip_prefix("card-")?.parse().ok()
    }

    pub(crate) fn is_resolved(&self) -> bool {
        matches!(
            self.status,
            ApprovalCardStatus::Approved | ApprovalCardStatus::Rejected
        )
    }
}

impl AutopilotEngine {
    /// Restore policy, cards, prescriptions and audit together. The platform store
    /// persists the configured mode during first lease acquisition.
    pub fn reload_from_durability(&mut self) -> Result<(), AutopilotError> {
        let Some(store) = &self.durability else {
            return Ok(());
        };
        self.policy_epoch = None;
        let epoch = store.held_epoch();
        let mode = store
            .load_mode()
            .map_err(AutopilotError::Backend)?
            .unwrap_or(self.config().tier2_approval_mode);
        let (revision, state) = store
            .load_engine_state()
            .map_err(AutopilotError::Backend)?
            .unwrap_or_default();
        self.attempt = None;
        self.revision = revision;
        self.asks = state.asks;
        self.outbox = state.outbox;
        self.coalescer =
            crate::coalescer::IncidentCoalescer::new(self.config().coalesce_window_secs);
        let (restored, status) = AuditLog::from_persisted_with_status(
            state.audit_entries,
            state.audit_checkpoint,
            self.audit.max_entries(),
        );
        status.map_err(|e| AutopilotError::Backend(format!("corrupt persisted audit log: {e}")))?;
        let min_next_seq = state
            .cards
            .iter()
            .filter_map(HumanApprovalCard::sequence)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        // A missing snapshot is virgin. Older snapshots cannot prove consumption.
        self.circuit_breaker.window = state.approval_window.unwrap_or_else(|| {
            if revision == 0 {
                Default::default()
            } else {
                crate::decision::review::ApprovalWindow::unknown(super::now_ms())
            }
        });
        self.cards = state.cards.into_iter().map(Arc::new).collect();
        self.next_card_seq = state.next_card_seq.max(min_next_seq).max(1);
        self.decision.restore_history(state.prescriptions);
        self.tier2_approval_mode = mode;
        self.policy_epoch = epoch;
        self.audit = restored;
        Ok(())
    }

    pub fn require_leader(&self) -> Result<(), AutopilotError> {
        self.require_loaded_policy()?;
        if let Some(store) = &self.durability {
            let epoch = store
                .verify_replica_fence()
                .map_err(AutopilotError::Unavailable)?;
            if Some(epoch) != self.policy_epoch {
                return Err(AutopilotError::Unavailable("policy reload pending".into()));
            }
        }
        Ok(())
    }

    pub(super) fn begin_mutation(&mut self) -> Result<(), AutopilotError> {
        self.require_loaded_policy()?;
        if let Some(store) = &self.durability {
            let fence = store
                .capture(self.revision)
                .map_err(AutopilotError::Unavailable)?;
            if Some(fence.epoch.get()) != self.policy_epoch {
                return Err(AutopilotError::Unavailable("policy reload pending".into()));
            }
            self.attempt = Some(fence);
        }
        Ok(())
    }

    pub(super) fn validate_attempt(
        &self,
        attempt: &Option<crate::CommitFence>,
    ) -> Result<(), AutopilotError> {
        self.require_loaded_policy()?;
        if let Some(store) = &self.durability {
            let current = store
                .capture(self.revision)
                .map_err(AutopilotError::Unavailable)?;
            if Some(&current) != attempt.as_ref() || Some(current.epoch.get()) != self.policy_epoch
            {
                return Err(AutopilotError::Unavailable(
                    "stale autopilot callback".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn persist_engine_state(&mut self) -> Result<(), AutopilotError> {
        let Some(store) = &self.durability else {
            return Ok(());
        };
        let fence = self
            .attempt
            .as_ref()
            .ok_or_else(|| AutopilotError::Unavailable("missing commit fence".into()))?;
        match store.commit_engine_outcome(fence, self) {
            Ok(crate::persistence::CommitOutcome::Committed(revision, retained)) => {
                self.revision = revision;
                self.attempt = Some(crate::CommitFence {
                    revision,
                    ..fence.clone()
                });
                self.prune_cards_with_limit(retained);
                // A successful decision can outlive its caller, including
                // while the idempotent audit mirror is catching up.
                if let Err(err) = self.validate_attempt(&self.attempt) {
                    self.suspend_writes();
                    return Err(err);
                }
                Ok(())
            }
            Ok(crate::persistence::CommitOutcome::CapacityExhausted) => {
                // Admission failed before publication. Restore the committed view
                // so operators can still resolve an existing card.
                self.reload_from_durability()?;
                Err(AutopilotError::Unavailable(
                    crate::persistence::CommitOutcome::capacity_message(),
                ))
            }
            Err(err) => {
                // The decision may have committed. Block further mutations until reload.
                self.policy_epoch = None;
                Err(AutopilotError::Unavailable(err))
            }
        }
    }

    /// Approve a pending Tier-2 [`HumanApprovalCard`], execute it on the backend, and record human audit.
    pub async fn approve_card(
        &mut self,
        card_id: &str,
        human_user: &str,
        now_ms: u64,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        self.begin_mutation()?;
        let audit_actor = AuditLog::human_actor(human_user);
        self.execute_card_approval(
            CardDecisionParams {
                card_id,
                decided_by: human_user,
                audit_actor: &audit_actor,
                reason: "approved by human operator",
                audit_status: "approved_by_human",
                audit_detail: None,
                now_ms,
            },
            None,
        )
        .await
    }

    /// Approve a pending Tier-2 [`HumanApprovalCard`] under an explicit actor identity
    /// (e.g., `decision-ai:openrouter:<model>`), execute it on the backend, and record BLAKE3 audit.
    pub(super) async fn approve_card_with_actor(
        &mut self,
        card_id: &str,
        reservation: crate::decision::HourlyCircuitBreaker,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        let status_label = if actor.starts_with("decision-ai:") {
            "auto_approved_by_decision_ai"
        } else {
            "approved_by_actor"
        };
        let detail = self.build_card_audit_detail(card_id, reason);
        self.execute_card_approval(
            CardDecisionParams {
                card_id,
                decided_by: actor,
                audit_actor: actor,
                reason,
                audit_status: status_label,
                audit_detail: Some(detail),
                now_ms,
            },
            Some(reservation),
        )
        .await
    }

    async fn execute_card_approval(
        &mut self,
        params: CardDecisionParams<'_>,
        reservation: Option<crate::decision::HourlyCircuitBreaker>,
    ) -> Result<ApprovedCardExecution, AutopilotError> {
        let idx = self.find_pending_card(params.card_id)?;
        self.cards[idx]
            .action
            .ensure_automated_execution_supported()
            .map_err(AutopilotError::Backend)?;
        let action = self.cards[idx].action.clone();
        let action_name = self.cards[idx].action_name.clone();
        let maint_conflict = self.maintenance.has_conflict_for_action(
            action.descriptor().maintenance_scope,
            action.target_id(),
            params.now_ms,
        );
        if let Err(reason) =
            check_maintenance_gate(action.descriptor(), &action_name, maint_conflict)
        {
            self.append_card_audit(
                params.now_ms,
                params.audit_actor,
                &action_name,
                "suppressed_maintenance",
                Some(reason.clone()),
            );
            self.persist_engine_state()?;
            return Err(AutopilotError::Backend(reason));
        }
        if !self.backend.is_configured() {
            return Err(AutopilotError::Backend(format!(
                "controller endpoint not configured: cannot execute {action_name}"
            )));
        }

        let prev_card = self.cards[idx].clone();
        let prev_rx_status = self.decision.card_prescription_status(params.card_id);
        let audit_ckpt = self.audit.rollback_checkpoint();
        let in_flight_detail = Self::format_action_audit_detail(
            &action,
            params.decided_by,
            params.audit_detail.as_deref(),
        );

        {
            let card = Arc::make_mut(&mut self.cards[idx]);
            card.status = ApprovalCardStatus::InFlight;
            card.decided_at_ms = Some(params.now_ms);
            card.decided_by = Some(params.decided_by.to_owned());
            card.decision_reason = Some(params.reason.to_owned());
        }
        self.decision
            .sync_card_status(params.card_id, ApprovalCardStatus::InFlight);
        let in_flight_actor = format!("{}:in_flight", params.audit_actor);
        self.append_card_audit(
            params.now_ms,
            &in_flight_actor,
            &action_name,
            "approval_in_flight",
            in_flight_detail.clone(),
        );
        // The pending card ID identifies its only dispatch. Publish the charge
        // and InFlight in one revision, after every suppression path.
        let previous = reservation.map(|next| std::mem::replace(&mut self.circuit_breaker, next));
        if let Err(err) = self.persist_engine_state() {
            if let Some(previous) = previous {
                self.circuit_breaker = previous;
            }
            self.cards[idx] = prev_card;
            if let Some(status) = prev_rx_status {
                self.decision
                    .set_card_prescription_status(params.card_id, status);
            }
            self.audit.rollback(audit_ckpt);
            return Err(err);
        }

        let exec_ctx = ExecutionContext::new(params.audit_actor, params.audit_actor, params.reason);
        let rpc_res = action
            .dispatch_backend(self.backend.as_ref(), &exec_ctx)
            .await;

        if let Err(err) = self.validate_attempt(&self.attempt) {
            self.suspend_writes();
            return Err(err);
        }
        let result = match rpc_res {
            Ok(val) => val,
            Err(err) => {
                let clean_err = crate::scrubber::scrub_outbound(&err).sanitized;
                let failure_detail = format!(
                    "card_id={} on_behalf_of={} error={clean_err}",
                    params.card_id, params.decided_by
                );
                self.append_card_audit(
                    params.now_ms,
                    params.audit_actor,
                    &action_name,
                    "execution_outcome_unknown",
                    Some(failure_detail),
                );
                self.persist_engine_state()?;
                return Err(AutopilotError::Backend(err));
            }
        };

        Arc::make_mut(&mut self.cards[idx]).status = ApprovalCardStatus::Approved;
        self.decision
            .sync_card_status(params.card_id, ApprovalCardStatus::Approved);

        self.append_card_audit(
            params.now_ms,
            params.audit_actor,
            &action_name,
            params.audit_status,
            in_flight_detail,
        );

        let decided_card = self.cards[idx].as_ref().clone();
        self.prune_cards();
        self.persist_engine_state()?;

        Ok(ApprovedCardExecution {
            card: decided_card,
            execution_result: result,
        })
    }

    /// Reject a pending Tier-2 [`HumanApprovalCard`] and record human rejection in BLAKE3 audit log.
    pub fn reject_card(
        &mut self,
        card_id: &str,
        human_user: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        self.begin_mutation()?;
        let audit_actor = AuditLog::human_actor(human_user);
        self.execute_card_rejection(CardDecisionParams {
            card_id,
            decided_by: human_user,
            audit_actor: &audit_actor,
            reason,
            audit_status: "rejected_by_human",
            audit_detail: None,
            now_ms,
        })
    }

    /// Reject a pending Tier-2 [`HumanApprovalCard`] under an explicit actor identity
    /// (e.g., `decision-ai:openrouter:<model>`) and record BLAKE3 audit metadata.
    pub(super) fn reject_card_with_actor(
        &mut self,
        card_id: &str,
        actor: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        let status_label = if actor.starts_with("decision-ai:") {
            "rejected_by_decision_ai"
        } else {
            "rejected_by_actor"
        };
        let detail = self.build_card_audit_detail(card_id, reason);
        self.execute_card_rejection(CardDecisionParams {
            card_id,
            decided_by: actor,
            audit_actor: actor,
            reason,
            audit_status: status_label,
            audit_detail: Some(detail),
            now_ms,
        })
    }

    fn execute_card_rejection(
        &mut self,
        params: CardDecisionParams<'_>,
    ) -> Result<HumanApprovalCard, AutopilotError> {
        let idx = self.find_pending_card(params.card_id)?;
        let previous = self.cards.clone();
        let status = self.decision.card_prescription_status(params.card_id);
        let checkpoint = self.audit.rollback_checkpoint();
        let card = Arc::make_mut(&mut self.cards[idx]);
        card.status = ApprovalCardStatus::Rejected;
        card.decided_at_ms = Some(params.now_ms);
        card.decided_by = Some(params.decided_by.to_owned());
        card.decision_reason = Some(params.reason.to_owned());
        let action_name = card.action_name.clone();
        self.decision
            .sync_card_status(params.card_id, ApprovalCardStatus::Rejected);

        self.append_card_audit(
            params.now_ms,
            params.audit_actor,
            &action_name,
            params.audit_status,
            params.audit_detail,
        );

        let decided_card = self.cards[idx].as_ref().clone();
        self.prune_cards();
        if let Err(err) = self.persist_engine_state() {
            self.cards = previous;
            self.audit.rollback(checkpoint);
            if let Some(status) = status {
                self.decision
                    .set_card_prescription_status(params.card_id, status);
            }
            return Err(err);
        }
        Ok(decided_card)
    }

    fn format_action_audit_detail(
        action: &crate::policy::Tier2Action,
        decided_by: &str,
        base_detail: Option<&str>,
    ) -> Option<String> {
        let extra = match action {
            crate::policy::Tier2Action::ChangeErasurePolicy {
                target,
                policy,
                reason,
            } => Some(format!(
                "target={target} policy={policy} on_behalf_of={decided_by} reason={reason}"
            )),
            _ => None,
        };
        match (base_detail, extra) {
            (Some(base), Some(ex)) => Some(format!("{base} {ex}")),
            (Some(base), None) => Some(base.to_owned()),
            (None, Some(ex)) => Some(ex),
            (None, None) => None,
        }
    }

    fn find_pending_card(&self, card_id: &str) -> Result<usize, AutopilotError> {
        let idx = self
            .cards
            .iter()
            .position(|c| c.card_id == card_id)
            .ok_or_else(|| AutopilotError::CardNotFound(card_id.to_owned()))?;
        if self.cards[idx].status != ApprovalCardStatus::Pending {
            return Err(AutopilotError::CardAlreadyDecided(card_id.to_owned()));
        }
        Ok(idx)
    }

    fn append_card_audit(
        &mut self,
        now_ms: u64,
        audit_actor: &str,
        action_name: &str,
        audit_status: &str,
        audit_detail: Option<String>,
    ) {
        match audit_detail {
            Some(detail) => {
                self.audit.append_with_detail(
                    now_ms,
                    audit_actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    audit_status,
                    detail,
                );
            }
            None => {
                self.audit.append(
                    now_ms,
                    audit_actor,
                    ActionTier::Tier2HumanApprovalRequired,
                    action_name,
                    audit_status,
                );
            }
        }
    }

    fn build_card_audit_detail(&self, card_id: &str, fallback_reason: &str) -> String {
        if let Some(card) = self.cards.iter().find(|c| c.card_id == card_id) {
            let hash = card.dossier.as_ref().map(|d| d.evidence_hash.as_str());
            if let Some(review) = &card.ai_review {
                return format_review_audit_detail(
                    hash.unwrap_or(review.evidence_hash.as_str()),
                    review,
                    None,
                );
            }
            if let Some(hash) = hash {
                return format!("evidence_hash={hash} reasoning={fallback_reason}");
            }
        }
        format!("reasoning={fallback_reason}")
    }
}
