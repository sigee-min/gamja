//! Wait-free `ArcSwap` read snapshot for `/v1/autopilot/status` and `/v1/autopilot/prescriptions`.

use crate::dto::{AutopilotStatusReply, PrescriptionsReply};
use autopilot::{ApprovalCardStatus, AuditEntry, AutopilotEngine, HourlyCircuitBreaker, now_ms};
use std::sync::Arc;

/// Maximum number of most-recent audit entries included in `/v1/autopilot/status` snapshots.
pub const MAX_STATUS_AUDIT_ENTRIES: usize = 64;

/// Immutable point-in-time read projection of [`AutopilotEngine`] published via `ArcSwap`
/// after every short state mutation.
///
/// Serves `/status` and `/prescriptions` in wait-free O(1) without acquiring the engine mutex,
/// even while external LLM HTTP requests are in flight.
#[derive(Clone, Debug)]
pub(crate) struct AutopilotReadSnapshot {
    status: AutopilotStatusReply,
    circuit_breaker: HourlyCircuitBreaker,
}

impl AutopilotReadSnapshot {
    pub(crate) fn from_engine(engine: &AutopilotEngine) -> Self {
        let cfg = engine.config();
        let llm_enabled = engine.is_llm_enabled();
        let mut incidents = engine.coalescer().active_incidents();
        incidents.sort_by_key(|a| std::cmp::Reverse(a.last_seen_ms));
        let cards = engine.approval_cards();
        let pending_count = cards
            .iter()
            .filter(|c| c.status == ApprovalCardStatus::Pending)
            .count();
        let prescriptions: Arc<[_]> = engine.prescriptions().iter().rev().cloned().collect();
        let prescriptions_count = prescriptions.len();
        let audit = engine.audit_log();
        let audit_summary = audit.summary();
        let audit_entries: Arc<[AuditEntry]> = audit.recent_tail(MAX_STATUS_AUDIT_ENTRIES).into();
        let audit_head_hash = audit_summary.head_hash.clone();
        let chain_valid = audit_summary.verified;
        let circuit_breaker = engine.circuit_breaker().clone();

        let status = AutopilotStatusReply {
            outbox_block: engine.outbox_event().and_then(|event| {
                let autopilot::engine::outbox::Outcome::InFlight(effects) = &event.outcome else {
                    return None;
                };
                Some(crate::dto::OutboxBlock {
                    reason: "outcome_unknown: authoritative receipts required",
                    effect_ids: effects.iter().map(|effect| effect.id.clone()).collect(),
                })
            }),
            configured: true,
            enabled: true,
            native_decision_enabled: true,
            llm_enabled,
            mode: if llm_enabled {
                "assisted"
            } else {
                "native_only"
            },
            tier2_approval_mode: engine.tier2_approval_mode(),
            circuit_breaker: circuit_breaker.status(now_ms()),
            provider: cfg.provider,
            fast_model: cfg.fast_model.clone(),
            deep_model: cfg.deep_model.clone(),
            coalesce_window_secs: cfg.coalesce_window_secs,
            incidents: incidents.into(),
            cards: cards.into(),
            prescriptions,
            prescriptions_count,
            pending_count,
            audit_entries,
            audit_summary,
            audit_head_hash,
            chain_valid,
        };

        Self {
            status,
            circuit_breaker,
        }
    }

    pub(crate) fn status_reply(&self) -> AutopilotStatusReply {
        let mut reply = self.status.clone();
        reply.circuit_breaker = self.circuit_breaker.status(now_ms());
        reply
    }

    pub(crate) fn prescriptions_reply(&self) -> PrescriptionsReply {
        PrescriptionsReply {
            prescriptions: self.status.prescriptions.clone(),
            total: self.status.prescriptions_count,
        }
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.status.pending_count
    }

    pub(crate) fn chain_valid(&self) -> bool {
        self.status.chain_valid
    }
}
