//! Request/response DTOs, metrics, and alert normalization for standalone `gamja-autopilot`.

use autopilot::{
    AlertEvent, AuditChainSummary, AuditEntry, CircuitBreakerStatus, CoalescedIncident,
    DecisionPrescription, HumanApprovalCard, LlmProvider, Tier2ApprovalMode,
};
use contracts::events::{CloudEvent, EventSeverity};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use transport::PrometheusEncoder;

/// Lock-free OpenMetrics counters and gauges exposed on `:9090/metrics`.
#[derive(Debug)]
pub(crate) struct AutopilotMetrics {
    pub(crate) ready: AtomicBool,
    pub(crate) llm_enabled: AtomicBool,
    pub(crate) tickets_total: AtomicU64,
    pub(crate) incidents_coalesced_total: AtomicU64,
    pub(crate) approvals_pending: AtomicU64,
    pub(crate) ask_total: AtomicU64,
    pub(crate) subscriber_events_total: AtomicU64,
    pub(crate) audit_chain_valid: AtomicBool,
}

impl AutopilotMetrics {
    pub(crate) fn new(llm_enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            ready: AtomicBool::new(false),
            llm_enabled: AtomicBool::new(llm_enabled),
            tickets_total: AtomicU64::new(0),
            incidents_coalesced_total: AtomicU64::new(0),
            approvals_pending: AtomicU64::new(0),
            ask_total: AtomicU64::new(0),
            subscriber_events_total: AtomicU64::new(0),
            audit_chain_valid: AtomicBool::new(true),
        })
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(crate) fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    fn append_autopilot_series(&self, enc: &mut PrometheusEncoder) {
        let llm_enabled = u8::from(self.llm_enabled.load(Ordering::Acquire));
        let tickets = self.tickets_total.load(Ordering::Relaxed);
        let coalesced = self.incidents_coalesced_total.load(Ordering::Relaxed);
        let pending = self.approvals_pending.load(Ordering::Relaxed);
        let asks = self.ask_total.load(Ordering::Relaxed);
        let sub_events = self.subscriber_events_total.load(Ordering::Relaxed);
        let chain_valid = u8::from(self.audit_chain_valid.load(Ordering::Acquire));

        enc.gauge(
            "gamja_autopilot_llm_enabled",
            "Whether outbound LLM reasoning is configured (1=enabled, 0=disabled).",
        )
        .value(llm_enabled);

        enc.counter(
            "gamja_autopilot_tickets_total",
            "Total operational alert tickets processed.",
        )
        .value(tickets);

        enc.counter(
            "gamja_autopilot_incidents_coalesced_total",
            "Total duplicate alert tickets coalesced within the dedup window.",
        )
        .value(coalesced);

        enc.gauge(
            "gamja_autopilot_approvals_pending",
            "Current number of pending Tier-2 human approval cards.",
        )
        .value(pending);

        enc.counter(
            "gamja_autopilot_ask_total",
            "Total operator Q&A queries handled.",
        )
        .value(asks);

        enc.counter(
            "gamja_autopilot_subscriber_events_total",
            "Total Event Bus outbox events observed by the headless subscriber.",
        )
        .value(sub_events);

        enc.gauge(
            "gamja_autopilot_audit_chain_valid",
            "Whether the BLAKE3 audit hash chain verifies cleanly (1=valid, 0=corrupt).",
        )
        .value(chain_valid);
    }
}

impl transport::MetricsSource for AutopilotMetrics {
    fn snapshot(&self) -> transport::MetricsSnapshot {
        transport::MetricsSnapshot {
            ready: self.is_ready(),
            ..Default::default()
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        let mut enc = PrometheusEncoder::with_capacity(1024);
        self.append_autopilot_series(&mut enc);
        Some(enc.into_string())
    }
}

pub(crate) fn alert_from_cloud_event(event: &CloudEvent) -> AlertEvent {
    let embedded = |key: &str| {
        event
            .data
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| "default".to_owned())
    };
    AlertEvent::from_cloud_event(event, embedded("cluster"), embedded("zone"))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskRequest {
    /// Replay the exact result within the last 64 committed asks on this authority.
    /// Scoped to the verified peer. Omit for a fresh operation on each call.
    #[serde(default)]
    pub request_id: Option<String>,
    pub question: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApproveRequest {}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RejectRequest {
    #[serde(default)]
    pub(crate) reason: Option<String>,
}

/// Optional payload accepted by `POST /v1/autopilot/decide` for on-demand Plane 1 evaluation.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideRequest {
    #[serde(default)]
    pub alert: Option<AlertEvent>,
    #[serde(default)]
    pub cluster: Option<String>,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub severity: Option<EventSeverity>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub timestamp_ms: Option<u64>,
    #[serde(default)]
    pub details: Option<serde_json::Value>,
}

/// Response returned by `GET /v1/autopilot/prescriptions`.
#[derive(Clone, Debug, Serialize)]
pub struct PrescriptionsReply {
    pub prescriptions: Arc<[Arc<DecisionPrescription>]>,
    pub total: usize,
}

/// Request body for `POST /v1/autopilot/mode` switching Decision AI Tier-2 governance mode.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetModeRequest {
    pub mode: String,
}

/// Response returned by `POST /v1/autopilot/mode`.
#[derive(Clone, Debug, Serialize)]
pub struct SetModeReply {
    pub tier2_approval_mode: Tier2ApprovalMode,
    pub circuit_breaker: CircuitBreakerStatus,
}

#[derive(Clone, Debug, Serialize)]
pub struct OutboxBlock {
    pub reason: &'static str,
    pub effect_ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AutopilotStatusReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbox_block: Option<OutboxBlock>,
    pub configured: bool,
    pub enabled: bool,
    pub native_decision_enabled: bool,
    pub llm_enabled: bool,
    pub mode: &'static str,
    pub tier2_approval_mode: Tier2ApprovalMode,
    pub circuit_breaker: CircuitBreakerStatus,
    pub provider: LlmProvider,
    pub fast_model: String,
    pub deep_model: String,
    pub coalesce_window_secs: u64,
    pub incidents: Arc<[Arc<CoalescedIncident>]>,
    pub cards: Arc<[Arc<HumanApprovalCard>]>,
    pub prescriptions: Arc<[Arc<DecisionPrescription>]>,
    pub prescriptions_count: usize,
    pub pending_count: usize,
    pub audit_entries: Arc<[AuditEntry]>,
    pub audit_summary: AuditChainSummary,
    pub audit_head_hash: String,
    pub chain_valid: bool,
}
