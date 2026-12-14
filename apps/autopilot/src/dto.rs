//! Request/response DTOs, metrics, and alert normalization for standalone `gamja-autopilot`.

use autopilot::{
    AlertEvent, AuditChainSummary, AuditEntry, CircuitBreakerStatus, CoalescedIncident,
    DecisionPrescription, HumanApprovalCard, LlmProvider, Tier2ApprovalMode, now_ms,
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
pub struct AutopilotMetrics {
    pub ready: AtomicBool,
    pub llm_enabled: AtomicBool,
    pub tickets_total: AtomicU64,
    pub incidents_coalesced_total: AtomicU64,
    pub approvals_pending: AtomicU64,
    pub ask_total: AtomicU64,
    pub subscriber_events_total: AtomicU64,
    pub audit_chain_valid: AtomicBool,
}

impl AutopilotMetrics {
    pub fn new(llm_enabled: bool) -> Arc<Self> {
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

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn set_ready(&self, ready: bool) {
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

/// Supported ticket ingestion payloads on `POST /v1/autopilot/tickets`.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum TicketIngestPayload {
    Alert(AlertEvent),
    CloudEventWrapper {
        event: CloudEvent,
        cluster: Option<String>,
        zone: Option<String>,
    },
    CloudEventDirect(CloudEvent),
    Simplified {
        #[serde(default = "default_cluster")]
        cluster: String,
        #[serde(default = "default_zone")]
        zone: String,
        subject: String,
        event_type: String,
        #[serde(default)]
        severity: EventSeverity,
        #[serde(default)]
        timestamp_ms: Option<u64>,
        summary: String,
        #[serde(default)]
        details: serde_json::Value,
    },
}

fn default_cluster() -> String {
    "default".to_owned()
}

fn default_zone() -> String {
    "default".to_owned()
}

impl TicketIngestPayload {
    pub fn into_alert(self) -> AlertEvent {
        match self {
            Self::Alert(mut a) => {
                if a.timestamp_ms == 0 {
                    a.timestamp_ms = now_ms();
                }
                a
            }
            Self::CloudEventWrapper {
                event,
                cluster,
                zone,
            } => normalize_cloud_event(&event, cluster, zone),
            Self::CloudEventDirect(event) => alert_from_cloud_event(&event),
            Self::Simplified {
                cluster,
                zone,
                subject,
                event_type,
                severity,
                timestamp_ms,
                summary,
                details,
            } => {
                let ts = timestamp_ms.unwrap_or_else(now_ms);
                AlertEvent {
                    event_id: format!("evt-{ts}"),
                    cluster,
                    zone,
                    subject,
                    event_type,
                    severity,
                    timestamp_ms: ts,
                    summary,
                    details,
                }
            }
        }
    }
}

pub fn alert_from_cloud_event(event: &CloudEvent) -> AlertEvent {
    normalize_cloud_event(event, None, None)
}

fn normalize_cloud_event(
    event: &CloudEvent,
    cluster: Option<String>,
    zone: Option<String>,
) -> AlertEvent {
    let embedded = |key: &str| {
        event
            .data
            .get(key)
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    };
    let cluster = cluster
        .or_else(|| embedded("cluster"))
        .unwrap_or_else(default_cluster);
    let zone = zone
        .or_else(|| embedded("zone"))
        .unwrap_or_else(default_zone);
    AlertEvent::from_cloud_event(event, cluster, zone)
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
pub struct ApproveRequest {}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Optional payload accepted by `POST /v1/autopilot/decide` for on-demand Plane 1 evaluation.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideRequest {
    #[serde(default)]
    pub alert: Option<TicketIngestPayload>,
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
