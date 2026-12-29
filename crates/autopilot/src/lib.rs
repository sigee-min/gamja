#![forbid(unsafe_code)]
//! Console-only AI Ops Harness (`crates/autopilot`) for Gamja.
//!
//! 2-Plane Architecture Separation:
//! - Plane 1 (`decision`): Event-driven pure-Rust Native Decision AI (`0` LLM calls,
//!   deterministic feature extraction, reloadable JSON rules, bounded Tier-1 auto-remediation
//!   with post-action verification/auto-rollback, and Tier-2 `HumanApprovalCard` issuance).
//! - Plane 2 (`engine::AutopilotEngine::ask_operator`): On-demand generative LLM Admin Pilot
//!   grounded with active `DecisionPrescription`s and BLAKE3 audit context.

mod audit;
mod coalescer;
mod config;
mod decision;
mod engine;
mod persistence;
mod playbooks;
mod policy;
mod provider;
mod scrubber;

pub use audit::{AuditChainSummary, AuditEntry, AuditIntegrityError, AuditLog};
pub use coalescer::{
    AlertEvent, CoalescedIncident, ControllerMaintenance, MaintenanceKind, MaintenanceMarker,
};
pub use config::{
    AutopilotConfig, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL, DEFAULT_OPENAI_COMPAT_BASE_URL,
    DEFAULT_OPENROUTER_BASE_URL, LlmProvider, MAX_AGENT_STEPS, SecretString, Tier2ApprovalMode,
    is_explicit_local_url,
};
pub use decision::{
    CircuitBreakerStatus, ClusterFeatureVector, DecisionEvalResult, DecisionPrescription,
    HourlyCircuitBreaker, PrescriptionStatus, ReviewVerdict, RuleSet, VerificationCheck,
    VerificationOutcome, features::stripe_degradation_pct,
};
pub use engine::{
    AskOperation, AutopilotEngine, AutopilotError, CompletedTier2Review, MAX_RETAINED_CARDS,
    OperatorAnswer, PreparedAsk, PreparedReview, TicketOutcome, now_ms,
    outbox::Outcome as OutboxOutcome,
};
pub use persistence::{
    DEFAULT_REPLICA_LEASE_TTL_MS, LeaseAcquireOutcome, PlatformTableAutopilotStore, StateWrite,
};
pub use playbooks::{BoxFuture, ClusterBackend, EvidenceBundle, ExecutionContext, PlaybookKind};
pub use policy::{
    ActionDescriptor, ActionId, ActionTier, ApprovalCardStatus, HumanApprovalCard, MIN_SCRUB_IOPS,
    MaintenanceScopeKind, Tier0Tool, Tier1Action, Tier2Action, ToolRegistry,
    check_maintenance_gate, descriptor,
};
pub use scrubber::{ScrubReport, scrub_outbound};
