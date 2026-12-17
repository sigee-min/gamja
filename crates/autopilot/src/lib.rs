#![forbid(unsafe_code)]
//! Console-only AI Ops Harness (`crates/autopilot`) for Gamja.
//!
//! 2-Plane Architecture Separation:
//! - Plane 1 (`decision`): Event-driven pure-Rust Native Decision AI (`0` LLM calls,
//!   deterministic feature extraction, reloadable JSON rules, bounded Tier-1 auto-remediation
//!   with post-action verification/auto-rollback, and Tier-2 `HumanApprovalCard` issuance).
//! - Plane 2 (`engine::AutopilotEngine::ask_operator`): On-demand generative LLM Admin Pilot
//!   grounded with active `DecisionPrescription`s and BLAKE3 audit context.

pub mod audit;
pub mod coalescer;
pub mod config;
pub mod decision;
pub mod engine;
pub mod persistence;
pub mod playbooks;
pub mod policy;
pub mod provider;
pub mod scrubber;

pub use audit::{
    AuditChainSummary, AuditCheckpoint, AuditEntry, AuditIntegrityError, AuditLog,
    DEFAULT_MAX_AUDIT_ENTRIES, GENESIS_PREV_HASH,
};
pub use coalescer::{
    AlertEvent, CoalesceDecision, CoalescedIncident, ControllerMaintenance, IncidentCoalescer,
    MAX_ACTIVE_INCIDENTS, MAX_CORRELATED_EVENT_IDS, MAX_EVENT_TYPES, MaintenanceConflictGuard,
    MaintenanceKind, MaintenanceMarker,
};
pub use config::{
    AutopilotConfig, DEFAULT_COALESCE_WINDOW_SECS, DEFAULT_DEEP_MODEL, DEFAULT_FAST_MODEL,
    DEFAULT_OPENAI_COMPAT_BASE_URL, DEFAULT_OPENROUTER_BASE_URL,
    DEFAULT_TIER2_MAX_AUTO_APPROVALS_PER_HOUR, DEFAULT_TIER2_MIN_CONFIDENCE,
    ENV_DECISION_AI_HOURLY_CAP, ENV_DECISION_AI_MIN_CONFIDENCE, ENV_DECISION_AI_TIER2_MODE,
    LlmProvider, MAX_AGENT_STEPS, SecretString, Tier2ApprovalMode, is_explicit_local_url,
};
pub use decision::{
    AssembleInput, CIRCUIT_BREAKER_WINDOW_MS, CircuitBreakerStatus, ClusterFeatureVector,
    ClusterSummary, CoalescedDecisionContext, CoalescedDecisionOutcome, CompareOp, DecisionEngine,
    DecisionEvalResult, DecisionPrescription, DecisionRule, EvaluateAlertContext, FeatureMetric,
    HourlyCircuitBreaker, MaintenanceStatus, PrescriptionStatus, ReviewVerdict, RuleActionSpec,
    RuleCondition, RuleSet, TargetMetrics, Tier2AiReview, Tier2EvidenceDossier, Tier2Template,
    TimelineEvent, VerificationCheck, VerificationOutcome, build_tier2_review_messages,
    parse_tier2_review_response, verify_post_action_snapshot,
};
pub use engine::{
    ApprovedCardExecution, AskExecutionPlan, AutopilotEngine, AutopilotError,
    CompletedAskExecution, CompletedDecideReview, CompletedTicketReview, MAX_RETAINED_CARDS,
    OperatorAnswer, PendingDecideReview, PendingTicketReview, PreparedAsk, PreparedDecide,
    PreparedTicket, TicketOutcome, now_ms,
};
pub use persistence::{
    AutopilotDurabilityPort, CommitFence, DEFAULT_REPLICA_LEASE_TTL_MS, LeaseAcquireOutcome,
    PersistedEngineState, PlatformTableAutopilotStore, StateWrite,
};
pub use playbooks::{
    BoxFuture, ClusterBackend, EvidenceBundle, EvidenceItem, EvidencePlaybook, ExecutionContext,
    MAX_EVIDENCE_VALUE_BYTES, MAX_PREFLIGHT_ITEMS, PlaybookKind, PlaybookStep,
    collect_preflight_evidence,
};
pub use policy::{
    ACTION_DESCRIPTORS, ActionDescriptor, ActionId, ActionTier, ApprovalCardStatus,
    BackendDispatchKind, FunctionSchema, HumanApprovalCard, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS,
    MIN_REBALANCE_MBPS, MIN_SCRUB_IOPS, MaintenanceScopeKind, PolicyDecision, PolicyGate,
    Tier0Tool, Tier1Action, Tier2Action, ToolDefinition, ToolRegistry, check_maintenance_gate,
    descriptor, lookup_descriptor_by_normalized,
};
pub use provider::{
    ChatChoice, ChatCompletionRequest, ChatCompletionResponse, ChatMessage, LlmClient, ModelTier,
    ProviderError, ProviderStrategy, ResponseFormat, ToolCall, ToolCallFunction,
};
pub use scrubber::{RedactionKind, ScrubOutcome, ScrubReport, scrub_json_value, scrub_outbound};

#[cfg(any(test, feature = "test-support"))]
pub use engine::test_support;
