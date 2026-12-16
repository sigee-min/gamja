//! Plane 1: Event-Driven Pure-Rust Native Decision AI (`0` steady-state LLM overhead).

mod builtin;
pub mod dossier;
pub mod engine;
pub mod features;
mod history;
mod pipeline;
pub mod review;
pub mod rules;
pub mod types;
mod verify;
#[cfg(test)]
mod wire_contract_tests;

pub use dossier::{
    AssembleInput, ClusterSummary, MaintenanceStatus, TargetMetrics, Tier2EvidenceDossier,
    TimelineEvent,
};
pub use engine::DecisionEngine;
pub use features::ClusterFeatureVector;
pub use review::{
    CIRCUIT_BREAKER_WINDOW_MS, CircuitBreakerStatus, HourlyCircuitBreaker, ReviewVerdict,
    Tier2AiReview, build_tier2_review_messages, parse_tier2_review_response,
};
pub use rules::{
    CompareOp, DecisionRule, FeatureMetric, RuleActionSpec, RuleCondition, RuleSet, Tier2Template,
};
pub use types::{
    CoalescedDecisionContext, CoalescedDecisionOutcome, DecisionEvalResult, DecisionPrescription,
    EvaluateAlertContext, PrescriptionStatus, VerificationCheck, VerificationOutcome,
};
pub use verify::verify_post_action_snapshot;
