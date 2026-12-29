//! Plane 1: Event-Driven Pure-Rust Native Decision AI (`0` steady-state LLM overhead).

mod builtin;
pub(crate) mod dossier;
mod engine;
pub(crate) mod features;
mod history;
mod pipeline;
pub(crate) mod review;
mod rules;
mod types;
mod verify;

pub(crate) use dossier::Tier2EvidenceDossier;
pub(crate) use engine::DecisionEngine;
pub use features::ClusterFeatureVector;
pub use review::{CircuitBreakerStatus, HourlyCircuitBreaker, ReviewVerdict};
pub(crate) use review::{Tier2AiReview, build_tier2_review_messages, parse_tier2_review_response};
pub use rules::RuleSet;
pub(crate) use types::{CoalescedDecisionContext, CoalescedDecisionOutcome, EvaluateAlertContext};
pub use types::{
    DecisionEvalResult, DecisionPrescription, PrescriptionStatus, VerificationCheck,
    VerificationOutcome,
};
pub(crate) use verify::verify_post_action_snapshot;
