//! Phase 13B Quota enforcement (capacity + lock-free atomic token-bucket IOPS/bandwidth)
//! and deterministic ILM lifecycle evaluation (`to_cold`, `to_expire`).
#![forbid(unsafe_code)]

mod ilm;
mod quota;
pub mod transition;

pub use ilm::{
    IlmAction, IlmEvaluator, IlmObject, IlmPlan, IlmPlannedAction, IlmRule, IlmStorageClass,
    MS_PER_DAY, is_internal_system_key,
};
pub use quota::{
    AtomicTokenBucket, QuotaAdmission, QuotaDecision, QuotaEnforcer, QuotaReservation, QuotaRule,
    QuotaScope, QuotaUsage, RateLimitDecision,
};
