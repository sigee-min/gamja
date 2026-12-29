//! Phase 13B Quota enforcement (capacity + lock-free atomic token-bucket IOPS/bandwidth)
//! and deterministic ILM lifecycle evaluation (`to_cold`, `to_expire`).
#![forbid(unsafe_code)]

mod ilm;
pub(crate) mod publication;
mod quota;
pub use publication::{Lifetime, Ownership, Publication};

pub use ilm::{
    IlmAction, IlmEvaluator, IlmObject, IlmPlan, IlmPlannedAction, IlmRule, IlmStorageClass,
    MS_PER_DAY, is_internal_system_key,
};
pub use quota::{
    AtomicTokenBucket, QuotaEnforcer, QuotaRule, QuotaScope, QuotaUsage, RateLimitDecision,
};
