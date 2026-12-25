//! Generic, spec-agnostic idempotent reconcile engine core.
//!
//! Plans, diffs, applies a dependency DAG with bounded parallelism, prunes with
//! deletion policy enforcement, detects drift, and resumes safely after crashes
//! using a lease-fenced write-ahead journal.

pub mod apply;
pub mod digest;
pub mod driver;
pub mod error;
mod execute;
pub mod graph;
pub mod plan;
mod resume;
pub mod state;
pub mod types;

pub use apply::apply;
pub use digest::{canonical_json_bytes, canonical_json_digest};
pub use driver::{Driver, DriverRegistry, MutationFence, Review};
pub use error::{DriverError, EngineError, GraphError, PlanError, StateError};
pub use graph::ResourceGraph;
pub use plan::{drift, plan};
pub use state::{
    DeploymentRecord, InventoryItem, JournalEntry, Lease, LeaseIntent, Pending, PendingOp,
    Retirement, StackBranchBinding, StackStatePort, StackTarget,
};
pub use types::{
    AppliedChange, ApplyOptions, ApplyReport, Change, ChangeAction, ChangeReason,
    DEFAULT_CONCURRENCY, DEFAULT_LEASE_RENEW_INTERVAL, DEFAULT_LEASE_TTL, DeletionPolicy,
    DependencyBinding, Digest, DriftReport, FailedChange, FieldChange, FieldDiff, Live,
    PLAN_FORMAT_V1, PhysicalId, PhysicalName, Plan, PlanOptions, ReplaceStrategy, ResourceAddr,
    ResourceKind, ResourceNode, RetainedIndex,
};

// Integration tests link the library without cfg(test). Count work on the
// calling thread only, and compile the entire hook out of release builds.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub mod work {
    use std::cell::Cell;

    #[derive(Clone, Copy, Default)]
    pub struct Counts {
        pub edges: usize,
        pub comparisons: usize,
    }

    thread_local! {
        static COUNTS: Cell<Counts> = const { Cell::new(Counts { edges: 0, comparisons: 0 }) };
    }

    pub fn take() -> Counts {
        COUNTS.take()
    }

    pub(super) fn count(increment: impl FnOnce(&mut Counts)) {
        let mut counts = COUNTS.get();
        increment(&mut counts);
        COUNTS.set(counts);
    }
}
