mod failover;

use super::{SagaFaultAction, SagaFaultPoint, StackBranchDeps, StackBranchService};
use crate::catalog::MicroStoreBranchRouter;
use contracts::{
    branch::AsOfPoint,
    branch_cow::{
        BRANCH_ANCHOR_PREFIX, BRANCH_HIST_PREFIX, BRANCH_META_PREFIX, BRANCH_OVERLAY_PREFIX,
        BRANCH_STATE_PREFIX,
    },
    branch_stack::{
        CreateStackReq, MemberService, MemberSpec, STACK_SAGA_LEASE_MS, StackAuthContext,
        StackBranchError, StackBranchPort, StackState,
    },
    containers::{Create as CreateContainer, Kind as ContainerKind},
};
use model::{DatasetId, Result, time::Clock};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

struct FakeClock(AtomicU64);
impl FakeClock {
    fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }
    fn advance(&self, delta_ms: u64) -> u64 {
        self.0.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1000
    }
}

fn alice_ctx() -> StackAuthContext {
    StackAuthContext::new(
        "alice",
        contracts::branch::BranchOwner::parse("v1 https://issuer.test root sub alice").unwrap(),
        "us-east-1",
    )
}
