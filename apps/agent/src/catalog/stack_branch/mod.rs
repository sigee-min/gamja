#![forbid(unsafe_code)]
//! Stack Branch Registry (`_gamja.branch.stacks`), point-in-time create/delete saga,
//! and periodic lease-expiry reconciliation for requests admitted by trusted peers.

mod cut;
mod registry;
mod saga;
#[cfg(test)]
pub(super) mod tests;

use super::{Catalog, MicroStoreBranchRouter};
use crate::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::{
    branch_stack::{
        CreateStackReq, ListStackReq, Page, STACK_SAGA_LEASE_MS, StackAuthContext, StackBranchPort,
        StackBranchResult, StackRef, StackState, validate_stack_name,
    },
    table::{PlatformTableEnsurePort, TablePort},
};
use model::time::{Clock, SystemClock};
use registry::StackRegistry;
use std::sync::Arc;

/// Dependencies required to construct a [`StackBranchService`].
pub struct StackBranchDeps {
    pub branch_router: Arc<MicroStoreBranchRouter>,
    pub catalog: Arc<Catalog>,
    pub table_router: Arc<MicroStoreTableRouter>,
    pub table_port: Arc<dyn TablePort>,
    pub ensure_port: Arc<dyn PlatformTableEnsurePort>,
}

/// Summary of one `reconcile_once` sweep over expired `Creating`, `Compensating`, and `Deleting` rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub resumed_creating: usize,
    pub resumed_compensating: usize,
    pub resumed_deleting: usize,
    pub errors: usize,
}

/// Deterministic fault-injection point used by unit/integration tests for anchoring,
/// step-failure compensation, mid-saga crash recovery, and lease-takeover fencing.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SagaFaultPoint<'a> {
    Claimed,
    Released,
    MemberCreated,
    AnchorShard(u32),
    CreateMember(usize, &'a contracts::branch_stack::StackMember),
    CompensateDelete(usize, &'a contracts::branch_stack::StackMember),
    DeleteMember(usize, &'a contracts::branch_stack::StackMember),
}

/// Deterministic fault-injection action returned by [`SagaFaultHook`].
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SagaFaultAction {
    Continue,
    Fail(String),
    SimulateCrash,
}

#[cfg(test)]
pub(crate) type SagaFaultHook = Arc<dyn Fn(SagaFaultPoint<'_>) -> SagaFaultAction + Send + Sync>;

/// Canonical multi-resource stack branch coordinator implementing [`StackBranchPort`].
pub struct StackBranchService {
    pub(super) branch_router: Arc<MicroStoreBranchRouter>,
    pub(super) catalog: Arc<Catalog>,
    pub(super) table_router: Arc<MicroStoreTableRouter>,
    registry: StackRegistry,
    pub(super) clock: Arc<dyn Clock>,
    #[cfg(test)]
    pub(super) fault_hook: Option<SagaFaultHook>,
}

/// The state index has an inclusive upper bound. Before one lease period
/// has elapsed there is no eligible timestamp, including zero.
fn lease_cutoff(now: u64) -> Option<u64> {
    now.checked_sub(STACK_SAGA_LEASE_MS)
}

fn lease_expired(updated: u64, now: u64) -> bool {
    lease_cutoff(now).is_some_and(|cutoff| updated <= cutoff)
}

enum Recovery {
    Observed(StackRef),
    Resumed(StackRef),
    Deleted,
}

impl StackBranchService {
    pub fn new(deps: StackBranchDeps) -> Self {
        Self {
            branch_router: deps.branch_router,
            catalog: deps.catalog,
            registry: StackRegistry::new(
                deps.table_port,
                deps.ensure_port,
                deps.table_router.clone(),
            ),
            table_router: deps.table_router,
            clock: Arc::new(SystemClock),
            #[cfg(test)]
            fault_hook: None,
        }
    }

    #[cfg(test)]
    fn crash_at(&self, point: SagaFaultPoint<'_>) -> StackBranchResult<()> {
        if let Some(hook) = &self.fault_hook
            && hook(point) == SagaFaultAction::SimulateCrash
        {
            return Err(contracts::branch_stack::StackBranchError::Internal(
                "simulated stack crash".into(),
            ));
        }
        Ok(())
    }

    /// Override the wall clock (for deterministic lease-expiry and `as_of` tests).
    #[cfg(test)]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_fault_hook(mut self, hook: SagaFaultHook) -> Self {
        self.fault_hook = Some(hook);
        self
    }

    #[inline]
    pub(super) fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// Reconcile expired `Creating`, `Compensating`, and `Deleting` stack rows whose 15s lease elapsed.
    pub fn reconcile_once(&self) -> StackBranchResult<ReconcileReport> {
        const BATCH_LIMIT: usize = 64;
        let mut report = ReconcileReport::default();
        let Some(cutoff) = lease_cutoff(self.now_ms()) else {
            return Ok(report);
        };
        let Some(table_id) = self.registry.existing_table_id()? else {
            return Ok(report);
        };
        for (state, counter) in [
            (StackState::Creating, &mut report.resumed_creating),
            (StackState::Compensating, &mut report.resumed_compensating),
            (StackState::Deleting, &mut report.resumed_deleting),
        ] {
            for row in self
                .registry
                .query_expired_in_state(table_id, state, cutoff, BATCH_LIMIT)?
            {
                match self.recover(row) {
                    Ok(Recovery::Observed(_)) => {}
                    Ok(_) => *counter += 1,
                    Err(_) => report.errors += 1,
                }
            }
        }
        Ok(report)
    }
}

impl StackBranchPort for StackBranchService {
    fn create(&self, ctx: &StackAuthContext, req: CreateStackReq) -> StackBranchResult<StackRef> {
        ctx.validate()?;
        self.execute_create(ctx, req)
    }

    fn get(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRef> {
        ctx.validate()?;
        validate_stack_name(name)?;

        let Some(row) = self.registry.get(ctx, name)? else {
            return Err(contracts::branch_stack::StackBranchError::StackNotFound(
                name.to_owned(),
            ));
        };
        match self.recover(row)? {
            Recovery::Observed(stack) | Recovery::Resumed(stack) => Ok(stack),
            Recovery::Deleted => Err(contracts::branch_stack::StackBranchError::StackNotFound(
                name.to_owned(),
            )),
        }
    }

    fn list(&self, ctx: &StackAuthContext, req: ListStackReq) -> StackBranchResult<Page<StackRef>> {
        ctx.validate()?;
        self.registry
            .list_scoped(ctx, req.prefix.as_deref(), &req.page)
    }

    fn delete(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<()> {
        ctx.validate()?;
        validate_stack_name(name)?;
        self.execute_delete(ctx, name)
    }
}
