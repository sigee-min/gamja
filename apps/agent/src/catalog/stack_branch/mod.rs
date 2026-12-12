#![forbid(unsafe_code)]
//! Stack Branch Registry (`_gamja.branch.stacks`), point-in-time create/delete saga,
//! and periodic lease-expiry reconciliation for requests admitted by trusted peers.

mod cut;
mod registry;
mod saga;
#[cfg(test)]
mod tests;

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
        let cutoff = self.now_ms().saturating_sub(STACK_SAGA_LEASE_MS);
        let mut report = ReconcileReport::default();
        let Some(table_id) = self.registry.existing_table_id()? else {
            return Ok(report);
        };

        for row in self.registry.query_expired_in_state(
            table_id,
            StackState::Creating,
            cutoff,
            BATCH_LIMIT,
        )? {
            match self.resume_creating_row(row) {
                Ok(_) => report.resumed_creating += 1,
                Err(_) => report.errors += 1,
            }
        }
        for row in self.registry.query_expired_in_state(
            table_id,
            StackState::Compensating,
            cutoff,
            BATCH_LIMIT,
        )? {
            match self.resume_compensating_row(row) {
                Ok(_) => report.resumed_compensating += 1,
                Err(_) => report.errors += 1,
            }
        }
        for row in self.registry.query_expired_in_state(
            table_id,
            StackState::Deleting,
            cutoff,
            BATCH_LIMIT,
        )? {
            match self.resume_deleting_row(row) {
                Ok(()) => report.resumed_deleting += 1,
                Err(_) => report.errors += 1,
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

        let Some(row) = self.registry.get(&ctx.account, name)? else {
            return Err(contracts::branch_stack::StackBranchError::StackNotFound(
                name.to_owned(),
            ));
        };
        let now = self.now_ms();
        let lease_expired = now >= row.stack.updated_at_ms.saturating_add(STACK_SAGA_LEASE_MS);
        match row.stack.state {
            StackState::Creating if lease_expired => self.resume_creating_row(row),
            StackState::Compensating if lease_expired => self.resume_compensating_row(row),
            StackState::Deleting if lease_expired => {
                self.resume_deleting_row(row)?;
                Err(contracts::branch_stack::StackBranchError::StackNotFound(
                    name.to_owned(),
                ))
            }
            _ => Ok(row.stack),
        }
    }

    fn list(&self, ctx: &StackAuthContext, req: ListStackReq) -> StackBranchResult<Page<StackRef>> {
        ctx.validate()?;
        self.registry
            .list_by_account(&ctx.account, req.prefix.as_deref(), &req.page)
    }

    fn delete(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<()> {
        ctx.validate()?;
        validate_stack_name(name)?;
        self.execute_delete(&ctx.account, name)
    }
}
