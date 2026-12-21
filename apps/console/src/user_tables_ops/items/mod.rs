//! User Table item get/query/scan/put/update/delete execution (with branch & `as_of_ms` routing).

mod mutation;
mod query;

pub use mutation::{delete_table_item, put_table_item, update_table_item};
pub use query::query_table_items;

use contracts::{
    branch::BranchId,
    table::{TableBranchContext, TableSchema, branch_rpc::BranchTableOp},
};
use model::{Error, Result};
use transport::{AgentPool, ControllerClient, PooledTableClient};

/// Validate `(branch_name, as_of_ms)` and build an optional [`TableBranchContext`].
///
/// Fails closed immediately on any write request targeting a historical `as_of_ms` snapshot.
pub fn resolve_table_branch_context(
    branch_name: Option<&str>,
    as_of_ms: Option<u64>,
    is_write: bool,
) -> Result<Option<TableBranchContext>> {
    if is_write && as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate a read-only historical as_of_ms snapshot".into(),
        ));
    }
    let normalized_branch = match branch_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let id = BranchId::parse(raw)?;
            if id.is_main() {
                None
            } else {
                Some(id.as_str().to_owned())
            }
        }
        None => None,
    };
    if normalized_branch.is_none() && as_of_ms.is_none() {
        return Ok(None);
    }
    Ok(Some(TableBranchContext {
        branch_name: normalized_branch,
        as_of_ms,
    }))
}

pub(super) struct TableExec<'a> {
    pooled: PooledTableClient,
    branch_ctx: Option<&'a TableBranchContext>,
}

impl<'a> TableExec<'a> {
    pub(super) fn open(
        pool: &AgentPool,
        controller: Option<&ControllerClient>,
        table_name: &str,
        branch_ctx: Option<&'a TableBranchContext>,
    ) -> Result<(TableSchema, Self)> {
        let (schema, dir) = crate::table_view::resolve_table(pool, controller, table_name)?;
        let pooled = PooledTableClient::with_capacity(pool.clone(), controller.cloned(), 1);
        if branch_ctx.is_none() || controller.is_some() {
            pooled.put_cached_schema(schema.clone())?;
            if let Some(snapshot) = dir.filter(|d| !d.partitions.is_empty())
                && (branch_ctx.is_none() || !schema.gsis.is_empty())
            {
                pooled.put_cached_directory(snapshot)?;
            }
        }
        Ok((schema, Self { pooled, branch_ctx }))
    }

    pub(super) fn call<R: BranchTableOp>(
        &self,
        req: &R,
        main: impl FnOnce(&PooledTableClient, &R) -> Result<R::Response>,
    ) -> Result<R::Response> {
        match self.branch_ctx {
            Some(ctx) => self.pooled.call_branch_op(req, ctx),
            None => main(&self.pooled, req),
        }
    }
}
