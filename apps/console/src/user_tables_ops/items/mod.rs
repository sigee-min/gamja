//! User Table item get/query/scan/put/update/delete execution (with branch & `as_of_ms` routing).

mod mutation;
mod query;

pub use mutation::{delete_table_item, put_table_item, update_table_item};
pub use query::query_table_items;

use contracts::{
    branch::BranchId,
    table::{BranchTableRpcReq, BranchTableRpcResp, TableBranchContext},
};
use model::{Error, Result};
use transport::AgentPool;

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

pub(super) fn send_branch_table_rpc(
    pool: &AgentPool,
    rpc_req: &BranchTableRpcReq,
) -> Result<BranchTableRpcResp> {
    let resp = pool.branch_table_client()?.call(rpc_req)?;
    if let BranchTableRpcResp::Err(err) = resp {
        return Err(err.into_model());
    }
    Ok(resp)
}
