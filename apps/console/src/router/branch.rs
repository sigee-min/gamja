#![forbid(unsafe_code)]
//! Admin Console unscoped branch catalog handlers (`/console/api/admin/branches*`).

use super::{
    AdminRouterState,
    catalog_codec::{parse_as_of_from_body, parse_as_of_from_query, parse_diff_from_query},
    codec::{parse_json, parse_query, to_val},
};
use crate::branch_ops::parse_scope_query;
use contracts::{
    branch::{BranchOwner, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum BranchAction {
    List,
    Create,
    DiffGet,
    DiffPost,
    Merge,
    Delete,
    ResolveAsOfGet,
    ResolveAsOfPost,
}

impl AdminRouterState {
    pub(super) fn handle_admin_branch_route(
        &self,
        action: BranchAction,
        query: &str,
        body: &[u8],
        owner: BranchOwner,
    ) -> model::Result<serde_json::Value> {
        use {BranchAction::*, BranchRpcReq as Q, BranchRpcResp as R};
        let req = match action {
            List => Q::ListBranches {
                scope: parse_scope_query(&parse_query(query)?)?,
            },
            Create => {
                let mut req: CreateBranchReq = parse_json(body)?;
                req.owner = Some(owner);
                Q::CreateBranch(req)
            }
            DiffGet => Q::DiffBranches(parse_diff_from_query(&parse_query(query)?)?),
            DiffPost => Q::DiffBranches(parse_json(body)?),
            Merge => Q::MergeBranch(parse_json(body)?),
            Delete => Q::DeleteBranch(parse_json(body)?),
            ResolveAsOfGet => Q::ResolveAsOf(parse_as_of_from_query(&parse_query(query)?)?),
            ResolveAsOfPost => Q::ResolveAsOf(parse_as_of_from_body(body)?),
        };
        let resp = self.catalogs.branches.call(&req)?;
        match (req, resp) {
            (Q::ListBranches { .. }, R::Branches(branches)) => {
                Ok(serde_json::json!({ "branches": branches }))
            }
            (Q::CreateBranch(_), R::CreatedBranch(branch)) => to_val(branch),
            (Q::DiffBranches(r), R::Diff(p)) => Ok(serde_json::json!({
                "source_branch": r.source_branch, "target_branch": r.target_branch,
                "entries": p.entries, "next_cursor": p.next_cursor,
            })),
            (Q::MergeBranch(_), R::Merge(report)) => to_val(report),
            (Q::DeleteBranch(r), R::Unit) => {
                Ok(serde_json::json!({ "deleted": true, "branch_id": r.branch_id }))
            }
            (Q::ResolveAsOf(_), R::ResolvedGen(generation)) => {
                Ok(serde_json::json!({ "generation": generation }))
            }
            _ => Err(transport::unexpected_rpc_reply("matching BranchRpcResp")),
        }
    }
}
