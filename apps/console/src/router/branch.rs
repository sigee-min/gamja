#![forbid(unsafe_code)]
//! Admin Console unscoped branch catalog handlers (`/console/api/admin/branches*`).

use super::{
    AdminRouterState,
    catalog_codec::{parse_as_of_from_body, parse_as_of_from_query, parse_diff_from_query},
    codec::{parse_json, parse_query, to_val},
};
use crate::branch_ops::parse_scope_query;
use contracts::branch::{
    BranchOwner, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq,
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
        use BranchAction::*;
        let branches = &self.catalogs.branches;
        match action {
            List => {
                let params = parse_query(query)?;
                let scope = parse_scope_query(&params)?;
                let list = branches.list_branches(scope.as_ref())?;
                Ok(serde_json::json!({ "branches": list }))
            }
            Create => {
                let mut req: CreateBranchReq = parse_json(body)?;
                req.owner = Some(owner);
                to_val(branches.create_branch(&req)?)
            }
            DiffGet | DiffPost => {
                let req = if action == DiffGet {
                    parse_diff_from_query(&parse_query(query)?)?
                } else {
                    parse_json::<DiffBranchReq>(body)?
                };
                let page = branches.diff_branches(&req)?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            Merge => {
                let req: MergeBranchReq = parse_json(body)?;
                to_val(branches.merge_branch(&req)?)
            }
            Delete => {
                let req: DeleteBranchReq = parse_json(body)?;
                branches.delete_branch(&req)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "branch_id": req.branch_id,
                }))
            }
            ResolveAsOfGet | ResolveAsOfPost => {
                let pt = if action == ResolveAsOfGet {
                    parse_as_of_from_query(&parse_query(query)?)?
                } else {
                    parse_as_of_from_body(body)?
                };
                let generation = branches.resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
        }
    }
}
