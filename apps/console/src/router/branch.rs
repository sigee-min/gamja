#![forbid(unsafe_code)]
//! Admin Console unscoped branch catalog routes (`/console/api/admin/branches*`).

use super::{
    AdminRouterState,
    catalog_codec::{parse_as_of_from_body, parse_as_of_from_query, parse_diff_from_query},
    codec::{parse_json, parse_query, to_val},
};
use crate::branch_ops::parse_scope_query;
use contracts::branch::{
    BranchOwner, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq,
};
use model::Error;

impl AdminRouterState {
    pub(super) async fn handle_admin_branches(
        &self,
        is_get: bool,
        is_post: bool,
        path: &str,
        query: &str,
        body_bytes: &[u8],
        owner: BranchOwner,
    ) -> model::Result<serde_json::Value> {
        let branches = &self.catalogs.branches;
        match (is_get, is_post, path) {
            (true, false, "/console/api/admin/branches") => {
                let params = parse_query(query)?;
                if params.get("unresolved").is_some_and(|v| v == "true") {
                    let inventory = branches.unresolved_owners()?;
                    let mut legacy = Vec::new();
                    let mut cursor = None;
                    loop {
                        let page = self.catalogs.owners.legacy_branch_page(cursor)?;
                        legacy.extend(page.rows.into_iter().map(|row| row.ok().map(|(id, _)| id)));
                        cursor = page.next;
                        if cursor.is_none() {
                            break;
                        }
                    }
                    return Ok(serde_json::json!({
                        "count": legacy.len() + inventory.frames.len() + inventory.stacks.len(),
                        "legacy": legacy, "frames":inventory.frames, "stacks":inventory.stacks
                    }));
                }
                let scope = parse_scope_query(&params)?;
                let list = branches.list_branches(scope.as_ref())?;
                Ok(serde_json::json!({ "branches": list }))
            }
            (false, true, "/console/api/admin/branches") => {
                let mut req: CreateBranchReq = parse_json(body_bytes)?;
                req.owner = Some(owner);
                to_val(branches.create_branch(&req)?)
            }
            (true, false, "/console/api/admin/branches/diff") => {
                let params = parse_query(query)?;
                let req = parse_diff_from_query(&params)?;
                let page = branches.diff_branches(&req)?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            (false, true, "/console/api/admin/branches/diff") => {
                let req: DiffBranchReq = parse_json(body_bytes)?;
                let page = branches.diff_branches(&req)?;
                Ok(serde_json::json!({
                    "source_branch": req.source_branch,
                    "target_branch": req.target_branch,
                    "entries": page.entries,
                    "next_cursor": page.next_cursor,
                }))
            }
            (false, true, "/console/api/admin/branches/merge") => {
                let req: MergeBranchReq = parse_json(body_bytes)?;
                to_val(branches.merge_branch(&req)?)
            }
            (false, true, "/console/api/admin/branches/delete") => {
                let req: DeleteBranchReq = parse_json(body_bytes)?;
                self.catalogs.owners.record_branch_delete(&req.branch_id)?;
                branches.delete_branch(&req)?;
                Ok(serde_json::json!({
                    "deleted": true,
                    "branch_id": req.branch_id,
                }))
            }
            (true, false, "/console/api/admin/branches/resolve-as-of") => {
                let params = parse_query(query)?;
                let pt = parse_as_of_from_query(&params)?;
                let generation = branches.resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
            (false, true, "/console/api/admin/branches/resolve-as-of") => {
                let pt = parse_as_of_from_body(body_bytes)?;
                let generation = branches.resolve_as_of(pt)?;
                Ok(serde_json::json!({ "generation": generation }))
            }
            _ => Err(Error::NotFound),
        }
    }
}
