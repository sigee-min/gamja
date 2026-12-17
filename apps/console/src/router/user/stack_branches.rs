#![forbid(unsafe_code)]

use super::{
    super::{
        codec::{parse_json, parse_query, query_param},
        requirements_user::StackOperation,
    },
    BoxBody, UserRouteCtx, UserRouterState,
};
use crate::user_ops::ApiResult;
use contracts::branch_stack::{BranchRequest, DeleteStackReq, ListStackReq, PageReq};
use http::Response;
use model::Error;

impl UserRouterState {
    pub(super) async fn handle_user_stack_branches(
        &self,
        ctx: UserRouteCtx<'_>,
    ) -> ApiResult<Response<BoxBody>> {
        use BranchRequest::*;
        let op = StackOperation::resolve(ctx.method, ctx.path).ok_or(Error::NotFound)?;
        let request = match op {
            StackOperation::Create => CreateBranch(parse_json(ctx.body_bytes)?),
            StackOperation::List => ListBranches(parse_stack_list(ctx.query)?),
            StackOperation::Get => {
                let params = parse_query(ctx.query)?;
                GetBranch(
                    query_param(&params, "name")
                        .ok_or_else(|| {
                            Error::InvalidArgument("stack branch name is required".into())
                        })?
                        .to_owned(),
                )
            }
            StackOperation::Delete => DeleteBranch(parse_json::<DeleteStackReq>(ctx.body_bytes)?),
            _ => {
                let request = parse_json(ctx.body_bytes)?;
                if !matches!(
                    (op, &request),
                    (StackOperation::Diff, DiffBranch(..))
                        | (StackOperation::Preview, PreviewBranch(..))
                        | (StackOperation::Merge, MergeBranch(..))
                        | (StackOperation::Promote, PromoteBranch(_))
                        | (StackOperation::Rollback, RollbackBranch { .. })
                        | (StackOperation::Points, ListRestorePoints { .. })
                        | (StackOperation::Fork, CreateBranchFromPoint { .. })
                ) {
                    return Err(Error::InvalidArgument("wrong stack operation".into()).into());
                }
                request
            }
        };
        self.user_ops.console_branch(ctx.auth, request).await
    }
}

fn parse_stack_list(query: &str) -> model::Result<ListStackReq> {
    let params = parse_query(query)?;
    let limit = query_param(&params, "limit")
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| Error::InvalidArgument("stack page limit must be an integer".into()))?;
    Ok(ListStackReq {
        prefix: query_param(&params, "prefix").map(str::to_owned),
        page: PageReq {
            limit,
            cursor: query_param(&params, "cursor").map(str::to_owned),
        },
    })
}

