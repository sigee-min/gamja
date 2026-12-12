#![forbid(unsafe_code)]

use super::{
    super::codec::{parse_json, parse_query, query_param, to_val},
    UserRouteCtx, UserRouteMethod, UserRouterState,
};
use crate::user_ops::ApiResult;
use contracts::branch_stack::{ListStackReq, PageReq};
use model::Error;

#[derive(serde::Deserialize)]
struct StackName {
    name: String,
}

impl UserRouterState {
    pub(super) async fn handle_user_stack_branches(
        &self,
        ctx: UserRouteCtx<'_>,
    ) -> ApiResult<serde_json::Value> {
        let ops = &self.user_ops;
        match (ctx.method, ctx.path) {
            (UserRouteMethod::Post, "/console/api/user/stack-branches") => {
                let req = parse_json(ctx.body_bytes)?;
                Ok(to_val(ops.user_create_stack_branch(ctx.auth, req).await?)?)
            }
            (UserRouteMethod::Get, "/console/api/user/stack-branches") => {
                let params = parse_query(ctx.query);
                let limit = query_param(&params, "limit")
                    .map(str::parse::<u32>)
                    .transpose()
                    .map_err(|_| {
                        Error::InvalidArgument("stack page limit must be an integer".into())
                    })?;
                let req = ListStackReq {
                    prefix: query_param(&params, "prefix").map(str::to_owned),
                    page: PageReq {
                        limit,
                        cursor: query_param(&params, "cursor").map(str::to_owned),
                    },
                };
                Ok(to_val(ops.user_list_stack_branches(ctx.auth, req).await?)?)
            }
            (UserRouteMethod::Get, "/console/api/user/stack-branches/get") => {
                let params = parse_query(ctx.query);
                let name = query_param(&params, "name").ok_or_else(|| {
                    Error::InvalidArgument("stack branch name is required".into())
                })?;
                Ok(to_val(
                    ops.user_get_stack_branch(ctx.auth, name.to_owned()).await?,
                )?)
            }
            (UserRouteMethod::Post, "/console/api/user/stack-branches/delete") => {
                let StackName { name } = parse_json(ctx.body_bytes)?;
                ops.user_delete_stack_branch(ctx.auth, name).await?;
                Ok(serde_json::json!({ "deleted": true }))
            }
            _ => Err(Error::NotFound.into()),
        }
    }
}
