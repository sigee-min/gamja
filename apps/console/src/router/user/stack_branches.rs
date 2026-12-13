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
                let req = parse_stack_list(ctx.query)?;
                Ok(to_val(ops.user_list_stack_branches(ctx.auth, req).await?)?)
            }
            (UserRouteMethod::Get, "/console/api/user/stack-branches/get") => {
                let params = parse_query(ctx.query)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_list_preserves_encoded_filters_at_pair_limit() {
        let mut query = String::from("prefix=a%2Fb%2B&cursor=c%26d%3D");
        for i in 0..14 {
            query.push_str(&format!("&k{i}=v"));
        }
        let req = parse_stack_list(&query).unwrap();
        assert_eq!(req.prefix.as_deref(), Some("a/b+"));
        assert_eq!(req.page.cursor.as_deref(), Some("c&d="));
        for invalid in [
            &format!("{query}&limit=2")[..],
            "cursor=a&%63ursor=b",
            "prefix=x&prefix=y",
        ] {
            assert!(matches!(
                parse_stack_list(invalid),
                Err(Error::InvalidArgument(_))
            ));
        }
    }
}
