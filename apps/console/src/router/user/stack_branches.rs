#![forbid(unsafe_code)]

use super::{
    super::{
        codec::{parse_json, parse_query, query_param},
        requirements_user::StackOperation,
    },
    BoxBody, UserRouteCtx, UserRouterState,
};
use crate::user_ops::ApiResult;
use contracts::branch_stack::{BranchRequest, ListStackReq, PageReq};
use http::Response;
use model::Error;

#[derive(serde::Deserialize)]
struct StackName {
    name: String,
}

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
            StackOperation::Delete => DeleteBranch(parse_json::<StackName>(ctx.body_bytes)?.name),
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

#[cfg(test)]
mod tests {
    use super::super::{
        UserRouteMethod,
        routes::{UserDomain, match_domain_route},
    };
    use super::*;
    use crate::router::{
        requirements::{ResolvedRequirement, resolve_route_requirement},
        requirements_user::STACK_ROUTES,
    };
    use contracts::iam_actions::branch;
    use http::Method;

    #[test]
    fn stack_operations_match_handler_scoped_requirements() {
        let expected = [
            (
                Method::POST,
                "",
                StackOperation::Create,
                branch::CREATE_BRANCH,
            ),
            (Method::GET, "", StackOperation::List, branch::LIST_BRANCHES),
            (Method::GET, "/get", StackOperation::Get, branch::GET_BRANCH),
            (
                Method::POST,
                "/delete",
                StackOperation::Delete,
                branch::DELETE_BRANCH,
            ),
            (
                Method::POST,
                "/diff",
                StackOperation::Diff,
                branch::DIFF_BRANCH,
            ),
            (
                Method::POST,
                "/preview",
                StackOperation::Preview,
                branch::MERGE_BRANCH,
            ),
            (
                Method::POST,
                "/merge",
                StackOperation::Merge,
                branch::MERGE_BRANCH,
            ),
            (
                Method::POST,
                "/promote",
                StackOperation::Promote,
                branch::MERGE_BRANCH,
            ),
            (
                Method::POST,
                "/rollback",
                StackOperation::Rollback,
                branch::ROLLBACK_BRANCH,
            ),
            (
                Method::POST,
                "/points",
                StackOperation::Points,
                branch::LIST_RESTORE_POINTS,
            ),
            (
                Method::POST,
                "/fork",
                StackOperation::Fork,
                branch::CREATE_BRANCH,
            ),
        ];
        assert_eq!(STACK_ROUTES.len(), expected.len());
        for suffix in expected
            .iter()
            .map(|e| e.1)
            .chain(["/unknown", "/", "/get/extra"])
        {
            let path = format!("/console/api/user/stack-branches{suffix}");
            assert!(matches!(
                match_domain_route(&path),
                Some((UserDomain::StackBranches, _))
            ));
            for method in [
                Method::GET,
                Method::POST,
                Method::HEAD,
                Method::DELETE,
                Method::PUT,
                Method::PATCH,
            ] {
                let entry = expected
                    .iter()
                    .find(|(m, s, _, _)| *m == method && *s == suffix);
                assert_eq!(
                    StackOperation::resolve(UserRouteMethod::from_http(&method), &path),
                    entry.map(|e| e.2),
                    "{method} {path}"
                );
                assert_eq!(
                    resolve_route_requirement(&method, &path, ""),
                    entry.map(|e| ResolvedRequirement::HandlerScoped { action: e.3 }),
                    "{method} {path}"
                );
            }
        }
    }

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
