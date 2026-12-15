#![forbid(unsafe_code)]

use super::{
    super::{
        codec::{parse_json, parse_query, query_param},
        requirements_user::StackOperation,
    },
    BoxBody, UserRouteCtx, UserRouterState, json_response,
};
use crate::user_ops::ApiResult;
use contracts::branch_stack::{ListStackReq, Page, PageReq, StackMember, StackRef};
use http::Response;
use model::Error;
use serde::{Serialize, Serializer, ser::SerializeMap};

// Console responses historically use lexicographic JSON keys. Borrow the fields
// in that order without changing the contract's serialization for other clients.
struct Ordered<'a, T>(&'a T);

impl<T> Serialize for Ordered<'_, Vec<T>>
where
    for<'a> Ordered<'a, T>: Serialize,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.iter().map(Ordered))
    }
}

// Exhaustive destructuring makes new contract fields a compile-time decision.
macro_rules! ordered_record {
    ($record:ty, $pattern:ident {  $($field:ident $(: $wrap:ident)?),+ $(,)? $(; skip $hidden:ident)? }) => {
        impl Serialize for Ordered<'_, $record> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let $pattern { $($field),+ $(, $hidden: _)? } = self.0;
                let mut map = serializer.serialize_map(None)?;
                $(map.serialize_entry(stringify!($field), &$($wrap)?($field))?;)+
                map.end()
            }
        }
    };
}

ordered_record!(
    Page<StackRef>,
    Page {
        items: Ordered,
        next_cursor
    }
);
ordered_record!(
    StackRef,
    StackRef {
        account,
        arn,
        as_of_ms,
        created_at_ms,
        error,
        members: Ordered,
        name,
        owner_principal,
        region,
        stack_id,
        state,
        step,
        updated_at_ms; skip owner
    }
);
ordered_record!(
    StackMember,
    StackMember {
        base_generation,
        base_timestamp_ms,
        branch_id,
        resource,
        resource_id,
        service,
        shard_id,
    }
);

#[derive(serde::Deserialize)]
struct StackName {
    name: String,
}

impl UserRouterState {
    pub(super) async fn handle_user_stack_branches(
        &self,
        ctx: UserRouteCtx<'_>,
    ) -> ApiResult<Response<BoxBody>> {
        let ops = &self.user_ops;
        match StackOperation::resolve(ctx.method, ctx.path).ok_or(Error::NotFound)? {
            StackOperation::Create => {
                let req = parse_json(ctx.body_bytes)?;
                let stack = ops.user_create_stack_branch(ctx.auth, req).await?;
                Ok(json_response(&Ordered(&stack))?)
            }
            StackOperation::List => {
                let req = parse_stack_list(ctx.query)?;
                let page = ops.user_list_stack_branches(ctx.auth, req).await?;
                Ok(json_response(&Ordered(&page))?)
            }
            StackOperation::Get => {
                let params = parse_query(ctx.query)?;
                let name = query_param(&params, "name").ok_or_else(|| {
                    Error::InvalidArgument("stack branch name is required".into())
                })?;
                let stack = ops.user_get_stack_branch(ctx.auth, name.to_owned()).await?;
                Ok(json_response(&Ordered(&stack))?)
            }
            StackOperation::Delete => {
                let StackName { name } = parse_json(ctx.body_bytes)?;
                ops.user_delete_stack_branch(ctx.auth, name).await?;
                Ok(json_response(&serde_json::json!({ "deleted": true }))?)
            }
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
    use super::super::{
        UserRouteMethod,
        routes::{UserDomain, match_domain_route},
    };
    use super::*;
    use crate::router::{
        requirements::{ResolvedRequirement, resolve_route_requirement},
        requirements_user::STACK_ROUTES,
    };
    use contracts::{
        branch::BranchId,
        branch_stack::{MAX_STACK_MEMBERS, MAX_STACK_PAGE_LIMIT, MemberService, StackState},
        iam_actions::branch,
    };
    use http::Method;
    use http_body_util::BodyExt;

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
        ];
        assert_eq!(STACK_ROUTES.len(), expected.len());
        for suffix in ["", "/get", "/delete", "/unknown", "/", "/get/extra"] {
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

    fn stack_page(rows: usize, members: usize) -> Page<StackRef> {
        Page {
            items: (0..rows)
                .map(|i| StackRef {
                    stack_id: format!("id-{i}"),
                    name: format!("stack-{i}"),
                    account: "account".into(),
                    region: "region".into(),
                    arn: format!("arn:gamja:branch:region:account:stack/{i}"),
                    as_of_ms: 12,
                    state: StackState::Ready,
                    step: 3,
                    members: (0..members)
                        .map(|j| StackMember {
                            service: MemberService::Table,
                            resource: format!("table-{j}"),
                            shard_id: (j % 4) as u32,
                            resource_id: format!("resource-{j}"),
                            branch_id: BranchId::parse("preview").unwrap(),
                            base_timestamp_ms: 10,
                            base_generation: 11,
                        })
                        .collect(),
                    created_at_ms: 13,
                    updated_at_ms: 14,
                    owner_principal: "owner".into(),
                    owner: None,
                    error: None,
                })
                .collect(),
            next_cursor: (rows == 2).then(|| "a&b=c".into()),
        }
    }

    #[tokio::test]
    async fn stack_page_preserves_wire_bytes_without_tree_allocations() {
        for (rows, members) in [
            (0, 0),
            (2, 4),
            (MAX_STACK_PAGE_LIMIT as usize, MAX_STACK_MEMBERS),
        ] {
            let page = stack_page(rows, members);
            let mut expected = None;
            let baseline = allocation_counter::measure(|| {
                expected = Some(json_response(&serde_json::to_value(&page).unwrap()).unwrap());
            });
            let mut actual = None;
            let direct = allocation_counter::measure(|| {
                actual = Some(json_response(&Ordered(&page)).unwrap());
            });
            let (expected, actual) = (expected.unwrap(), actual.unwrap());
            assert_eq!(actual.status(), expected.status());
            assert_eq!(actual.headers(), expected.headers());
            let bytes = actual.into_body().collect().await.unwrap().to_bytes();
            assert!(bytes == expected.into_body().collect().await.unwrap().to_bytes());
            assert!(direct.count_total < baseline.count_total);
            assert!(direct.bytes_total < baseline.bytes_total);
            eprintln!(
                "{rows} rows: allocations {} -> {}, bytes {} -> {}",
                baseline.count_total, direct.count_total, baseline.bytes_total, direct.bytes_total
            );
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
