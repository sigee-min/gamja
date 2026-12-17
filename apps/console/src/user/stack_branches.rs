#![forbid(unsafe_code)]

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::branch_stack::{
    Page, RequiredPermission, StackAuthContext, StackBranchAuthorizer, StackBranchPort,
    StackMember, StackRef, required_create_permissions, required_delete_permission,
    required_get_permission, required_list_permission, validate_stack_name,
};
use gateway_kit::runtime::{spawn_blocking_mutation, spawn_blocking_read};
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

fn backing_stack(name: &str) -> bool {
    name.strip_prefix("restore-")
        .is_some_and(|id| contracts::request_id::Ulid::parse_strict(id).is_ok())
}

fn public_name(name: &str) -> ApiResult<()> {
    validate_stack_name(name).map_err(Error::from)?;
    if backing_stack(name) {
        return Err(Error::NotFound.into());
    }
    Ok(())
}

// The signed route must enforce the STS session policy and inline policy
// in addition to the role policy. Portal callers keep the cookie gate.
struct BranchAuthorizer<'a> {
    caller: &'a UserHttpAuth,
    images: bool,
    ops: &'a UserOpsService,
    session: Option<std::sync::Arc<auth::sts::SigningSession>>,
}
impl StackBranchAuthorizer for BranchAuthorizer<'_> {
    type Error = UserApiError;
    async fn authorize(&self, permissions: &[RequiredPermission]) -> ApiResult<()> {
        let session = self.session.clone();
        let cookie_principal = if session.is_none() {
            let checks = permissions
                .iter()
                .map(|p| (p.action, p.resource_arn.clone()))
                .collect::<Vec<_>>();
            crate::shared::auth_gate::require_ordered(
                &self.ops.authority,
                self.caller,
                checks,
                "stack branch access denied by IAM policy",
            )
            .await?;
            if !self.images {
                return Ok(());
            }
            Some(
                self.ops
                    .authority
                    .console_action_principal(&self.caller.cookie, &self.caller.csrf_token, None)
                    .await?,
            )
        } else {
            None
        };
        let checks = permissions.to_vec();
        let authorizer = self.images.then(|| self.ops.authority.authorizer().clone());
        self.ops
            .authority
            .run_authz_blocking(move || {
                for p in checks {
                    if let Some(session) = &session
                        && !session.allows(p.action, &p.resource_arn)?
                    {
                        return Err(Error::Unauthorized);
                    }
                    if let Some(ref authorizer) = authorizer {
                        let principal = session
                            .as_ref()
                            .and_then(|s| s.authz_principal())
                            .or(cookie_principal.as_ref())
                            .ok_or(Error::Unauthorized)?;
                        let mut request =
                            authorizer.control_plane_request(p.action, &p.resource_arn)?;
                        if let Some(session) = &session {
                            request.email_verified = session.email_verified();
                            request.inline_policy_json = session.inline_policy_json();
                            request.session_policy_json = session.session_policy_json();
                        }
                        // Full images have no projection or leading-key/tag evidence.
                        // Reject policies needing that evidence before owner reads.
                        request.tag_loader = Some(&|_| Err(Error::Unauthorized));
                        if !authorizer.authorize(principal, &request)?.is_allow() {
                            return Err(Error::Unauthorized);
                        }
                    }
                }
                Ok(())
            })
            .await?;
        Ok(())
    }
}

impl BranchAuthorizer<'_> {
    // A wildcard member check alone cannot exclude a per-object deny.
    async fn authorize_images(
        &self,
        result: &contracts::branch_stack::StackDiffPage,
    ) -> ApiResult<()> {
        use contracts::{
            authz::Arn, branch::DiffKey, branch_stack::MemberService, iam_actions::s3,
        };
        let member = &result.member;
        if result.details.as_ref().map(Vec::len) != Some(result.page.entries.len()) {
            return Err(Error::Unauthorized.into());
        }
        let mut checks = Vec::new();
        for entry in &result.page.entries {
            match &entry.key {
                DiffKey::S3 { bucket, key, .. }
                    if member.service == MemberService::S3 && bucket == &member.resource =>
                {
                    checks.push(RequiredPermission {
                        action: s3::GET_OBJECT,
                        resource_arn: Arn::s3_object(bucket, key).to_gamja_arn(),
                    })
                }
                DiffKey::Table { table, .. }
                    if member.service == MemberService::Table && table == &member.resource => {}
                DiffKey::Rdb { database, .. } | DiffKey::RdbSchema { database, .. }
                    if member.service == MemberService::Rdb && database == &member.resource => {}
                _ => return Err(Error::Unauthorized.into()),
            }
        }
        if !checks.is_empty() {
            self.authorize(&checks).await?;
        }
        Ok(())
    }
}

fn read_error(error: contracts::branch_stack::StackBranchError) -> UserApiError {
    use contracts::branch_stack::StackBranchError::*;
    let (status, body) = match error {
        StaleCut => (409, serde_json::json!(StaleCut)),
        UnsupportedService(service) => (422, serde_json::json!(UnsupportedService(service))),
        Internal(_) => (503, serde_json::json!("Unavailable")),
        other => return Error::from(other).into(),
    };
    UserApiError::Json {
        status,
        body,
        request_id: None,
    }
}

fn mutation_error(error: contracts::branch_stack::StackBranchError) -> UserApiError {
    use contracts::branch_stack::StackBranchError::*;
    match error {
        err @ (StackExists(_) | StackIdMismatch { .. } | StackBusy { .. }) => {
            match serde_json::to_value(err) {
                Ok(body) => UserApiError::Json {
                    status: 409,
                    body,
                    request_id: None,
                },
                Err(e) => Error::backend(e).into(),
            }
        }
        other => Error::from(other).into(),
    }
}

impl UserOpsService {
    pub(crate) async fn public_branch(
        &self,
        caller: &UserHttpAuth,
        session: auth::sts::SigningSession,
        region: &str,
        request: contracts::branch_stack::BranchRequest,
    ) -> ApiResult<http::Response<crate::shared::http::BoxBody>> {
        self.dispatch_branch(caller, Some(session), Some(region), request)
            .await
    }

    async fn dispatch_branch(
        &self,
        caller: &UserHttpAuth,
        session: Option<auth::sts::SigningSession>,
        region: Option<&str>,
        request: contracts::branch_stack::BranchRequest,
    ) -> ApiResult<http::Response<crate::shared::http::BoxBody>> {
        use crate::shared::http::json_response;
        use contracts::branch_stack::{BranchRequest::*, MainScope, Promote};
        let mut ctx = self.stack_context(caller).await?;
        if let Some(region) = region {
            if !ctx.region.is_empty() && ctx.region != region {
                return Err(Error::Unauthorized.into());
            }
            ctx.region = region.to_owned();
        }
        let auth = BranchAuthorizer {
            images: matches!(&request, DiffBranch(_, req) if req.detail),
            ops: self,
            caller,
            session: session.map(std::sync::Arc::new),
        };
        macro_rules! admitted {
            ($method:ident, $admission:expr) => {{
                let admitted = $admission.await.map_err(Error::from)?;
                let client = self.pool.branch_client()?;
                let value = spawn_blocking_mutation(stringify!($method), move || {
                    Ok(client.$method(admitted))
                })
                .await?;
                match value {
                    Ok(value) => Ok(json_response(&value)?),
                    Err(
                        conflict @ contracts::branch_stack::StackBranchError::MergeConflict {
                            ..
                        },
                    ) => Err(UserApiError::Json {
                        status: 409,
                        body: serde_json::to_value(conflict).map_err(Error::backend)?,
                        request_id: None,
                    }),
                    Err(error) => Err(Error::from(error).into()),
                }
            }};
        }
        // Preserve the public API's qualified owner and the portal's audit label only.
        macro_rules! stack_response {
            ($value:expr) => {
                if region.is_some() {
                    Ok(json_response(&$value)?)
                } else {
                    Ok(json_response(&Ordered(&$value))?)
                }
            };
        }
        let main = |members| MainScope::new(members).map_err(Error::from);
        match request {
            CreateBranch(req) => {
                public_name(&req.name)?;
                req.validate().map_err(Error::from)?;
                auth.authorize(&required_create_permissions(&ctx, &req))
                    .await?;
                let client = self.pool.branch_client()?;
                let value = spawn_blocking_mutation("create stack branch", move || {
                    Ok(client.create(&ctx, req))
                })
                .await?
                .map_err(mutation_error)?;
                stack_response!(value)
            }
            GetBranch(name) => {
                public_name(&name)?;
                auth.authorize(&[required_get_permission(&ctx, &name)])
                    .await?;
                let client = self.pool.branch_client()?;
                let value = spawn_blocking_read("get stack branch", move || {
                    client.get(&ctx, &name).map_err(Error::from)
                })
                .await?;
                stack_response!(value)
            }
            ListBranches(req) => {
                auth.authorize(&[required_list_permission(&ctx)]).await?;
                let client = self.pool.branch_client()?;
                let mut page = spawn_blocking_read("list stack branches", move || {
                    client.list(&ctx, req).map_err(Error::from)
                })
                .await?;
                page.items.retain(|s| !backing_stack(&s.name));
                stack_response!(page)
            }
            DeleteBranch(req) => {
                public_name(&req.name)?;
                req.validate().map_err(Error::from)?;
                auth.authorize(&[required_delete_permission(&ctx, &req.name)])
                    .await?;
                let client = self.pool.branch_client()?;
                spawn_blocking_mutation(
                    "delete stack branch",
                    move || Ok(client.delete(&ctx, req)),
                )
                .await?
                .map_err(mutation_error)?;
                if region.is_some() {
                    Ok(json_response(&())?)
                } else {
                    Ok(json_response(&serde_json::json!({ "deleted":true }))?)
                }
            }
            DiffBranch(scope, req) => {
                public_name(&scope.name)?;
                let admitted = req
                    .authorize(ctx, scope, &auth)
                    .await
                    .map_err(Error::from)?;
                let client = self.pool.branch_client()?;
                let result = spawn_blocking_read("stack diff", move || Ok(client.diff(admitted)))
                    .await?
                    .map_err(read_error)?;
                if auth.images {
                    auth.authorize_images(&result).await?;
                } else if result.details.is_some() {
                    return Err(Error::Unauthorized.into());
                }
                Ok(json_response(&result)?)
            }
            PreviewBranch(scope, req) => {
                public_name(&scope.name)?;
                let admitted = req
                    .authorize(ctx, scope, &auth)
                    .await
                    .map_err(Error::from)?;
                let client = self.pool.branch_client()?;
                let result =
                    spawn_blocking_read("stack preview", move || Ok(client.preview(admitted)))
                        .await?
                        .map_err(read_error)?;
                Ok(json_response(&result)?)
            }
            MergeBranch(scope, req) => {
                public_name(&scope.name)?;
                admitted!(merge, req.authorize(ctx, scope, &auth))
            }
            PromoteBranch(scope) => {
                public_name(&scope.name)?;
                admitted!(promote, Promote.authorize(ctx, scope, &auth))
            }
            CreateBranchFromPoint { members, request } => {
                public_name(&request.destination)?;
                admitted!(
                    fork_restore_point,
                    request.authorize_main(ctx, main(members)?, &auth)
                )
            }
            RollbackBranch { members, request } => {
                admitted!(rollback, request.authorize_main(ctx, main(members)?, &auth))
            }
            CreateRestorePoint { members, request } => admitted!(
                create_restore_point,
                request.authorize_main(ctx, main(members)?, &auth)
            ),
            ListRestorePoints { members, request } => admitted!(
                list_restore_points,
                request.authorize_main(ctx, main(members)?, &auth)
            ),
            DeleteRestorePoint { members, request } => admitted!(
                delete_restore_point,
                request.authorize_main(ctx, main(members)?, &auth)
            ),
        }
    }

    async fn stack_context(&self, caller: &UserHttpAuth) -> ApiResult<StackAuthContext> {
        let (region, _, owner) = self.resolve_branch_identity(caller).await?;
        let ctx = StackAuthContext::new(caller.principal.clone(), owner, region);
        ctx.validate().map_err(Error::from)?;
        Ok(ctx)
    }

    pub(crate) async fn console_branch(
        &self,
        caller: &UserHttpAuth,
        request: contracts::branch_stack::BranchRequest,
    ) -> ApiResult<http::Response<crate::shared::http::BoxBody>> {
        let session = match caller.signing_access_key.as_deref() {
            Some(key) => Some(
                self.authority
                    .signing_session(key)
                    .await?
                    .ok_or(Error::Unauthorized)?,
            ),
            None if !caller.cookie.is_empty() => None,
            None => return Err(Error::Unauthorized.into()),
        };
        self.dispatch_branch(caller, session, None, request)
            .await
            .map_err(|error| match error {
                UserApiError::Core(Error::Unauthorized) => {
                    UserApiError::Forbidden("stack branch access denied by IAM policy")
                }
                other => other,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::http::json_response;
    use contracts::{
        branch::BranchId,
        branch_stack::{BranchRequest, CreateStackReq, MAX_STACK_PAGE_LIMIT, StackState},
    };
    use http_body_util::BodyExt;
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

    use crate::shared::auth_gate::{
        AUTHORIZATION_TRACE, AuthorizationTrace, ensure_root_admin_role,
    };
    use auth::authz::{ActorAuthority, UpsertRoleInput};
    use contracts::{
        RequestId,
        branch::AsOfPoint,
        branch_stack::{MAX_STACK_MEMBERS, MemberService, MemberSpec},
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn ordered_stack_create_checks_share_one_job_and_stop_before_mutation() {
        let id = RequestId::try_new().unwrap();
        let ops = crate::user_ops::tests::test_user_ops(None).await;
        ensure_root_admin_role(&ops.authority).await.unwrap();
        let session = ops
            .authority
            .local_login(
                std::net::Ipv4Addr::LOCALHOST.into(),
                "admin",
                zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
            )
            .await
            .unwrap();
        let caller = UserHttpAuth {
            principal: session.principal,
            cookie: session.cookie,
            csrf_token: session.csrf_token,
            signing_access_key: None,
            signing_credential: None,
            authz_principal: None,
        };
        let ctx = ops.stack_context(&caller).await.unwrap();
        let policy = serde_json::json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"*","Resource":"*"},
            {"Effect":"Deny","Action":contracts::iam_actions::s3::GET_OBJECT,
             "Resource":contracts::authz::Arn::s3_object("blocked-bucket","*").to_gamja_arn()},
            {"Effect":"Deny","Action":contracts::iam_actions::dynamodb::PUT_ITEM,
             "Resource":contracts::authz::Arn::table(&ctx.region,&ctx.account,"blocked-table").to_gamja_arn()}
        ]});
        ops.authority
            .authz_store()
            .upsert_role(
                &ActorAuthority::root(),
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: "Administrator".into(),
                    description: None,
                    trust_policy_json: crate::shared::auth_gate::ROOT_ADMIN_TRUST_POLICY.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(policy.to_string()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: true,
                    enabled: true,
                },
            )
            .unwrap();
        ops.authority.sync_authz_epoch().unwrap();
        for (count, deny) in [
            (1, None),
            (MAX_STACK_MEMBERS, None),
            (MAX_STACK_MEMBERS, Some(0)),
            (MAX_STACK_MEMBERS, Some(MAX_STACK_MEMBERS - 1)),
        ] {
            let req = CreateStackReq {
                name: "example".into(),
                as_of: AsOfPoint::Latest,
                creation_token: Some("tok-auth-check".into()),
                members: (0..count)
                    .map(|i| {
                        MemberSpec::new(
                            MemberService::S3,
                            if Some(i) == deny {
                                "blocked-bucket".to_owned()
                            } else {
                                format!("allowed-{i}")
                            },
                        )
                    })
                    .collect(),
            };
            req.validate().unwrap();
            let expected = required_create_permissions(
                &StackAuthContext::new("admin", contracts::branch::BranchOwner::local_admin(), ""),
                &req,
            );
            let trace = Arc::new(parking_lot::Mutex::new(AuthorizationTrace::default()));
            AUTHORIZATION_TRACE
                .scope(
                    trace.clone(),
                    gateway_kit::http::with_request_id_span(id, async {
                        if deny.is_some() {
                            assert!(matches!(
                                ops.console_branch(&caller, BranchRequest::CreateBranch(req))
                                    .await,
                                Err(UserApiError::Forbidden(
                                    "stack branch access denied by IAM policy"
                                ))
                            ));
                        } else {
                            let ctx = ops.stack_context(&caller).await.unwrap();
                            BranchAuthorizer {
                                images: false,
                                session: None,
                                ops: &ops,
                                caller: &caller,
                            }
                            .authorize(&required_create_permissions(&ctx, &req))
                            .await
                            .unwrap();
                        }
                    }),
                )
                .await;
            let trace = trace.lock();
            assert_eq!(
                (
                    trace.branch_sessions,
                    trace.cookie_resolutions,
                    trace.submissions
                ),
                (1, 1, 1)
            );
            assert_eq!(
                trace.checks,
                expected
                    .into_iter()
                    .take(deny.map_or(count + 1, |i| i + 2))
                    .map(|p| (p.action.to_owned(), p.resource_arn, Some(id)))
                    .collect::<Vec<_>>()
            );
        }

        use contracts::branch_stack::{Promote, RollbackReq, StackBranchError, StackScope};
        let auth = BranchAuthorizer {
            images: false,
            session: None,
            ops: &ops,
            caller: &caller,
        };
        for (table, deny) in [("allowed-table", false), ("blocked-table", true)] {
            let scope = StackScope {
                name: "example".into(),
                members: vec![
                    MemberSpec::new(MemberService::S3, "allowed-bucket"),
                    MemberSpec::new(MemberService::Table, table),
                ],
            };
            let promote = Promote.authorize(ctx.clone(), scope.clone(), &auth).await;
            let rollback = RollbackReq::AsOfMs(1)
                .authorize(ctx.clone(), scope, &auth)
                .await;
            if deny {
                assert!(matches!(promote, Err(StackBranchError::Unauthorized(_))));
                assert!(matches!(rollback, Err(StackBranchError::Unauthorized(_))));
            } else {
                promote.unwrap();
                rollback.unwrap();
            }
        }
    }
}
