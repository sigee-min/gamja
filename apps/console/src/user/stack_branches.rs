#![forbid(unsafe_code)]

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::branch_stack::{
    CreateStackReq, ListStackReq, Page, RequiredPermission, StackAuthContext,
    StackBranchAuthorizer, StackBranchPort, StackRef, required_create_permissions,
    required_delete_permission, required_get_permission, required_list_permission,
    validate_stack_name,
};
use gateway_kit::runtime::{spawn_blocking_mutation, spawn_blocking_read};
use model::Error;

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

struct ConsoleStackAuthorizer<'a> {
    ops: &'a UserOpsService,
    caller: &'a UserHttpAuth,
}

impl StackBranchAuthorizer for ConsoleStackAuthorizer<'_> {
    type Error = UserApiError;

    async fn authorize(&self, permissions: &[RequiredPermission]) -> ApiResult<()> {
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
        .await
    }
}

// The signed route must enforce the STS session policy and inline policy
// in addition to the role policy. Portal callers keep the cookie gate.
struct SignedAuthorizer<'a> {
    images: bool,
    ops: &'a UserOpsService,
    session: std::sync::Arc<auth::sts::SigningSession>,
}
impl StackBranchAuthorizer for SignedAuthorizer<'_> {
    type Error = UserApiError;
    async fn authorize(&self, permissions: &[RequiredPermission]) -> ApiResult<()> {
        let session = self.session.clone();
        let checks = permissions.to_vec();
        let authorizer = self.images.then(|| self.ops.authority.authorizer().clone());
        self.ops
            .authority
            .run_authz_blocking(move || {
                for p in checks {
                    if !session.allows(p.action, &p.resource_arn)? {
                        return Err(Error::Unauthorized);
                    }
                    if let Some(ref authorizer) = authorizer {
                        let principal = session.authz_principal().ok_or(Error::Unauthorized)?;
                        let mut request =
                            authorizer.control_plane_request(p.action, &p.resource_arn)?;
                        request.email_verified = session.email_verified();
                        request.inline_policy_json = session.inline_policy_json();
                        request.session_policy_json = session.session_policy_json();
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

impl SignedAuthorizer<'_> {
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

impl UserOpsService {
    pub(crate) async fn public_branch(
        &self,
        caller: &UserHttpAuth,
        session: auth::sts::SigningSession,
        region: &str,
        request: contracts::branch_stack::BranchRequest,
    ) -> ApiResult<http::Response<crate::shared::http::BoxBody>> {
        use crate::shared::http::json_response;
        use contracts::branch_stack::{BranchRequest::*, MainScope, Promote};
        let mut ctx = self.stack_context(caller).await?;
        if !ctx.region.is_empty() && ctx.region != region {
            return Err(Error::Unauthorized.into());
        }
        ctx.region = region.to_owned();
        let auth = SignedAuthorizer {
            images: matches!(&request, DiffBranch(_, req) if req.detail),
            ops: self,
            session: std::sync::Arc::new(session),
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
        let main = |members| MainScope::new(members).map_err(Error::from);
        match request {
            CreateBranch(req) => {
                public_name(&req.name)?;
                req.validate().map_err(Error::from)?;
                auth.authorize(&required_create_permissions(&ctx, &req))
                    .await?;
                let client = self.pool.branch_client()?;
                let value = spawn_blocking_mutation("create stack branch", move || {
                    client.create(&ctx, req).map_err(Error::from)
                })
                .await?;
                Ok(json_response(&value)?)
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
                Ok(json_response(&value)?)
            }
            ListBranches(req) => {
                auth.authorize(&[required_list_permission(&ctx)]).await?;
                let client = self.pool.branch_client()?;
                let mut page = spawn_blocking_read("list stack branches", move || {
                    client.list(&ctx, req).map_err(Error::from)
                })
                .await?;
                page.items.retain(|s| !backing_stack(&s.name));
                Ok(json_response(&page)?)
            }
            DeleteBranch(name) => {
                public_name(&name)?;
                auth.authorize(&[required_delete_permission(&ctx, &name)])
                    .await?;
                let client = self.pool.branch_client()?;
                spawn_blocking_mutation("delete stack branch", move || {
                    client.delete(&ctx, &name).map_err(Error::from)
                })
                .await?;
                Ok(json_response(&())?)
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

    async fn authorize_stack_create(
        &self,
        caller: &UserHttpAuth,
        req: &CreateStackReq,
    ) -> ApiResult<StackAuthContext> {
        let ctx = self.stack_context(caller).await?;
        ConsoleStackAuthorizer { ops: self, caller }
            .authorize(&required_create_permissions(&ctx, req))
            .await?;
        Ok(ctx)
    }

    pub(crate) async fn user_create_stack_branch(
        &self,
        caller: &UserHttpAuth,
        req: CreateStackReq,
    ) -> ApiResult<StackRef> {
        public_name(&req.name)?;
        req.validate().map_err(Error::from)?;
        let ctx = self.authorize_stack_create(caller, &req).await?;
        let client = self.pool.branch_client()?;
        Ok(spawn_blocking_mutation("create stack branch", move || {
            client.create(&ctx, req).map_err(Error::from)
        })
        .await?)
    }

    pub(crate) async fn user_get_stack_branch(
        &self,
        caller: &UserHttpAuth,
        name: String,
    ) -> ApiResult<StackRef> {
        public_name(&name)?;
        let ctx = self.stack_context(caller).await?;
        ConsoleStackAuthorizer { ops: self, caller }
            .authorize(&[required_get_permission(&ctx, &name)])
            .await?;

        let client = self.pool.branch_client()?;
        Ok(spawn_blocking_read("get stack branch", move || {
            client.get(&ctx, &name).map_err(Error::from)
        })
        .await?)
    }

    pub(crate) async fn user_list_stack_branches(
        &self,
        caller: &UserHttpAuth,
        req: ListStackReq,
    ) -> ApiResult<Page<StackRef>> {
        let ctx = self.stack_context(caller).await?;
        ConsoleStackAuthorizer { ops: self, caller }
            .authorize(&[required_list_permission(&ctx)])
            .await?;

        let client = self.pool.branch_client()?;
        Ok(spawn_blocking_read("list stack branches", move || {
            let mut page = client.list(&ctx, req).map_err(Error::from)?;
            page.items.retain(|s| !backing_stack(&s.name));
            Ok(page)
        })
        .await?)
    }

    pub(crate) async fn user_delete_stack_branch(
        &self,
        caller: &UserHttpAuth,
        name: String,
    ) -> ApiResult<()> {
        public_name(&name)?;
        let ctx = self.stack_context(caller).await?;
        ConsoleStackAuthorizer { ops: self, caller }
            .authorize(&[required_delete_permission(&ctx, &name)])
            .await?;

        let client = self.pool.branch_client()?;
        Ok(spawn_blocking_mutation("delete stack branch", move || {
            client.delete(&ctx, &name).map_err(Error::from)
        })
        .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
                                ops.user_create_stack_branch(&caller, req).await,
                                Err(UserApiError::Forbidden(
                                    "stack branch access denied by IAM policy"
                                ))
                            ));
                        } else {
                            ops.authorize_stack_create(&caller, &req).await.unwrap();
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
        let auth = ConsoleStackAuthorizer {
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
