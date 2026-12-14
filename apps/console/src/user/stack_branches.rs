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

impl UserOpsService {
    async fn stack_context(&self, caller: &UserHttpAuth) -> ApiResult<StackAuthContext> {
        let (region, account, owner) = self.resolve_branch_identity(caller).await?;
        let ctx = StackAuthContext::new(owner.as_str(), account, region);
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
        validate_stack_name(&name).map_err(Error::from)?;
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
            client.list(&ctx, req).map_err(Error::from)
        })
        .await?)
    }

    pub(crate) async fn user_delete_stack_branch(
        &self,
        caller: &UserHttpAuth,
        name: String,
    ) -> ApiResult<()> {
        validate_stack_name(&name).map_err(Error::from)?;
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
            let expected =
                required_create_permissions(&StackAuthContext::new("admin", "root", ""), &req);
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
