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
        for permission in permissions {
            self.ops
                .require_authz(
                    self.caller,
                    permission.action,
                    &permission.resource_arn,
                    "stack branch access denied by IAM policy",
                )
                .await?;
        }
        Ok(())
    }
}

impl UserOpsService {
    async fn stack_context(&self, caller: &UserHttpAuth) -> ApiResult<StackAuthContext> {
        let (region, account) = self.resolve_branch_auth_scope(caller).await?;
        let owner = self.resolve_caller_branch_owner(caller).await?;
        let ctx = StackAuthContext::new(owner.as_str(), account, region);
        ctx.validate().map_err(Error::from)?;
        Ok(ctx)
    }

    pub(crate) async fn user_create_stack_branch(
        &self,
        caller: &UserHttpAuth,
        req: CreateStackReq,
    ) -> ApiResult<StackRef> {
        req.validate().map_err(Error::from)?;
        let ctx = self.stack_context(caller).await?;
        ConsoleStackAuthorizer { ops: self, caller }
            .authorize(&required_create_permissions(&ctx, &req))
            .await?;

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
