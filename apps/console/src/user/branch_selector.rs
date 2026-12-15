#![forbid(unsafe_code)]
//! IAM-scoped User Space branch selector ACLs for `gamja-console`.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::{
    authz::Arn,
    branch::{BranchId, BranchOwner, BranchRef, BranchScope},
    branch_stack::stack_arn,
    iam_actions::{branch as branch_act, s3},
};
use model::Error;

impl UserOpsService {
    /// Derive `(region, account, owner)` for branch IAM evaluation from the authenticated
    /// caller identity (never falling back to hardcoded `"us-east-1"` / `"root"`).
    pub(super) async fn resolve_branch_identity(
        &self,
        auth: &UserHttpAuth,
    ) -> ApiResult<(String, String, BranchOwner)> {
        let (region, account, owner, _) = self.branch_identity_and_admin(auth).await?;
        Ok((region, account, owner))
    }

    async fn branch_identity_and_admin(
        &self,
        auth: &UserHttpAuth,
    ) -> ApiResult<(String, String, BranchOwner, bool)> {
        let invalid =
            |_| UserApiError::Forbidden("invalid authenticated principal for branch authorization");
        if let Some(principal) = &auth.authz_principal {
            let owner = BranchOwner::try_from(principal).map_err(invalid)?;
            let region = principal
                .tags()
                .get("region")
                .or_else(|| principal.claims().get("region").and_then(|v| v.first()))
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            return Ok((region, owner.account_id().to_owned(), owner, false));
        }

        if !auth.cookie.is_empty() {
            #[cfg(test)]
            let _ = crate::shared::auth_gate::AUTHORIZATION_TRACE
                .try_with(|trace| trace.lock().branch_sessions += 1);
            let (owner, is_admin) = self
                .authority
                .checked_branch_owner(&auth.cookie)
                .await
                .map_err(|err| match err {
                    Error::InvalidArgument(_) => invalid(err),
                    other => other.into(),
                })?;
            return Ok((
                String::new(),
                owner.account_id().to_owned(),
                owner,
                is_admin,
            ));
        }

        Err(UserApiError::Forbidden(
            "missing authenticated identity for branch authorization",
        ))
    }

    async fn is_branch_admin(&self, auth: &UserHttpAuth, session_admin: bool) -> ApiResult<bool> {
        if session_admin {
            return Ok(true);
        }
        self.authorize_authz(auth, "system:ConfigPut", "*").await
    }

    pub(crate) async fn validate_user_branch_selector(
        &self,
        auth: &UserHttpAuth,
        branch_name: Option<&str>,
    ) -> ApiResult<()> {
        let Some(name) = branch_name.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(());
        };
        let parsed = BranchId::parse(name)?;
        if parsed.is_main() {
            self.resolve_branch_identity(auth).await?;
            return Ok(());
        }
        let (caller, is_admin) = self
            .authorize_branch_action(auth, &parsed, branch_act::GET_BRANCH)
            .await?;
        let branch = self.catalogs.branches.get_branch(&parsed)?;
        self.authorize_persisted_branch(auth, &branch, &caller, is_admin)
            .await
    }

    pub(super) async fn authorize_branch_action(
        &self,
        auth: &UserHttpAuth,
        id: &BranchId,
        action: &str,
    ) -> ApiResult<(BranchOwner, bool)> {
        let (region, account, caller, session_admin) = self.branch_identity_and_admin(auth).await?;
        let is_admin = self.is_branch_admin(auth, session_admin).await?;
        self.require_authz(
            auth,
            action,
            &stack_arn(&region, &account, id.as_str()),
            "branch access denied by IAM policy",
        )
        .await?;
        Ok((caller, is_admin))
    }

    /// Selectors and projections share the persisted ownership check.
    /// An ownerless branch does not prove access.
    pub(super) async fn authorize_persisted_branch(
        &self,
        auth: &UserHttpAuth,
        branch: &BranchRef,
        caller: &BranchOwner,
        is_admin: bool,
    ) -> ApiResult<()> {
        let owned = is_admin
            || branch
                .owner
                .as_ref()
                .is_some_and(|owner| owner.owns(caller));
        if !owned {
            return Err(UserApiError::Forbidden("cross-tenant branch access denied"));
        }
        self.authorize_branch_scope(auth, &branch.scope).await
    }

    async fn authorize_branch_scope(
        &self,
        auth: &UserHttpAuth,
        scope: &BranchScope,
    ) -> ApiResult<()> {
        scope.validate()?;
        match scope {
            BranchScope::Bucket(bucket) => {
                self.require_authz(
                    auth,
                    s3::LIST_BUCKET,
                    &Arn::s3_bucket(bucket).to_gamja_arn(),
                    "bucket branch access denied",
                )
                .await
            }
            BranchScope::Table(table) => self.authorize_table(auth, table, "get").await,
            BranchScope::Volume(vol_id) => {
                let Some(rec) = self.resolve_real_volume(vol_id)? else {
                    return Err(UserApiError::Forbidden("volume branch access denied"));
                };
                self.require_volume(auth, &rec, "get", "volume branch access denied")
                    .await
            }
            BranchScope::Database(_) => Err(UserApiError::Forbidden(
                "database branches require RDB authorization",
            )),
            BranchScope::Namespace(ns) => {
                let (region, _, _) = self.resolve_branch_identity(auth).await?;
                self.require_authz(
                    auth,
                    branch_act::GET_BRANCH,
                    &stack_arn(&region, ns, "*"),
                    "cross-tenant namespace branch access denied",
                )
                .await
            }
        }
    }
}
