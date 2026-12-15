#![forbid(unsafe_code)]
//! IAM-scoped User Space branch ACLs and CRUD operations for `gamja-console`.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::{
    authz::Arn,
    branch::{
        AsOfPoint, BranchFrameFormat, BranchId, BranchOwner, BranchRef, BranchScope,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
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
        self.authorize_branch_id(auth, &parsed, branch_act::GET_BRANCH, false)
            .await
            .map(drop)
    }

    pub(super) async fn authorize_branch_id(
        &self,
        auth: &UserHttpAuth,
        id: &BranchId,
        action: &str,
        write: bool,
    ) -> ApiResult<BranchRef> {
        let (caller, is_admin) = self.authorize_branch_action(auth, id, action).await?;
        let branch = self.catalogs.branches.get_branch(id)?;
        self.authorize_persisted_branch(auth, &branch, &caller, is_admin, write)
            .await?;
        Ok(branch)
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

    /// Single canonical ownership check for selectors, list, projections, and every mutation:
    /// Neither an ownerless branch nor an unresolved legacy owner proves access.
    pub(super) async fn authorize_persisted_branch(
        &self,
        auth: &UserHttpAuth,
        branch: &BranchRef,
        caller: &BranchOwner,
        is_admin: bool,
        write: bool,
    ) -> ApiResult<()> {
        let owned = is_admin
            || branch
                .owner
                .as_ref()
                .is_some_and(|owner| owner.owns(caller));
        if !owned {
            return Err(UserApiError::Forbidden("cross-tenant branch access denied"));
        }
        self.authorize_branch_scope(auth, &branch.scope, write)
            .await
    }

    pub(crate) async fn authorize_branch_scope(
        &self,
        auth: &UserHttpAuth,
        scope: &BranchScope,
        write: bool,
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
                .await?;
                if write {
                    let put_ok = self
                        .authorize_authz(
                            auth,
                            s3::PUT_OBJECT,
                            &Arn::s3_object(bucket, "*").to_gamja_arn(),
                        )
                        .await?;
                    if !put_ok {
                        self.require_authz(
                            auth,
                            s3::CREATE_BUCKET,
                            &Arn::s3_bucket(bucket).to_gamja_arn(),
                            "bucket branch mutation denied by IAM policy",
                        )
                        .await?;
                    }
                }
                Ok(())
            }
            BranchScope::Table(table) => {
                let action = if write { "put" } else { "get" };
                self.authorize_table(auth, table, action).await
            }
            BranchScope::Volume(vol_id) => {
                let action = if write { "snapshot" } else { "get" };
                let Some(rec) = self.resolve_real_volume(vol_id)? else {
                    return Err(UserApiError::Forbidden("volume branch access denied"));
                };
                self.require_volume(auth, &rec, action, "volume branch access denied")
                    .await
            }
            BranchScope::Database(_) => Err(UserApiError::Forbidden(
                "database branches require RDB authorization",
            )),
            BranchScope::Namespace(ns) => {
                let (region, _, _) = self.resolve_branch_identity(auth).await?;
                let action = if write {
                    branch_act::CREATE_BRANCH
                } else {
                    branch_act::GET_BRANCH
                };
                self.require_authz(
                    auth,
                    action,
                    &stack_arn(&region, ns, "*"),
                    "cross-tenant namespace branch access denied",
                )
                .await
            }
        }
    }

    pub async fn user_list_branches(
        &self,
        auth: &UserHttpAuth,
        scope: Option<&BranchScope>,
    ) -> ApiResult<Vec<BranchRef>> {
        let (region, account, caller, session_admin) = self.branch_identity_and_admin(auth).await?;
        let is_admin = self.is_branch_admin(auth, session_admin).await?;
        self.require_authz(
            auth,
            branch_act::LIST_BRANCHES,
            &stack_arn(&region, &account, "*"),
            "branch list denied by IAM policy",
        )
        .await?;
        if let Some(s) = scope {
            self.authorize_branch_scope(auth, s, false).await?;
        }
        let branches = self.catalogs.branches.list_branches(scope)?;
        let mut out = Vec::new();
        for branch in branches {
            if !self
                .authorize_authz(
                    auth,
                    branch_act::GET_BRANCH,
                    &stack_arn(&region, &account, branch.branch_id.as_str()),
                )
                .await?
            {
                continue;
            }
            match crate::user_ops::list_filter(
                self.authorize_persisted_branch(auth, &branch, &caller, is_admin, false),
            )
            .await
            {
                Ok(()) => out.push(branch),
                Err(UserApiError::Forbidden(_)) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(out)
    }

    pub async fn user_create_branch(
        &self,
        auth: &UserHttpAuth,
        mut req: CreateBranchReq,
    ) -> ApiResult<BranchRef> {
        req.validate()?;
        let (region, account, caller) = self.resolve_branch_identity(auth).await?;
        self.require_authz(
            auth,
            branch_act::CREATE_BRANCH,
            &stack_arn(&region, &account, req.branch_id.as_str()),
            "branch creation denied by IAM policy",
        )
        .await?;
        self.authorize_branch_scope(auth, &req.scope, true).await?;
        // Legacy agents cannot decode the owner field in an owned create.
        if self.catalogs.branches.branch_frame_format()? == BranchFrameFormat::Gjbr01 {
            return Err(Error::FeatureNotActive.into());
        }
        if let Some(parent) = &req.parent_branch
            && !parent.is_main()
        {
            self.authorize_branch_id(auth, parent, branch_act::GET_BRANCH, false)
                .await?;
        }
        req.owner = Some(caller);
        Ok(self.catalogs.branches.create_branch(&req)?)
    }

    pub async fn user_diff_branches(
        &self,
        auth: &UserHttpAuth,
        req: &DiffBranchReq,
    ) -> ApiResult<DiffPage> {
        req.validate()?;
        if req.source_branch.is_main() && req.target_branch.is_main() {
            self.resolve_branch_identity(auth).await?;
        }
        for id in [&req.source_branch, &req.target_branch] {
            if !id.is_main() {
                self.authorize_branch_id(auth, id, branch_act::DIFF_BRANCH, false)
                    .await?;
            }
        }
        Ok(self.catalogs.branches.diff_branches(req)?)
    }

    pub async fn user_merge_branch(
        &self,
        auth: &UserHttpAuth,
        req: MergeBranchReq,
    ) -> ApiResult<MergeReport> {
        req.validate()?;
        self.authorize_branch_id(auth, &req.source_branch, branch_act::MERGE_BRANCH, true)
            .await?;
        if !req.target_branch.is_main() {
            self.authorize_branch_id(auth, &req.target_branch, branch_act::MERGE_BRANCH, true)
                .await?;
        }
        Ok(self.catalogs.branches.merge_branch(&req)?)
    }

    pub async fn user_delete_branch(
        &self,
        auth: &UserHttpAuth,
        req: &DeleteBranchReq,
    ) -> ApiResult<()> {
        req.validate()?;
        self.authorize_branch_id(auth, &req.branch_id, branch_act::DELETE_BRANCH, true)
            .await?;
        self.catalogs.owners.record_branch_delete(&req.branch_id)?;
        self.catalogs.branches.delete_branch(req)?;
        Ok(())
    }

    pub async fn user_resolve_as_of(&self, auth: &UserHttpAuth, pt: AsOfPoint) -> ApiResult<u64> {
        let (region, account, _) = self.resolve_branch_identity(auth).await?;
        self.require_authz(
            auth,
            branch_act::GET_BRANCH,
            &stack_arn(&region, &account, "*"),
            "branch as-of resolution denied by IAM policy",
        )
        .await?;
        Ok(self.catalogs.branches.resolve_as_of(pt)?)
    }
}
