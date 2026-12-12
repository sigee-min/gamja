#![forbid(unsafe_code)]
//! IAM-scoped User Space branch ACLs and CRUD operations for `gamja-console`.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserApiError, UserOpsService},
};
use contracts::{
    authz::{Arn, parse_arn},
    branch::{
        AsOfPoint, BranchDiffEntry, BranchFrameFormat, BranchId, BranchOwner, BranchRef,
        BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeReport,
    },
    branch_stack::stack_arn,
    iam_actions::{branch as branch_act, s3},
};
use model::Error;
use std::collections::BTreeMap;

struct BranchOwnerCheck<'a> {
    caller: &'a BranchOwner,
    legacy_caller: &'a str,
    is_admin: bool,
    use_legacy: bool,
    legacy_map: Option<&'a BTreeMap<String, Vec<u8>>>,
}

impl UserOpsService {
    /// Derive `(region, account)` for branch IAM evaluation from the authenticated
    /// caller identity (never falling back to hardcoded `"us-east-1"` / `"root"`).
    pub(super) async fn resolve_branch_auth_scope(
        &self,
        auth: &UserHttpAuth,
    ) -> ApiResult<(String, String)> {
        if let Some(principal) = &auth.authz_principal {
            let region = principal
                .tags()
                .get("region")
                .or_else(|| principal.claims().get("region").and_then(|v| v.first()))
                .map(String::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let ns = principal.namespace().trim();
            let account = if !ns.is_empty() && ns != "root" {
                ns.to_owned()
            } else if let Some(tid) = principal
                .tags()
                .get("tenant_id")
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                tid.to_owned()
            } else if !ns.is_empty() {
                ns.to_owned()
            } else {
                return Err(UserApiError::Forbidden(
                    "missing authenticated namespace for branch authorization",
                ));
            };
            return Ok((region, account));
        }

        if !auth.cookie.is_empty() {
            let session = self.authority.user_session(&auth.cookie).await?;
            if let Some(role_arn) = session.role.as_deref()
                && let Ok(parsed) = parse_arn(role_arn)
                && !parsed.namespace.is_empty()
            {
                return Ok((String::new(), parsed.namespace));
            }
            if session.is_admin && session.principal == "admin" {
                return Ok((String::new(), "root".to_owned()));
            }
        }

        Err(UserApiError::Forbidden(
            "missing authenticated identity for branch authorization",
        ))
    }

    /// Resolve the canonical [`BranchOwner`] for the authenticated caller in one place.
    pub(super) async fn resolve_caller_branch_owner(
        &self,
        auth: &UserHttpAuth,
    ) -> ApiResult<BranchOwner> {
        if let Some(principal) = &auth.authz_principal {
            return Ok(BranchOwner::from(principal));
        }
        if !auth.cookie.is_empty() {
            let session = self.authority.user_session(&auth.cookie).await?;
            return BranchOwner::parse(&session.principal).map_err(|_| {
                UserApiError::Forbidden("invalid authenticated principal for branch authorization")
            });
        }
        Err(UserApiError::Forbidden(
            "missing authenticated identity for branch authorization",
        ))
    }

    async fn is_branch_admin(&self, auth: &UserHttpAuth) -> ApiResult<bool> {
        if !auth.cookie.is_empty() && self.authority.user_session(&auth.cookie).await?.is_admin {
            return Ok(true);
        }
        self.authorize_authz(auth, "system:ConfigPut", "*").await
    }

    fn use_legacy_branch_owners(&self) -> ApiResult<bool> {
        let format = self.catalogs.branches.branch_frame_format()?;
        Ok(format == BranchFrameFormat::Gjbr01 || !self.branch_migration_done_cached())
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
            return Ok(());
        }
        self.authorize_branch_id(auth, &parsed, branch_act::GET_BRANCH, false)
            .await
    }

    async fn authorize_branch_id(
        &self,
        auth: &UserHttpAuth,
        id: &BranchId,
        action: &str,
        write: bool,
    ) -> ApiResult<()> {
        let use_legacy = self.use_legacy_branch_owners()?;
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        let caller = self.resolve_caller_branch_owner(auth).await?;
        let is_admin = self.is_branch_admin(auth).await?;
        self.require_authz(
            auth,
            action,
            &stack_arn(&region, &account, id.as_str()),
            "branch access denied by IAM policy",
        )
        .await?;
        let branch = self.catalogs.branches.get_branch(id)?;
        let check = BranchOwnerCheck {
            caller: &caller,
            legacy_caller: &auth.principal,
            is_admin,
            use_legacy,
            legacy_map: None,
        };
        self.authorize_persisted_branch(auth, &branch, &check, write)
            .await
    }

    /// Single canonical ownership check for selectors, list, projections, and every mutation:
    /// The owning shard decides whether a matching legacy row can be adopted.
    async fn authorize_persisted_branch(
        &self,
        auth: &UserHttpAuth,
        branch: &BranchRef,
        check: &BranchOwnerCheck<'_>,
        write: bool,
    ) -> ApiResult<()> {
        let owned = check.is_admin || self.matches_branch_owner(branch, check)?;
        if !owned {
            return Err(UserApiError::Forbidden("cross-tenant branch access denied"));
        }
        self.authorize_branch_scope(auth, &branch.scope, write)
            .await
    }

    fn matches_branch_owner(
        &self,
        branch: &BranchRef,
        check: &BranchOwnerCheck<'_>,
    ) -> ApiResult<bool> {
        if branch.owner.is_some() || !check.use_legacy {
            return Ok(branch.owner.as_ref() == Some(check.caller));
        }
        let raw = match check.legacy_map {
            Some(map) => map.get(branch.branch_id.as_str()).cloned(),
            None => self
                .catalogs
                .owners
                .find_legacy_branch_owner(branch.branch_id.as_str())?,
        };
        if let Some(raw) = raw {
            if raw != check.legacy_caller.as_bytes() {
                return Ok(false);
            }
            match self
                .catalogs
                .branches
                .adopt_legacy_owner(&branch.branch_id, check.caller)
            {
                Ok(()) => {}
                Err(Error::FeatureNotActive) => return Ok(true),
                Err(Error::Conflict(_) | Error::NotFound) => return Ok(false),
                Err(_) => {
                    return Err(
                        Error::resource_exhausted("branch owner adoption unavailable").into(),
                    );
                }
            }
        } else if check.legacy_map.is_some() {
            return Ok(false);
        }
        // Migration may have adopted the owner and removed the row after the branch read.
        match self.catalogs.branches.get_branch(&branch.branch_id) {
            Ok(current) => {
                Ok(current.scope == branch.scope && current.owner.as_ref() == Some(check.caller))
            }
            Err(Error::NotFound | Error::Conflict(_)) => Ok(false),
            Err(_) => {
                Err(Error::resource_exhausted("branch owner verification unavailable").into())
            }
        }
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
                    let create_ok = self
                        .authorize_authz(
                            auth,
                            s3::CREATE_BUCKET,
                            &Arn::s3_bucket(bucket).to_gamja_arn(),
                        )
                        .await?;
                    if !put_ok && !create_ok {
                        return Err(UserApiError::Forbidden(
                            "bucket branch mutation denied by IAM policy",
                        ));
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
                if self.authorize_volume(auth, &rec, action).await? {
                    return Ok(());
                }
                Err(UserApiError::Forbidden("volume branch access denied"))
            }
            BranchScope::Namespace(ns) => {
                let (region, _) = self.resolve_branch_auth_scope(auth).await?;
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
        let use_legacy = self.use_legacy_branch_owners()?;
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        let caller = self.resolve_caller_branch_owner(auth).await?;
        let is_admin = self.is_branch_admin(auth).await?;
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
        // Read ownership rows first so list cannot miss an adoption between the two reads.
        let legacy_map = if use_legacy && !is_admin {
            Some(self.catalogs.owners.load_legacy_branch_owners()?)
        } else {
            None
        };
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
            let check = BranchOwnerCheck {
                caller: &caller,
                legacy_caller: &auth.principal,
                is_admin,
                use_legacy,
                legacy_map: legacy_map.as_ref(),
            };
            match self
                .authorize_persisted_branch(auth, &branch, &check, false)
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
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
        let caller = self.resolve_caller_branch_owner(auth).await?;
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
        let branch = self.catalogs.branches.create_branch(&req)?;
        self.retire_legacy_branch_owner(&branch.branch_id).await?;
        Ok(branch)
    }

    pub async fn user_diff_branches(
        &self,
        auth: &UserHttpAuth,
        req: &DiffBranchReq,
    ) -> ApiResult<Vec<BranchDiffEntry>> {
        req.validate()?;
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
        self.catalogs.branches.delete_branch(req)?;
        self.retire_legacy_branch_owner(&req.branch_id).await?;
        Ok(())
    }

    pub async fn user_resolve_as_of(&self, auth: &UserHttpAuth, pt: AsOfPoint) -> ApiResult<u64> {
        let (region, account) = self.resolve_branch_auth_scope(auth).await?;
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
