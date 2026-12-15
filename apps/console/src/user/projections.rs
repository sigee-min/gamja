#![forbid(unsafe_code)]
//! IAM-scoped User Space unified projection ACLs and CRUD operations for `gamja-console`.

use crate::{
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService},
};
use contracts::authz::Arn;
use contracts::unified_view::{
    CreateProjectionReq, DeleteProjectionReq, ProjectionId, ProjectionMode, ProjectionRef,
    ProjectionSource,
};

fn projection_arn(id: &ProjectionId) -> String {
    format!("arn:gamja:storage:::projection/{}", id.as_str())
}

impl UserOpsService {
    /// Fail-closed authorization check verifying the caller can access `source`
    /// (`S3Bucket` or `OciRepositoryTag`) with `write` when requesting `CowBranchOverlay`.
    pub(crate) async fn authorize_projection_source(
        &self,
        auth: &UserHttpAuth,
        source: &ProjectionSource,
        write: bool,
    ) -> ApiResult<()> {
        source.validate()?;
        match source {
            ProjectionSource::S3Bucket { bucket, prefix } => {
                self.require_authz(
                    auth,
                    contracts::iam_actions::s3::LIST_BUCKET,
                    &Arn::s3_bucket(bucket).to_gamja_arn(),
                    "S3 bucket projection access denied",
                )
                .await?;
                let trimmed_prefix = prefix.trim_start_matches('/');
                let obj_resource =
                    Arn::s3_object(bucket, &format!("{trimmed_prefix}*")).to_gamja_arn();
                self.require_authz(
                    auth,
                    contracts::iam_actions::s3::GET_OBJECT,
                    &obj_resource,
                    "S3 object prefix projection access denied",
                )
                .await?;
                if write {
                    let put_ok = self
                        .authorize_authz(
                            auth,
                            contracts::iam_actions::s3::PUT_OBJECT,
                            &obj_resource,
                        )
                        .await?;
                    if !put_ok {
                        self.require_authz(
                            auth,
                            contracts::iam_actions::s3::CREATE_BUCKET,
                            &Arn::s3_bucket(bucket).to_gamja_arn(),
                            "S3 bucket COW projection mutation denied by IAM policy",
                        )
                        .await?;
                    }
                }
                Ok(())
            }
            ProjectionSource::OciRepositoryTag {
                repository,
                reference: _,
            } => {
                let repo_arn = format!("arn:gamja:registry:::repository/{repository}");
                if write {
                    self.require_authz(
                        auth,
                        "registry:Push",
                        &repo_arn,
                        "OCI COW projection denied by IAM policy",
                    )
                    .await?;
                } else {
                    let pull_ok = self
                        .authorize_authz(auth, "registry:Pull", &repo_arn)
                        .await?;
                    if !pull_ok {
                        self.require_authz(
                            auth,
                            "registry:Push",
                            &repo_arn,
                            "OCI repository projection denied by IAM policy",
                        )
                        .await?;
                    }
                }
                Ok(())
            }
        }
    }

    pub async fn user_list_projections(
        &self,
        auth: &UserHttpAuth,
        source_kind: Option<&str>,
    ) -> ApiResult<Vec<ProjectionRef>> {
        let projections = self.catalogs.projections.list_projections(source_kind)?;
        let mut out = Vec::new();
        for proj in projections {
            let list_ok = self
                .authorize_authz(
                    auth,
                    "storage:ProjectionList",
                    &projection_arn(&proj.projection_id),
                )
                .await?;
            if !list_ok {
                continue;
            }
            if crate::user_ops::list_filter(self.authorize_projection_source(
                auth,
                &proj.source,
                false,
            ))
            .await
            .is_ok()
            {
                out.push(proj);
            }
        }
        Ok(out)
    }

    pub async fn user_create_projection(
        &self,
        auth: &UserHttpAuth,
        req: CreateProjectionReq,
        _explicit_rbac: bool,
    ) -> ApiResult<ProjectionRef> {
        req.validate()?;
        self.require_authz(
            auth,
            "storage:ProjectionManage",
            &projection_arn(&req.spec.projection_id),
            "projection creation denied by IAM policy",
        )
        .await?;
        if req.spec.rbac.owner_principal != auth.principal {
            self.require_authz(
                auth,
                "system:ConfigPut",
                "*",
                "cross-tenant projection owner denied",
            )
            .await?;
        }

        let is_write = !req.spec.mode.is_read_only();
        self.authorize_projection_source(auth, &req.spec.source, is_write)
            .await?;

        let proof = match &req.spec.mode {
            ProjectionMode::ReadOnly => None,
            ProjectionMode::CowBranchOverlay { branch_id } => {
                let (caller, is_admin) = self
                    .authorize_branch_action(
                        auth,
                        branch_id,
                        contracts::iam_actions::branch::GET_BRANCH,
                    )
                    .await?;
                let proof = self.catalogs.projections.origin(branch_id)?;
                if &proof.branch.branch_id != branch_id {
                    return Err(model::Error::conflict("projection origin changed").into());
                }
                self.authorize_persisted_branch(auth, &proof.branch, &caller, is_admin, false)
                    .await?;
                Some(proof)
            }
        };
        Ok(self.catalogs.projections.mount(&req, proof)?)
    }

    pub async fn user_delete_projection(
        &self,
        auth: &UserHttpAuth,
        projection_id: &ProjectionId,
    ) -> ApiResult<()> {
        let mounted = self.catalogs.projections.inspect(projection_id)?;
        let proj = mounted.projection;
        self.require_authz(
            auth,
            "storage:ProjectionManage",
            &projection_arn(projection_id),
            "projection delete denied by IAM policy",
        )
        .await?;
        if proj.rbac.owner_principal != auth.principal {
            self.require_authz(
                auth,
                "system:ConfigPut",
                "*",
                "cross-tenant projection unmount denied",
            )
            .await?;
        }
        self.authorize_projection_source(auth, &proj.source, false)
            .await?;
        Ok(self.catalogs.projections.delete_bound(
            &DeleteProjectionReq {
                projection_id: projection_id.clone(),
            },
            mounted.incarnation,
        )?)
    }
}
