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
                let repo_arn = self.registry_repo_arn(auth, repository).await?;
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
                self.authorize_persisted_branch(auth, &proof.branch, &caller, is_admin)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        shared::{
            auth_gate::{AUTHORIZATION_TRACE, AuthorizationTrace},
            error_mapper::UserApiError,
            tests::test_tables,
        },
        user_ops::tests::test_user_ops_with_authority,
    };
    use auth::{
        Authority, Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    };
    use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
    use std::{collections::BTreeMap, sync::Arc};

    fn seed_role(auth: &Authority, ns: &str, name: &str, policy_json: &str) -> UserHttpAuth {
        let actor = ActorAuthority::root();
        if auth.authz_store().get_namespace(ns).unwrap().is_none() {
            auth.authz_store()
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: ns.into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: ns.into(),
                    name: name.into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#.into(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(policy_json.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: format!("arn:gamja:iam::{ns}:role/{name}"),
            namespace: ns.into(),
            userid: name.into(),
            role_name: Some(name.into()),
            role_session_name: Some(name.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(name.into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
        UserHttpAuth {
            principal: name.into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        }
    }

    #[tokio::test]
    async fn oci_projection_emits_scoped_registry_arn_and_rejects_unscoped_or_mismatched_scope() {
        let mut cfg = Config::new("http://127.0.0.1:33336").unwrap();
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await.unwrap();
        let ops = test_user_ops_with_authority(authority.clone()).with_registry(None, "eu-west-1");
        let source = ProjectionSource::OciRepositoryTag {
            repository: "team/app".into(),
            reference: "v1".into(),
        };

        let exact = seed_role(
            &authority,
            "acme",
            "proj-exact",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["registry:Pull","registry:Push"],"Resource":"arn:gamja:registry:eu-west-1:acme:repository/team/app"}]}"#,
        );
        let trace = Arc::new(parking_lot::Mutex::new(AuthorizationTrace::default()));
        AUTHORIZATION_TRACE
            .scope(trace.clone(), async {
                ops.authorize_projection_source(&exact, &source, false)
                    .await
                    .unwrap();
                ops.authorize_projection_source(&exact, &source, true)
                    .await
                    .unwrap();
            })
            .await;
        assert_eq!(
            trace.lock().checks,
            vec![(
                "registry:Push".to_owned(),
                "arn:gamja:registry:eu-west-1:acme:repository/team/app".to_owned(),
                None,
            )]
        );

        for (role_name, resource) in [
            (
                "proj-other-region",
                "arn:gamja:registry:us-east-1:acme:repository/team/app",
            ),
            (
                "proj-other-ns",
                "arn:gamja:registry:eu-west-1:root:repository/team/app",
            ),
            ("proj-legacy", "arn:gamja:registry:::repository/team/app"),
            ("proj-legacy-wc", "arn:gamja:registry:::repository/*"),
            (
                "proj-no-ns",
                "arn:gamja:registry:eu-west-1::repository/team/app",
            ),
            (
                "proj-no-region",
                "arn:gamja:registry::acme:repository/team/app",
            ),
        ] {
            let pol = format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["registry:Pull","registry:Push"],"Resource":"{resource}"}}]}}"#
            );
            let caller = seed_role(&authority, "acme", role_name, &pol);
            for write in [false, true] {
                let err = ops
                    .authorize_projection_source(&caller, &source, write)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, UserApiError::Forbidden(_)),
                    "{role_name} (write={write}) must be forbidden, got {err:?}"
                );
            }
        }

        let unscoped_ops = test_user_ops_with_authority(authority.clone()).with_registry(None, "");
        let wc_caller = seed_role(
            &authority,
            "acme",
            "proj-wc-scoped",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:*","Resource":"arn:gamja:registry:*:*:repository/*"}]}"#,
        );
        assert!(matches!(
            unscoped_ops
                .authorize_projection_source(&wc_caller, &source, true)
                .await
                .unwrap_err(),
            UserApiError::Forbidden(_)
        ));
    }
}
