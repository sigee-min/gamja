#![forbid(unsafe_code)]
//! RBAC- and tenant-scoped User Space backend operations for `gamja-console` (Wave 2.5).

mod sts;
mod tables;

pub use crate::shared::error_mapper::{ApiResult, UserApiError};
pub(crate) use crate::shared::{now_ms, now_secs};
pub use crate::user::storage_ops::{
    CopyObjectRequest, CreateRepositoryRequest, PresignObjectRequest, RenameFileRequest,
};
pub use sts::StsCredentialsRequest;

#[cfg(test)]
use crate::shared::owner_state::{
    OwnerStateBackend, TableOwnerStateBackend, UnavailableOwnerStateBackend,
};
use crate::{
    shared::{hooks_client::HooksClient, resource_catalogs::ResourceCatalogs},
    user::branch_migration::BranchMigrationMetrics,
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    user_volumes_hooks::block_client::BlockVolumeCatalog,
};
use auth::Authority;
#[cfg(test)]
use contracts::table::PlatformTableClient;
use model::Result;
use serde::Serialize;
use std::sync::Arc;
use transport::{AgentPool, ControllerClient};

#[derive(Clone, Debug, Serialize)]
pub struct UserEndpointsResponse {
    pub s3: Option<String>,
    pub table: Option<String>,
    pub dynamodb: Option<String>,
    pub registry: Option<String>,
    pub webdav: Option<String>,
    pub nfs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdb: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
}

pub struct UserOpsService {
    pub(crate) authority: Arc<Authority>,
    pub(crate) pool: AgentPool,
    pub(crate) controller: Option<ControllerClient>,
    pub(crate) hooks: Arc<HooksClient>,
    pub(crate) bucket_storage: Arc<RemoteBucketStorage>,
    pub(crate) file_share_storage: Arc<RemoteFileShareStorage>,
    pub(crate) user_registry: Option<Arc<dyn crate::user_storage::registry::Registry>>,
    pub(crate) catalogs: ResourceCatalogs,
    pub(crate) block_volumes: BlockVolumeCatalog,
    pub(crate) endpoints: UserEndpointsResponse,
    pub(crate) function_http: transport::http_client::HttpClient,
    pub(crate) kv: Option<crate::user::kv::Gateway>,
    pub(crate) rdb_region: String,
    pub(crate) rdb_allow_insecure_http: bool,
    pub(crate) public_origin: String,
    pub(crate) branch_migration_metrics: Arc<BranchMigrationMetrics>,
}

pub struct UserOpsParams {
    pub authority: Arc<Authority>,
    pub pool: AgentPool,
    pub controller: Option<ControllerClient>,
    pub hooks: Arc<HooksClient>,
    pub bucket_storage: Arc<RemoteBucketStorage>,
    pub file_share_storage: Arc<RemoteFileShareStorage>,
    pub public_origin: String,
    pub endpoints: UserEndpointsResponse,
}

tokio::task_local! {
    static LIST_FILTER: ();
}

/// Nested resource checks used only to filter a list must not record a denial
/// against the successful list request. Scope this to the individual check future.
pub(crate) async fn list_filter(check: impl Future<Output = ApiResult<()>>) -> ApiResult<()> {
    LIST_FILTER.scope((), check).await
}

impl UserOpsService {
    pub fn new(params: UserOpsParams) -> Result<Self> {
        let UserOpsParams {
            authority,
            pool,
            controller,
            hooks,
            bucket_storage,
            file_share_storage,
            public_origin,
            endpoints,
        } = params;
        let catalogs = ResourceCatalogs::new(&pool);
        let block_volumes = BlockVolumeCatalog::new(pool.branch_client().ok());
        Ok(Self {
            authority,
            pool,
            controller,
            hooks,
            bucket_storage,
            file_share_storage,
            user_registry: None,
            catalogs,
            block_volumes,
            function_http: transport::http_client::HttpClient::new(
                transport::http_client::HttpClientConfig {
                    https_only: true,
                    max_response_bytes: 8 * 1024 * 1024,
                    ..Default::default()
                },
            )?,
            endpoints,
            kv: None,
            rdb_region: "us-east-1".to_owned(),
            rdb_allow_insecure_http: false,
            public_origin,
            branch_migration_metrics: Arc::new(BranchMigrationMetrics::default()),
        })
    }

    pub fn with_rdb_config(
        mut self,
        endpoint: Option<String>,
        region: impl Into<String>,
        allow_insecure_http: bool,
    ) -> Self {
        if endpoint.is_some() {
            self.endpoints.rdb = endpoint;
        }
        let r = region.into();
        if !r.trim().is_empty() {
            self.rdb_region = r;
        }
        self.rdb_allow_insecure_http = allow_insecure_http;
        self
    }

    pub(crate) fn branch_migration_metrics(&self) -> Arc<BranchMigrationMetrics> {
        Arc::clone(&self.branch_migration_metrics)
    }

    #[cfg(test)]
    pub(crate) fn with_branch_catalog(
        mut self,
        backend: Arc<dyn contracts::branch::BranchPort>,
    ) -> Self {
        self.catalogs.branches = crate::branch_ops::BranchCatalogService::with_backend(backend);
        self
    }

    #[cfg(test)]
    pub(crate) fn with_platform_tables(mut self, tables: Option<PlatformTableClient>) -> Self {
        self.catalogs.owners = match tables {
            Some(t) => Arc::new(TableOwnerStateBackend::new(t)),
            None => Arc::new(UnavailableOwnerStateBackend),
        };
        self
    }

    #[cfg(test)]
    pub(crate) fn with_branch_backend(
        mut self,
        backend: Option<Arc<dyn crate::user_volumes_hooks::block_client::BlockVolumePort>>,
    ) -> Self {
        match backend {
            Some(b) => self.block_volumes = BlockVolumeCatalog::with_backend(b),
            None => {
                self.catalogs.branches = crate::branch_ops::BranchCatalogService::new(None);
                self.block_volumes = BlockVolumeCatalog::new(None);
            }
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn with_owner_state_backend(mut self, backend: Arc<dyn OwnerStateBackend>) -> Self {
        self.catalogs.owners = backend;
        self
    }

    pub fn with_registry(
        mut self,
        registry: Option<Arc<dyn crate::user_storage::registry::Registry>>,
    ) -> Self {
        self.user_registry = registry;
        self
    }

    pub fn endpoints(&self) -> &UserEndpointsResponse {
        &self.endpoints
    }

    pub(crate) async fn authorize_authz(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        action: &str,
        resource: &str,
    ) -> ApiResult<bool> {
        crate::shared::auth_gate::authorize_action(&self.authority, auth, action, resource).await
    }

    pub(crate) async fn require_authz(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        action: &str,
        resource: &str,
        denied_msg: &'static str,
    ) -> ApiResult<()> {
        if LIST_FILTER.try_with(|()| ()).is_ok() {
            return self
                .authorize_authz(auth, action, resource)
                .await?
                .then_some(())
                .ok_or(UserApiError::Forbidden(denied_msg));
        }
        crate::shared::auth_gate::require_authorized(
            &self.authority,
            auth,
            action,
            resource,
            denied_msg,
        )
        .await
    }

    pub(crate) async fn authorize_authz_batch(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        checks: &[(String, String)],
    ) -> ApiResult<Vec<bool>> {
        crate::shared::auth_gate::authorize_batch(&self.authority, auth, checks).await
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn fixture_user_ops(
    authority: Arc<Authority>,
    pool: AgentPool,
) -> Result<UserOpsService> {
    let cat = Arc::new(pool.pooled_catalog());
    let p2 = pool.clone();
    UserOpsService::new(UserOpsParams {
        authority,
        pool: pool.clone(),
        controller: None,
        hooks: Arc::new(HooksClient::new(None, true)?),
        bucket_storage: Arc::new(RemoteBucketStorage::new(
            cat.clone() as _,
            Arc::new(pool.pooled_objects(None, Some("user"))?),
        )),
        file_share_storage: Arc::new(crate::user_storage::new_file_share_storage(
            cat as _,
            Arc::new(move |ds| Arc::new(p2.pooled_files(Some(ds)))),
            "127.0.0.1".into(),
            2049,
        )),
        public_origin: "http://127.0.0.1:8080".into(),
        endpoints: UserEndpointsResponse {
            s3: None,
            table: None,
            dynamodb: None,
            registry: None,
            webdav: None,
            nfs: None,
            rdb: None,
            function: None,
        },
    })
}

#[cfg(test)]
mod failing_write_table;
#[cfg(test)]
pub(crate) mod tests {
    use super::failing_write_table::test_failing_write_tables;
    use super::*;
    use crate::{
        shared::error_mapper::ConsoleErrorMapper, shared::tests::test_tables,
        user_volumes_hooks::VolumeOwnerMeta,
    };
    use http::StatusCode;
    use model::Error;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::AgentEndpoint;

    pub(crate) async fn test_user_ops(tables: Option<PlatformTableClient>) -> UserOpsService {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let authority = Authority::new(test_tables(), cfg).await.unwrap();
        test_user_ops_with_authority(authority).with_platform_tables(tables)
    }

    pub(crate) fn test_user_ops_with_authority(authority: Arc<Authority>) -> UserOpsService {
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 7000));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(lo),
            crate::test_mtls::get().pool_cfg(),
        )
        .unwrap();
        fixture_user_ops(authority, pool).unwrap()
    }

    #[tokio::test]
    async fn state_save_failures_propagate_and_backends_roundtrip_cleanly() -> Result<()> {
        let failing = test_user_ops(Some(test_failing_write_tables()))
            .await
            .with_branch_backend(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let vol_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let meta = VolumeOwnerMeta {
            owner: Some("alice".into()),
            namespace: Some("alice".into()),
            tier: Some("nvme".into()),
            ..Default::default()
        };
        assert!(
            is_503(failing.save_table_owner("orders", "alice").unwrap_err())
                && is_503(failing.remove_table_owner("seeded").unwrap_err())
                && is_503(
                    failing
                        .catalogs
                        .owners
                        .save_volume_meta(vol_id, &meta)
                        .unwrap_err()
                )
                && failing.load_table_owners()?.is_empty()
                && failing.catalogs.owners.find_volume_meta(vol_id)?.is_none()
                && is_503(failing.block_volumes.list_volumes().unwrap_err())
        );

        let unavail = test_user_ops(None).await.with_branch_backend(None);
        assert!(
            is_503(unavail.load_table_owners().unwrap_err())
                && is_503(unavail.save_table_owner("orders", "alice").unwrap_err())
                && is_503(unavail.remove_table_owner("orders").unwrap_err())
                && is_503(unavail.catalogs.owners.load_volume_meta().unwrap_err())
                && is_503(
                    unavail
                        .catalogs
                        .owners
                        .find_volume_meta(vol_id)
                        .unwrap_err()
                )
                && is_503(
                    unavail
                        .catalogs
                        .owners
                        .save_volume_meta(vol_id, &meta)
                        .unwrap_err()
                )
                && is_503(unavail.block_volumes.list_volumes().unwrap_err())
                && is_503(unavail.block_volumes.get_volume(vol_id).unwrap_err())
        );

        for svc in [
            test_user_ops(Some(test_tables())).await,
            test_user_ops(None).await.with_owner_state_backend(Arc::new(
                crate::shared::owner_state::InMemoryOwnerStateBackend::default(),
            )),
        ] {
            svc.save_table_owner("orders", "alice")?;
            assert_eq!(
                svc.load_table_owners()?.get("orders").map(String::as_str),
                Some("alice")
            );
            svc.remove_table_owner("orders")?;
            assert!(svc.load_table_owners()?.is_empty());

            svc.catalogs.owners.save_volume_meta(vol_id, &meta)?;
            assert_eq!(
                svc.catalogs
                    .owners
                    .find_volume_meta(vol_id)?
                    .and_then(|m| m.owner),
                Some("alice".into())
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn autorag_ownership_is_independent_of_truncated_console_owner_pages() {
        use crate::{
            autorag_ops::{AutoRagCatalogService, InMemoryAutoRagBackend},
            router::user::UserHttpAuth,
        };
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
            auto_rag::CreateAutoRagPolicyReq,
        };
        use std::collections::BTreeMap;

        let (truncated_tables, _) =
            crate::shared::owner_state::tests::test_paginated_owner_tables(32, true);
        let mut ops = test_user_ops(Some(truncated_tables)).await;
        ops.catalogs.autorag =
            AutoRagCatalogService::with_backend(Arc::new(InMemoryAutoRagBackend::default()));

        let policy_req: CreateAutoRagPolicyReq = serde_json::from_slice(
            br#"{"policy_id":"tenant-a-rag","source_bucket":"bucket-a","target_table":"docs_tbl"}"#,
        )
        .unwrap();
        ops.catalogs
            .autorag
            .upsert_policy(&policy_req, "tenant-a", None)
            .unwrap();

        // Broad resource permissions must not confer ownership, even with an unreadable legacy partition.
        let actor = auth::authz::ActorAuthority::root();
        ops.authority
            .authorizer()
            .store()
            .upsert_namespace(
                &actor,
                auth::authz::UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        ops.authority
            .authorizer()
            .store()
            .upsert_role(
                &actor,
                auth::authz::UpsertRoleInput {
                namespace: "root".into(),
                name: "broad-tenant-b".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["branch:*","storage:AutoRagList","storage:AutoRagManage","s3:ListBucket","s3:GetObject","dynamodb:*"],"Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            })
            .unwrap();
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:iam::root:role/broad-tenant-b".into(),
            namespace: "root".into(),
            userid: "tenant-b".into(),
            role_name: Some("broad-tenant-b".into()),
            role_session_name: Some("tenant-b".into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some("tenant-b".into()),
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
        let tenant_b = UserHttpAuth {
            principal: "tenant-b".into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: Some(principal),
        };

        assert!(
            ops.user_list_autorag(&tenant_b, None)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            ops.user_get_autorag_status(&tenant_b, "tenant-a-rag").await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_delete_autorag(&tenant_b, "tenant-a-rag").await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(ops.catalogs.autorag.get_status("tenant-a-rag").is_ok());
    }

    #[tokio::test]
    async fn user_branch_routes_enforce_identity_derived_cross_tenant_iam_isolation() {
        use crate::{branch_ops::InMemoryBranchBackend, router::user::UserHttpAuth};
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
            branch::{
                AsOfPoint, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq,
                MergeBranchReq, MergeStrategy,
            },
            unified_view::{
                CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
                ProjectionRbacScope, ProjectionSource,
            },
        };
        use std::collections::BTreeMap;

        let mut ops = test_user_ops(None)
            .await
            .with_owner_state_backend(Arc::new(
                crate::shared::owner_state::InMemoryOwnerStateBackend::default(),
            ))
            .with_branch_catalog(Arc::new(InMemoryBranchBackend::default()));
        ops.catalogs.projections = crate::projection_ops::ProjectionCatalogService::with_backend(
            Arc::new(crate::projection_ops::InMemoryProjectionBackend {
                branches: Some(ops.catalogs.branches.clone()),
                ..Default::default()
            }),
        );

        let actor = auth::authz::ActorAuthority::root();
        let store = ops.authority.authorizer().store();
        for ns in ["tenant-a", "tenant-b"] {
            store
                .upsert_namespace(
                    &actor,
                    auth::authz::UpsertNamespaceInput {
                        namespace: ns.into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }

        // Tenant A and Tenant B share access to `shared-bucket` so branch-specific IAM
        // (and NOT bucket access) must enforce per-branch and namespace isolation!
        let make_tenant_role = |ns: &str, name: &str, policy: &str| {
            store
                .upsert_role(
                    &actor,
                    auth::authz::UpsertRoleInput {
                        namespace: ns.into(),
                        name: name.into(),
                        description: None,
                        trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                        attached_policies: vec![],
                        inline_policy_json: Some(policy.into()),
                        permission_boundary: None,
                        max_session_secs: 3600,
                        allow_console_admin: false,
                        enabled: true,
                    },
                )
                .unwrap();
        };
        make_tenant_role(
            "tenant-a",
            "dev-a",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:ListBranches","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-a:stack/tenant-a/*"},
                {"Effect":"Allow","Action":"branch:GetBranch","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"branch:CreateBranch","Resource":"arn:gamja:branch:*:tenant-a:stack/*"},
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
        );
        // Tenant B can address any branch name in its own ARN namespace.
        make_tenant_role(
            "tenant-b",
            "dev-b",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"branch:ListBranches","Resource":"arn:gamja:branch:*:tenant-b:stack/*"},
                {"Effect":"Allow","Action":"branch:*","Resource":"arn:gamja:branch:*:tenant-b:stack/*"},
                {"Effect":"Allow","Action":"storage:ProjectionManage","Resource":"arn:gamja:storage:::projection/*"},
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
        );
        make_tenant_role(
            "tenant-b",
            "no-branch-b",
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:*","Resource":["arn:gamja:s3:::shared-bucket","arn:gamja:s3:::shared-bucket/*"]}
            ]}"#,
        );

        let mk_auth = |ns: &str, role: &str, user: &str, subject: &str, issuer: &str| {
            let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:iam::{ns}:role/{role}"),
                namespace: ns.into(),
                userid: user.into(),
                role_name: Some(role.into()),
                role_session_name: Some(user.into()),
                source_identity: None,
                issuer: Some(issuer.into()),
                sub: Some(subject.into()),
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
                principal: crate::shared::auth_gate::display_principal(&principal),
                cookie: String::new(),
                csrf_token: String::new(),
                signing_access_key: None,
                signing_credential: None,
                authz_principal: Some(principal),
            }
        };

        let tenant_a = mk_auth("tenant-a", "dev-a", "alice", "alice", "https://idp");
        let tenant_b = mk_auth("tenant-b", "dev-b", "bob", "bob", "https://idp");
        let no_branch_b = mk_auth(
            "tenant-b",
            "no-branch-b",
            "bob-limited",
            "bob-limited",
            "https://idp",
        );
        let unauthed = UserHttpAuth {
            principal: "ghost".into(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: None,
        };

        // Complete the one-shot legacy migration so GJBR02 owner-based authorization is active.
        ops.run_branch_owner_migration().await.unwrap();

        // Tenant A creates a bucket branch on `shared-bucket` AND a namespace branch on `tenant-a`.
        let a_bucket_id = BranchId::parse("tenant-a/b1").unwrap();
        let a_created = ops
            .user_create_branch(
                &tenant_a,
                CreateBranchReq {
                    branch_id: a_bucket_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                    owner: None,
                },
            )
            .await
            .expect("tenant-a must create its own bucket branch");
        assert_eq!(
            a_created.owner.as_ref().map(|o| o.subject_id()),
            Some(tenant_a.principal.as_str())
        );

        // Display still falls back to the session name. It grants no branch access.
        let invalid = mk_auth("tenant-a", "dev-a", "alice", " alice", "https://idp");
        assert_eq!(invalid.principal, tenant_a.principal);
        assert!(matches!(
            ops.validate_user_branch_selector(&invalid, Some("main"))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_list_branches(&invalid, None).await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_delete_branch(
                &invalid,
                &DeleteBranchReq {
                    branch_id: a_bucket_id.clone()
                }
            )
            .await,
            Err(UserApiError::Forbidden(
                "invalid authenticated principal for branch authorization"
            ))
        ));
        assert_eq!(
            ops.catalogs.branches.get_branch(&a_bucket_id).unwrap(),
            a_created
        );

        let a_ns_id = BranchId::parse("tenant-a/ns-b").unwrap();
        ops.user_create_branch(
            &tenant_a,
            CreateBranchReq {
                branch_id: a_ns_id.clone(),
                parent_branch: None,
                scope: BranchScope::Namespace("tenant-a".into()),
                as_of: None,
                owner: None,
            },
        )
        .await
        .expect("tenant-a must create its own namespace branch");

        // Tenant B creates its own branch on `shared-bucket`.
        let b_bucket_id = BranchId::parse("tenant-b/b2").unwrap();
        let b_created = ops
            .user_create_branch(
                &tenant_b,
                CreateBranchReq {
                    branch_id: b_bucket_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                    owner: None,
                },
            )
            .await
            .expect("tenant-b must create its own branch");
        assert_eq!(
            b_created.owner.as_ref().map(|o| o.subject_id()),
            Some(tenant_b.principal.as_str())
        );

        // Each caller can perform every branch action in tenant-b and use
        // the shared bucket. Only the qualified owner differs.
        for (caller, expected) in [
            (
                mk_auth("tenant-b", "dev-b", "alice", "alice", "https://idp"),
                &a_created,
            ),
            (
                mk_auth("tenant-b", "dev-b", "bob", "bob", "https://other-idp"),
                &b_created,
            ),
        ] {
            let id = &expected.branch_id;
            assert_eq!(
                expected.owner.as_ref().unwrap().subject_id(),
                caller.principal
            );
            assert!(matches!(
                ops.validate_user_branch_selector(&caller, Some(id.as_str()))
                    .await,
                Err(UserApiError::Forbidden("cross-tenant branch access denied"))
            ));
            assert!(
                ops.user_list_branches(&caller, None)
                    .await
                    .unwrap()
                    .iter()
                    .all(|b| &b.branch_id != id)
            );
            assert!(matches!(
                ops.user_merge_branch(
                    &caller,
                    MergeBranchReq {
                        source_branch: id.clone(),
                        target_branch: BranchId::main(),
                        strategy: MergeStrategy::FailOnConflict,
                        merge_id: None
                    }
                )
                .await,
                Err(UserApiError::Forbidden("cross-tenant branch access denied"))
            ));
            assert!(matches!(
                ops.user_delete_branch(
                    &caller,
                    &DeleteBranchReq {
                        branch_id: id.clone()
                    }
                )
                .await,
                Err(UserApiError::Forbidden("cross-tenant branch access denied"))
            ));
            assert_eq!(&ops.catalogs.branches.get_branch(id).unwrap(), expected);
        }

        // An unowned (`owner: None`) branch is denied to non-admin users after the migration marker.
        let legacy = BranchId::parse("legacy-shared").unwrap();
        ops.catalogs
            .branches
            .create_branch(&CreateBranchReq {
                branch_id: legacy.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket("shared-bucket".into()),
                as_of: None,
                owner: None,
            })
            .unwrap();
        assert!(matches!(
            ops.validate_user_branch_selector(&tenant_b, Some(legacy.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        let attach = CreateProjectionReq::new(MountProjectionSpec {
            projection_id: ProjectionId::parse("legacy-attach").unwrap(),
            export_path: "/legacy-attach".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "shared-bucket".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: legacy.clone(),
            },
            rbac: ProjectionRbacScope {
                owner_principal: "bob".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        });
        assert!(matches!(
            ops.user_create_projection(&tenant_b, attach, false).await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_delete_branch(&tenant_b, &DeleteBranchReq { branch_id: legacy })
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        // Forging an owner field in CreateBranchReq is ignored; owner always comes from the caller.
        let spoof_id = BranchId::parse("tenant-b/spoofed").unwrap();
        let spoof_created = ops
            .user_create_branch(
                &tenant_b,
                CreateBranchReq {
                    branch_id: spoof_id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                    owner: a_created.owner.clone(),
                },
            )
            .await
            .unwrap();
        assert_eq!(
            spoof_created.owner.as_ref().map(|o| o.subject_id()),
            Some("bob")
        );
        assert!(matches!(
            ops.validate_user_branch_selector(&tenant_a, Some(spoof_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        ops.user_delete_branch(
            &tenant_b,
            &DeleteBranchReq {
                branch_id: spoof_id,
            },
        )
        .await
        .unwrap();

        // 1. Selector validation: Tenant B MUST be denied on Tenant A's branch even though both can access `shared-bucket`.
        assert!(matches!(
            ops.validate_user_branch_selector(&tenant_b, Some(a_bucket_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        ops.validate_user_branch_selector(&tenant_b, Some(b_bucket_id.as_str()))
            .await
            .expect("tenant-b must be allowed to select its own branch");

        // 2. List branches: Tenant B sees ONLY `tenant-b/b2`, never Tenant A's branches!
        let b_listed = ops.user_list_branches(&tenant_b, None).await.unwrap();
        assert_eq!(b_listed.len(), 1);
        assert_eq!(b_listed[0].branch_id, b_bucket_id);

        // Tenant B without `branch:ListBranches` fails closed with 403.
        assert!(matches!(
            ops.user_list_branches(&no_branch_b, None).await,
            Err(UserApiError::Forbidden(_))
        ));

        // 3. Cross-tenant namespace scope check fails closed.
        assert!(matches!(
            ops.user_list_branches(&tenant_b, Some(&BranchScope::Namespace("tenant-a".into())))
                .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 4. Create with cross-tenant `parent_branch` is denied.
        assert!(matches!(
            ops.user_create_branch(
                &tenant_b,
                CreateBranchReq {
                    branch_id: BranchId::parse("tenant-b/child").unwrap(),
                    parent_branch: Some(a_bucket_id.clone()),
                    scope: BranchScope::Bucket("shared-bucket".into()),
                    as_of: None,
                    owner: None,
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 5. Diff against Tenant A's branch is denied.
        assert!(matches!(
            ops.user_diff_branches(
                &tenant_b,
                &DiffBranchReq {
                    source_branch: a_bucket_id.clone(),
                    target_branch: BranchId::main(),
                    cursor: None,
                    limit: Some(16),
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 6. Tenant B cannot merge Tenant A's source branch.
        assert!(matches!(
            ops.user_merge_branch(
                &tenant_b,
                MergeBranchReq {
                    source_branch: a_bucket_id.clone(),
                    target_branch: BranchId::main(),
                    strategy: MergeStrategy::FailOnConflict,
                    merge_id: None,
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));
        // Only main can be a merge target, regardless of the caller's identity.
        assert!(
            MergeBranchReq {
                source_branch: b_bucket_id.clone(),
                target_branch: a_bucket_id.clone(),
                strategy: MergeStrategy::FailOnConflict,
                merge_id: None,
            }
            .validate()
            .is_err()
        );

        // 7. Delete Tenant A's branch is denied.
        assert!(matches!(
            ops.user_delete_branch(
                &tenant_b,
                &DeleteBranchReq {
                    branch_id: a_bucket_id.clone(),
                }
            )
            .await,
            Err(UserApiError::Forbidden(_))
        ));

        // 8. `user_resolve_as_of` enforces `branch:GetBranch` and missing identity fails closed.
        assert!(matches!(
            ops.user_resolve_as_of(&no_branch_b, AsOfPoint::Latest)
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.validate_user_branch_selector(&unauthed, Some(a_bucket_id.as_str()))
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            ops.user_list_branches(&unauthed, None).await,
            Err(UserApiError::Forbidden(_))
        ));
    }
}
