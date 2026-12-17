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
use crate::shared::owner_state::{TableOwnerStateBackend, UnavailableOwnerStateBackend};
use crate::{
    shared::{hooks_client::HooksClient, resource_catalogs::ResourceCatalogs},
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
    pub(crate) registry_region: String,
    pub(crate) rdb_region: String,
    pub(crate) rdb_allow_insecure_http: bool,
    pub(crate) public_origin: String,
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
            registry_region: crate::config::default_region(),
            rdb_region: "us-east-1".to_owned(),
            rdb_allow_insecure_http: false,
            public_origin,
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

    pub fn with_registry(
        mut self,
        registry: Option<Arc<dyn crate::user_storage::registry::Registry>>,
        region: impl Into<String>,
    ) -> Self {
        self.user_registry = registry;
        self.registry_region = region.into();
        self
    }

    pub(crate) async fn registry_repo_arn(
        &self,
        auth: &crate::router::user::UserHttpAuth,
        repo: &str,
    ) -> ApiResult<String> {
        let ns = crate::shared::auth_gate::resolve_caller_namespace(&self.authority, auth).await?;
        Ok(contracts::authz::Arn::registry_repo(&self.registry_region, &ns, repo).to_gamja_arn())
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

#[cfg(test)]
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
pub(crate) mod tests {
    use super::*;
    use crate::{
        shared::error_mapper::ConsoleErrorMapper, shared::tests::test_tables,
        user_volumes_hooks::VolumeOwnerMeta,
    };
    use http::StatusCode;
    use model::Error;
    use std::net::{Ipv4Addr, SocketAddr};
    use transport::AgentEndpoint;

    fn test_failing_write_tables() -> PlatformTableClient {
        let fail = || Error::Io(std::io::Error::other("injected write failure"));
        let mem = Arc::new(contracts::test_support::MemTable::new());
        contracts::test_support::HookedTable::new(mem.clone())
            .on_put(move |_, _| Err(fail()))
            .on_update(move |_, _| Err(fail()))
            .on_delete(move |_, _| Err(fail()))
            .on_batch_write(move |_, _| Err(fail()))
            .on_transact_write(move |_, _| Err(fail()))
            .platform_client(mem)
    }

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

        let svc = test_user_ops(Some(test_tables())).await;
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
        Ok(())
    }

    #[tokio::test]
    async fn autorag_ownership_is_independent_of_truncated_console_owner_pages() {
        use crate::{autorag_ops::AutoRagCatalogService, router::user::UserHttpAuth};
        use contracts::{
            authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind},
            auto_rag::{
                AutoRagStatusReply, CreateAutoRagPolicyReq, PolicyBinding, PolicyOwner,
                rpc::{AutoRagRpcReq, AutoRagRpcResp},
            },
        };
        use std::{
            collections::BTreeMap,
            sync::atomic::{AtomicUsize, Ordering},
        };
        use transport::{AutoRagRpcExtension, AutoRagRpcHandler, MultiplexServices};

        struct SinglePolicyRpc {
            status: AutoRagStatusReply,
            mutations: AtomicUsize,
        }
        impl AutoRagRpcHandler for SinglePolicyRpc {
            fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
                match req {
                    AutoRagRpcReq::ListPolicies => {
                        Ok(AutoRagRpcResp::Policies(vec![self.status.policy.clone()]))
                    }
                    AutoRagRpcReq::GetStatus { policy_id }
                        if policy_id == self.status.policy.policy_id =>
                    {
                        Ok(AutoRagRpcResp::Status(Some(Box::new(self.status.clone()))))
                    }
                    AutoRagRpcReq::GetStatuses { policy_ids } => Ok(AutoRagRpcResp::Statuses(
                        policy_ids
                            .into_iter()
                            .map(|id| {
                                (id == self.status.policy.policy_id)
                                    .then(|| Box::new(self.status.clone()))
                            })
                            .collect(),
                    )),
                    AutoRagRpcReq::Mutate { .. } => {
                        self.mutations.fetch_add(1, Ordering::SeqCst);
                        Err(Error::Unauthorized)
                    }
                    _ => Err(Error::NotFound),
                }
            }
        }

        let policy_req: CreateAutoRagPolicyReq = serde_json::from_slice(
            br#"{"policy_id":"tenant-a-rag","source_bucket":"bucket-a","target_table":"docs_tbl"}"#,
        )
        .unwrap();
        let mut policy = policy_req.into_policy(1).unwrap();
        policy.binding = Some(PolicyBinding::new(PolicyOwner::User("tenant-a".into())).unwrap());
        let rpc = Arc::new(SinglePolicyRpc {
            status: AutoRagStatusReply {
                policy,
                stats: Default::default(),
                dlq_entries: Vec::new(),
                dlq_next_cursor: None,
            },
            mutations: AtomicUsize::new(0),
        });
        let mtls = crate::test_mtls::get();
        let ext = AutoRagRpcExtension::new(rpc.clone());
        let server = mtls
            .serve(MultiplexServices::default().with_extension(&ext).unwrap())
            .unwrap();
        let pool =
            AgentPool::direct(AgentEndpoint::direct(server.address()), mtls.pool_cfg()).unwrap();

        let (truncated_tables, _) =
            crate::shared::owner_state::tests::test_paginated_owner_tables(32, true);
        let mut ops = test_user_ops(Some(truncated_tables)).await;
        ops.catalogs.autorag = AutoRagCatalogService::new(Some(pool.autorag_client().unwrap()));

        // Broad resource permissions must not confer ownership.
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
        assert_eq!(rpc.mutations.load(Ordering::SeqCst), 0);
        assert!(ops.catalogs.autorag.get_status("tenant-a-rag").is_ok());
        server.shutdown().unwrap();
    }
}
