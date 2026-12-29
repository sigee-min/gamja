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

use crate::{
    registry_view::RemoteRegistryView,
    shared::{hooks_client::HooksClient, resource_catalogs::ResourceCatalogs},
    user_storage::{RemoteBucketStorage, RemoteFileShareStorage},
    user_volumes_hooks::block_client::BlockVolumeCatalog,
};
use auth::Authority;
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
    pub(crate) user_registry: Option<Arc<RemoteRegistryView>>,
    pub(crate) catalogs: ResourceCatalogs,
    pub(crate) block_volumes: BlockVolumeCatalog,
    pub(crate) endpoints: UserEndpointsResponse,
    pub(crate) function_http: transport::http_client::HttpClient,
    pub(crate) rdb_http: transport::http_client::HttpClient,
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
            rdb_http: crate::user::rdb::build_http_client(false)?,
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
    ) -> Result<Self> {
        if endpoint.is_some() {
            self.endpoints.rdb = endpoint;
        }
        let r = region.into();
        if !r.trim().is_empty() {
            self.rdb_region = r;
        }
        self.rdb_allow_insecure_http = allow_insecure_http;
        if allow_insecure_http {
            self.rdb_http = crate::user::rdb::build_http_client(true)?;
        }
        Ok(self)
    }

    pub fn with_registry(
        mut self,
        registry: Option<Arc<RemoteRegistryView>>,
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
