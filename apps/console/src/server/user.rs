//! `gamja-console-user` runtime: User Portal shell, `/console/api/user/*` storage/tables/volumes/
//! webhooks, resumable uploads, and session `/auth/*` routes. Never links the admin ops proxy.

use super::{ConsoleCore, ConsoleRuntime, QuiesceStep, StorageBackends, start_core};
use crate::{
    config::ConsoleConfig,
    console_http::ConsoleHttpHandler,
    router::{UserRouterParams, start_user_router},
    shared::hooks_client::HooksClient,
    uploads::RemoteUploads,
    user_ops::{UserEndpointsResponse, UserOpsParams, UserOpsService},
};
use gateway_kit::remaining_drain;
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::watch;

fn build_uploads(
    config: &ConsoleConfig,
    backends: &StorageBackends,
) -> Result<(s3::Gateway, Arc<RemoteUploads>)> {
    let tables = backends.tables.clone();
    let backends = &backends.user;
    let mut upload_cfg = s3::Config::new(
        s3::PersistentState {
            tables,
            parts: Arc::clone(&backends.web_parts),
        },
        Arc::clone(&backends.catalog) as Arc<dyn contracts::containers::Directory>,
    );
    upload_cfg.limits.max_object_bytes = config.max_upload_bytes;
    upload_cfg.limits.max_spool_bytes = config.max_pending_upload_bytes;
    upload_cfg.multipart.max_multipart_uploads = config.max_upload_sessions;
    upload_cfg.multipart.multipart_ttl = Duration::from_secs(config.upload_ttl_seconds);
    let uploads_engine =
        s3::Gateway::native_uploads(Arc::clone(&backends.user_objects), upload_cfg)?;
    let remote_uploads = Arc::new(RemoteUploads::new(
        Arc::clone(&backends.catalog) as _,
        Arc::clone(&backends.user_objects),
        uploads_engine.uploads(),
        config.max_upload_bytes,
    ));
    Ok((uploads_engine, remote_uploads))
}

fn build_user_ops(config: &ConsoleConfig, core: &ConsoleCore) -> Result<UserOpsService> {
    let endpoints = UserEndpointsResponse {
        s3: config.s3_endpoint.clone(),
        table: config.table_endpoint.clone(),
        dynamodb: config.table_endpoint.clone(),
        registry: config.registry_endpoint.clone(),
        webdav: config.webdav_endpoint.clone(),
        nfs: Some(format!(
            "{}:{}",
            config.nfs_public_host, config.nfs_public_port
        )),
        rdb: config.rdb_endpoint.clone(),
        function: config.function_endpoint.clone(),
    };
    let hooks = Arc::new(HooksClient::new(
        core.controller.clone(),
        config.allow_insecure_loopback,
    )?);
    let mut ops = UserOpsService::new(UserOpsParams {
        authority: Arc::clone(&core.authority),
        pool: core.pool.clone(),
        controller: core.controller.clone(),
        hooks,
        bucket_storage: Arc::clone(&core.backends.user.bucket_storage),
        file_share_storage: Arc::clone(&core.backends.user.file_share_storage),
        public_origin: core.router_cfg.public_origin.clone(),
        endpoints,
    })?
    .with_registry(
        core.backends
            .user
            .registry_view
            .as_ref()
            .map(|v| Arc::clone(v) as _),
    )
    .with_rdb_config(
        config.rdb_endpoint.clone(),
        config.rdb_region.as_deref().unwrap_or("us-east-1"),
        config.allow_insecure_loopback,
    );
    ops.kv = config
        .kvstore
        .as_ref()
        .map(crate::user::kv::Gateway::new)
        .transpose()?;
    Ok(ops)
}

/// Running `gamja-console-user` server handle.
pub struct ConsoleUserNode {
    runtime: ConsoleRuntime,
}

impl ConsoleUserNode {
    /// Bootstrap, wire the User Portal storage/upload/table/volume/webhook ports, and start
    /// `:8080` HTTP + optional `:9090` probes.
    pub async fn start(config: ConsoleConfig) -> Result<Self> {
        let (core, ()) = start_core(&config, None, |boot| {
            let pool = boot.agent_pool();
            let catalog =
                crate::autorag_ops::AutoRagCatalogService::new(Some(pool.autorag_client()?));
            catalog.migrate_owners(&crate::shared::owner_state::TableOwnerStateBackend::new(
                pool.platform_tables(),
            ))
        })
        .await?;
        let (uploads_engine, remote_uploads) = build_uploads(&config, &core.backends)?;
        let user_ops = Arc::new(build_user_ops(&config, &core)?);
        let migration_metrics = user_ops.branch_migration_metrics();
        let backends = &core.backends;
        let console_http = Arc::new(ConsoleHttpHandler {
            authority: Arc::clone(&core.authority),
            containers: Some(Arc::clone(&backends.user.catalog)),
            user_catalog: Some(Arc::clone(&backends.user.bucket_storage) as _),
            user_objects: Some(Arc::clone(&backends.user.bucket_storage) as _),
            user_files: Some(Arc::clone(&backends.user.file_share_storage) as _),
            user_usage: Some(Arc::clone(&backends.usage_provider) as _),
            uploads: Some(remote_uploads),
            user_registry: backends
                .user
                .registry_view
                .as_ref()
                .map(|v| Arc::clone(v) as _),
        });
        let router = start_user_router(UserRouterParams {
            bind: config.base.bind,
            authority: Arc::clone(&core.authority),
            console_http,
            user_ops: Arc::clone(&user_ops),
            cfg: core.router_cfg.clone(),
            function_region: config.function_region.clone(),
            drain_timeout: core.drain_timeout,
            tls: core.tls.clone(),
        })
        .await?;
        let (migration_stop, migration_stopping) = watch::channel(false);
        let migration = tokio::spawn(user_ops.retry_branch_owner_migration(migration_stopping));
        let quiesce: Vec<QuiesceStep> = vec![
            Box::new(move |deadline| {
                Box::pin(async move {
                    let _ = migration_stop.send(true);
                    tokio::time::timeout(remaining_drain(deadline), migration)
                        .await
                        .map_err(|_| {
                            model::Error::OutcomeUnknown("branch migration drain timed out".into())
                        })?
                        .map_err(model::Error::backend)
                })
            }),
            Box::new(move |deadline| {
                Box::pin(async move { uploads_engine.quiesce(remaining_drain(deadline)).await })
            }),
        ];
        Ok(Self {
            runtime: ConsoleRuntime::launch_with_extra_metrics(
                core,
                &config,
                router,
                quiesce,
                Some(Arc::new(move || migration_metrics.render_openmetrics())),
            )?,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.runtime.http_addr()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.runtime.metrics_addr()
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.runtime.authority()
    }

    pub async fn shutdown(self) -> Result<()> {
        self.runtime.shutdown().await
    }
}
