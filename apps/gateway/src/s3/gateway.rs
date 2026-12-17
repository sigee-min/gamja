//! Live stateless `gamja-gw-s3` runtime: remote `AgentPool` wiring, `:9000` S3 HTTP, `:9090` probes.

use crate::s3::{config::S3GatewayConfig, shield_auth::GatewayCredentialProvider};
use contracts::{ObjectService, security_shield::QuarantinedPrincipal, table::PlatformTableClient};
use gateway_kit::{
    AsyncGateway, BootstrappedGateway, GatewayLifecycle, LifecycleOptions, bounded_memory_reserve,
    remaining_drain, security::GatewayAuthorizer,
};
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Running stateless `gamja-gw-s3` server handle.
pub struct S3GatewayNode {
    s3_addr: SocketAddr,
    gateway: Option<s3::Gateway>,
    #[cfg(test)]
    quarantine: Arc<contracts::QuarantineSet>,
    pub(crate) lifecycle: GatewayLifecycle,
}

struct AgentBranchResolver {
    pool: transport::AgentPool,
}

impl s3::BranchResolver for AgentBranchResolver {
    fn get_branch(
        &self,
        branch_id: &contracts::branch::BranchId,
    ) -> Result<Option<contracts::branch::BranchRef>> {
        let client = self.pool.branch_client()?;
        match client.call(&contracts::branch_rpc::BranchRpcReq::GetBranch(
            branch_id.clone(),
        ))? {
            contracts::branch_rpc::BranchRpcResp::Branch(branch) => Ok(branch),
            _ => Err(model::Error::Corruption(
                "unexpected branch RPC reply for GetBranch".into(),
            )),
        }
    }
}

struct AutoRagBucketAutoIndexAdapter {
    client: transport::AutoRagClient,
}

impl s3::BucketAutoIndexPort for AutoRagBucketAutoIndexAdapter {
    fn put_bucket_auto_index(
        &self,
        req: &contracts::auto_rag::PutBucketAutoIndexReq,
    ) -> Result<contracts::auto_rag::BucketAutoIndexStatus> {
        match self
            .client
            .call(&contracts::auto_rag::rpc::AutoRagRpcReq::PutBucketAutoIndex(req.clone()))?
        {
            contracts::auto_rag::rpc::AutoRagRpcResp::BucketAutoIndexStatus(status) => Ok(*status),
            _ => Err(model::Error::Corruption(
                "unexpected Auto-RAG RPC reply for PutBucketAutoIndex".into(),
            )),
        }
    }

    fn get_bucket_auto_index(
        &self,
        bucket: &str,
    ) -> Result<contracts::auto_rag::BucketAutoIndexStatus> {
        match self.client.call(
            &contracts::auto_rag::rpc::AutoRagRpcReq::GetBucketAutoIndex {
                bucket: bucket.to_owned(),
            },
        )? {
            contracts::auto_rag::rpc::AutoRagRpcResp::BucketAutoIndexStatus(status) => Ok(*status),
            _ => Err(model::Error::Corruption(
                "unexpected Auto-RAG RPC reply for GetBucketAutoIndex".into(),
            )),
        }
    }

    fn reconcile_bucket_auto_index(
        &self,
        bucket: &str,
    ) -> Result<contracts::auto_rag::ReconcileBucketAutoIndexResp> {
        match self.client.call(
            &contracts::auto_rag::rpc::AutoRagRpcReq::ReconcileBucketAutoIndex {
                bucket: bucket.to_owned(),
            },
        )? {
            contracts::auto_rag::rpc::AutoRagRpcResp::ReconcileBucketAutoIndex(resp) => Ok(resp),
            _ => Err(model::Error::Corruption(
                "unexpected Auto-RAG RPC reply for ReconcileBucketAutoIndex".into(),
            )),
        }
    }

    fn delete_bucket_auto_index(&self, bucket: &str) -> Result<()> {
        match self.client.call(
            &contracts::auto_rag::rpc::AutoRagRpcReq::DeleteBucketAutoIndex {
                bucket: bucket.to_owned(),
            },
        )? {
            contracts::auto_rag::rpc::AutoRagRpcResp::Unit => Ok(()),
            _ => Err(model::Error::Corruption(
                "unexpected Auto-RAG RPC reply for DeleteBucketAutoIndex".into(),
            )),
        }
    }
}

struct S3ObjectPipeline {
    objects: Arc<dyn ObjectService>,
    s3_parts: Arc<dyn ObjectService>,
    tables: PlatformTableClient,
    catalog: Arc<transport::CatalogClient>,
    quarantine: Arc<contracts::QuarantineSet>,
}

fn build_object_pipeline(pool: &transport::AgentPool) -> Result<S3ObjectPipeline> {
    let raw_objects: Arc<dyn ObjectService> = Arc::new(pool.pooled_objects(None, Some("user"))?);
    let s3_parts: Arc<dyn ObjectService> =
        Arc::new(pool.pooled_objects(None, Some("tenant:s3-parts"))?);
    let tables = pool.platform_tables();
    let catalog = Arc::new(pool.pooled_catalog());
    let quarantine = Arc::new(contracts::QuarantineSet::new());
    let objects: Arc<dyn ObjectService> =
        Arc::new(crate::s3::branch::BranchingObjectService::new(raw_objects));

    Ok(S3ObjectPipeline {
        objects,
        s3_parts,
        tables,
        catalog,
        quarantine,
    })
}

const MAX_GATEWAY_BUFFER_RESERVE_BYTES: usize = 64 * 1024 * 1024;

async fn build_s3_config(
    config: &S3GatewayConfig,
    pipeline: &S3ObjectPipeline,
    authority: Arc<auth::Authority>,
    authorizer: GatewayAuthorizer,
    sync_tracker: Arc<gateway_kit::security::SecuritySyncTracker>,
    cluster_tls: Option<gateway_kit::http::ClusterTlsSlot>,
) -> Result<s3::Config> {
    let mut s3_cfg = s3::Config::new(
        s3::PersistentState {
            tables: pipeline.tables.clone(),
            parts: Arc::clone(&pipeline.s3_parts),
        },
        pipeline.catalog.clone(),
    );
    s3_cfg.security.authorizer = Some(authorizer);
    if let Some(kms) = crate::s3::kms::HttpSseKmsAdapter::from_settings(&config.kms, cluster_tls)? {
        s3_cfg.security.sse_kms = Some(Arc::new(kms) as Arc<dyn s3::SseKmsPort>);
    }
    s3_cfg.security.credential_provider = Some(Arc::new(GatewayCredentialProvider::new(
        authority,
        Arc::clone(&pipeline.quarantine),
        sync_tracker,
    )));
    let reserve_limit = usize::try_from(config.stream.max_spool_bytes)
        .unwrap_or(MAX_GATEWAY_BUFFER_RESERVE_BYTES)
        .min(MAX_GATEWAY_BUFFER_RESERVE_BYTES);
    if reserve_limit > 0 {
        s3_cfg.admission.memory_reserve = Some(bounded_memory_reserve(reserve_limit));
    }
    s3_cfg.limits.max_connections = config.stream.max_connections;
    s3_cfg.limits.max_active_requests = config.stream.max_active_requests;
    s3_cfg.limits.storage_workers = config.stream.storage_workers;
    s3_cfg.limits.read_workers = config.limits.read_workers;
    s3_cfg.limits.stream_buffer_bytes = config.stream.stream_buffer_bytes;
    s3_cfg.limits.stream_buffer_count = config.stream.stream_buffer_count;
    s3_cfg.limits.max_object_bytes = config.limits.max_object_bytes;
    s3_cfg.limits.max_spool_bytes = config.stream.max_spool_bytes;
    s3_cfg.limits.request_timeout = Duration::from_secs(config.stream.request_timeout_seconds);
    s3_cfg.multipart.max_multipart_uploads = config.limits.max_multipart_uploads;
    s3_cfg.multipart.multipart_ttl = Duration::from_secs(config.limits.multipart_ttl_seconds);
    Ok(s3_cfg)
}

impl S3GatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire remote `ObjectClient`/`PlatformTableClient`/
    /// `CatalogClient` + `auth::Authority`, and start `:9000` S3 HTTP + optional `:9090` probes.
    pub async fn start(config: S3GatewayConfig) -> Result<Self> {
        Self::start_with_clock(config, Arc::new(model::time::SystemClock)).await
    }

    pub async fn start_with_clock(
        config: S3GatewayConfig,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        config.validate()?;

        // One cluster slot drives the `:9000` HTTP/2 + mTLS listener and the mTLS clients to
        // `gamja-id` (KMS) and `gw-function` (S3 triggers).
        let mut auth_cfg = config.auth.to_auth_config()?;
        config.authz.apply_to_auth_config(&mut auth_cfg);
        let boot =
            BootstrappedGateway::start(&config.base, Self::SERVICE_NAME, auth_cfg, clock).await?;

        let pipeline = build_object_pipeline(&boot.pool)?;
        let mut s3_cfg = build_s3_config(
            &config,
            &pipeline,
            boot.authority.clone(),
            boot.authorizer,
            Arc::clone(&boot.sync_tracker),
            boot.tls.clone(),
        )
        .await?;
        s3_cfg.security.stack = Some(Arc::new(crate::s3::stack::StackS3 {
            catalog: pipeline.catalog.clone(),
            pool: boot.pool.clone(),
            authority: boot.authority.clone(),
            verifier: gateway_kit::sigv4::GatewaySigV4Authorizer::new(
                &config.region,
                &["s3"],
                900,
                Some(boot.authority.clone()),
            )
            .with_sync_tracker(boot.sync_tracker.clone()),
            quarantine: pipeline.quarantine.clone(),
        }));
        let (notif_store, notif_sink) =
            crate::s3::notification::build_notification_adapters(&boot.pool)?;
        s3_cfg.security.notification_store = Some(notif_store);
        s3_cfg.security.notification_sink = Some(notif_sink);
        s3_cfg.security.auto_index = Some(Arc::new(AutoRagBucketAutoIndexAdapter {
            client: boot.pool.autorag_client()?,
        }));
        s3_cfg.security.branch_resolver = Some(Arc::new(AgentBranchResolver {
            pool: boot.pool.clone(),
        }));
        if let Some(ref endpoint) = config.function_endpoint {
            let dispatcher = crate::s3::function_trigger::HttpFunctionEventDispatcher::new(
                endpoint,
                boot.authority.clone(),
                boot.tls.clone(),
            )?;
            s3_cfg.security.function_dispatcher = Some(Arc::new(dispatcher));
        }

        let plane = gateway_kit::PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.stream.max_active_requests),
        )?;
        s3_cfg.security.plane = Some(Arc::new(gateway_kit::streaming::Adapter(plane.clone())));
        let gateway = s3::Gateway::new(pipeline.objects, s3_cfg)?;
        let listener = TcpListener::bind(config.base.bind).await?;
        let s3_addr = listener.local_addr()?;

        let quarantine_state = Arc::clone(&pipeline.quarantine);
        let gw_clone = gateway.clone();
        let middleware: Arc<dyn s3::HttpMiddleware> = Arc::new(crate::s3::branch::BranchMiddleware);
        let lifecycle = boot.probes.start_with(
            (Self::SERVICE_NAME, "S3 listener"),
            Duration::from_secs(config.base.drain_timeout_seconds),
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            LifecycleOptions {
                apply_quarantine: Some(Box::new(move |authority, records| {
                    apply_quarantine_targets(&quarantine_state, Some(authority), records)
                })),
                ..Default::default()
            },
            |mut stopping| async move {
                gw_clone
                    .serve_with_middleware(
                        listener,
                        boot.tls,
                        async move {
                            if !*stopping.borrow() {
                                let _ = stopping.changed().await;
                            }
                        },
                        Some(middleware),
                    )
                    .await
            },
        );

        Ok(Self {
            s3_addr,
            gateway: Some(gateway),
            #[cfg(test)]
            quarantine: pipeline.quarantine,
            lifecycle,
        })
    }

    pub fn s3_addr(&self) -> SocketAddr {
        self.s3_addr
    }

    pub fn plane(&self) -> &Arc<gateway_kit::PlaneIsolation> {
        self.lifecycle.plane()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    #[cfg(test)]
    pub(crate) fn authority(&self) -> &Arc<auth::Authority> {
        self.lifecycle.authority()
    }

    #[cfg(test)]
    pub(crate) fn unquarantine_principal(
        &self,
        principal_id: &str,
    ) -> Option<QuarantinedPrincipal> {
        let local = self.quarantine.unquarantine(principal_id);
        let auth = self
            .lifecycle
            .authority()
            .unquarantine_principal(principal_id);
        local.or(auth)
    }

    #[cfg(test)]
    pub(crate) fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id)
            || self.lifecycle.authority().is_quarantined(principal_id)
    }

    #[cfg(test)]
    pub(crate) fn sync_quarantine_now(&self) -> Result<()> {
        self.lifecycle.sync_quarantine_now_with(|records| {
            apply_quarantine_targets(
                &self.quarantine,
                Some(self.lifecycle.authority().as_ref()),
                records,
            )
        })
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce S3 & Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let gw = self.gateway.take();
        self.lifecycle
            .shutdown_with_quiesce(|deadline| async move {
                if let Some(gw) = gw {
                    let res = gw.quiesce(remaining_drain(deadline)).await;
                    drop(gw);
                    return res;
                }
                Ok(())
            })
            .await
    }
}

fn apply_quarantine_targets(
    quarantine: &contracts::QuarantineSet,
    authority: Option<&auth::Authority>,
    records: Vec<QuarantinedPrincipal>,
) -> Result<()> {
    quarantine.replace_list(records.clone())?;
    if let Some(auth) = authority {
        auth.replace_quarantine_list(records)?;
    }
    Ok(())
}
