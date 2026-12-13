//! Live stateless `gamja-gw-s3` runtime: remote `AgentPool` wiring, `:9000` S3 HTTP, `:9090` probes.

#[cfg(test)]
use crate::outbox::S3OutboxStatsSnapshot;
use crate::{
    config::S3GatewayConfig,
    outbox::{
        AutoRagRpcOutboxSink, CompositeOutboxSink, ControllerOutboxSink, DEFAULT_OUTBOX_CAPACITY,
        OutboxObjectService, OutboxSink, S3OutboxEmitter,
    },
    shield_auth::GatewayCredentialProvider,
};
use contracts::{ObjectService, security_shield::QuarantinedPrincipal, table::PlatformTableClient};
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_mtls_async, bounded_memory_reserve, capture_error,
    drain_async_gateway, remaining_drain,
    security::{GatewayAuthorizer, open_readonly_gateway_authority_with_tables},
};
use model::Result;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinHandle,
};
use transport::{AsyncLiveEventPublisher, BootstrapHandle, MetricsServerHandle};

/// Running stateless `gamja-gw-s3` server handle.
pub struct S3GatewayNode {
    s3_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    gateway: Option<s3::Gateway>,
    authority: Arc<auth::Authority>,
    #[cfg(test)]
    quarantine: Arc<contracts::QuarantineSet>,
    outbox: Arc<S3OutboxEmitter>,
    live_events_publisher: Option<Arc<AsyncLiveEventPublisher>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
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
    catalog: Arc<dyn contracts::containers::Directory>,
    outbox: Arc<S3OutboxEmitter>,
    quarantine: Arc<contracts::QuarantineSet>,
}

fn build_object_pipeline(
    pool: &transport::AgentPool,
    controller: Option<transport::ControllerClient>,
) -> Result<S3ObjectPipeline> {
    let raw_objects: Arc<dyn ObjectService> = Arc::new(pool.pooled_objects(None, Some("user"))?);
    let s3_parts: Arc<dyn ObjectService> =
        Arc::new(pool.pooled_objects(None, Some("tenant:s3-parts"))?);
    let tables = pool.platform_tables();
    let catalog: Arc<dyn contracts::containers::Directory> = Arc::new(pool.pooled_catalog());

    let mut sinks: Vec<Arc<dyn OutboxSink>> =
        vec![Arc::new(AutoRagRpcOutboxSink::new(pool.autorag_client()?))];
    if let Some(ctrl) = controller {
        sinks.push(Arc::new(ControllerOutboxSink::new(ctrl)));
    }
    let outbox_sink: Arc<dyn OutboxSink> = if sinks.len() == 1 {
        sinks.swap_remove(0)
    } else {
        Arc::new(CompositeOutboxSink::new(sinks))
    };
    let outbox = S3OutboxEmitter::start(
        DEFAULT_OUTBOX_CAPACITY,
        &std::collections::BTreeMap::new(),
        Some(catalog.clone()),
        outbox_sink,
    );
    let quarantine = Arc::new(contracts::QuarantineSet::new());
    let outbox_objects: Arc<dyn ObjectService> =
        Arc::new(OutboxObjectService::new(raw_objects, Arc::clone(&outbox)));
    let objects: Arc<dyn ObjectService> =
        Arc::new(crate::branch::BranchingObjectService::new(outbox_objects));

    Ok(S3ObjectPipeline {
        objects,
        s3_parts,
        tables,
        catalog,
        outbox,
        quarantine,
    })
}

const COMPONENT: &str = "gamja-gw-s3";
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
        Arc::clone(&pipeline.catalog),
    );
    s3_cfg.security.authorizer = Some(authorizer);
    if let Some(kms) = crate::kms::HttpSseKmsAdapter::from_settings(&config.kms, cluster_tls)? {
        s3_cfg.security.sse_kms = Some(Arc::new(kms) as Arc<dyn s3::SseKmsPort>);
    }
    s3_cfg.security.credential_provider = Some(Arc::new(GatewayCredentialProvider::new(
        authority,
        Arc::clone(&pipeline.quarantine),
        sync_tracker,
    )));
    let reserve_limit = usize::try_from(config.limits.stream.max_spool_bytes)
        .unwrap_or(MAX_GATEWAY_BUFFER_RESERVE_BYTES)
        .min(MAX_GATEWAY_BUFFER_RESERVE_BYTES);
    if reserve_limit > 0 {
        s3_cfg.admission.memory_reserve = Some(bounded_memory_reserve(reserve_limit));
    }
    s3_cfg.limits.max_connections = config.limits.stream.max_connections;
    s3_cfg.limits.max_active_requests = config.limits.stream.max_active_requests;
    s3_cfg.limits.storage_workers = config.limits.stream.storage_workers;
    s3_cfg.limits.read_workers = config.limits.read_workers;
    s3_cfg.limits.stream_buffer_bytes = config.limits.stream.stream_buffer_bytes;
    s3_cfg.limits.stream_buffer_count = config.limits.stream.stream_buffer_count;
    s3_cfg.limits.max_object_bytes = config.limits.max_object_bytes;
    s3_cfg.limits.max_spool_bytes = config.limits.stream.max_spool_bytes;
    s3_cfg.limits.request_timeout =
        Duration::from_secs(config.limits.stream.request_timeout_seconds);
    s3_cfg.multipart.max_multipart_uploads = config.limits.max_multipart_uploads;
    s3_cfg.multipart.multipart_ttl = Duration::from_secs(config.limits.multipart_ttl_seconds);
    Ok(s3_cfg)
}

fn spawn_s3_listener_task(
    gateway: s3::Gateway,
    listener: TcpListener,
    tls: Option<gateway_kit::http::ClusterTlsSlot>,
    mut stopping: watch::Receiver<bool>,
    exited_tx: oneshot::Sender<()>,
) -> JoinHandle<Result<()>> {
    let middleware: Arc<dyn s3::HttpMiddleware> = Arc::new(crate::branch::BranchMiddleware);
    tokio::spawn(async move {
        let res = gateway
            .serve_with_middleware(
                listener,
                tls,
                async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                },
                Some(middleware),
            )
            .await;
        let _ = exited_tx.send(());
        res
    })
}

impl S3GatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire remote `ObjectClient`/`PlatformTableClient`/
    /// `CatalogClient` + `auth::Authority`, and start `:9000` S3 HTTP + optional `:9090` probes.
    pub async fn start(config: S3GatewayConfig) -> Result<Self> {
        config.validate()?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        // One cluster slot drives the `:9000` HTTP/2 + mTLS listener and the mTLS clients to
        // `gamja-id` (KMS) and `gw-function` (S3 triggers).
        let (bootstrap_handle, cluster_tls) =
            bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let pipeline = build_object_pipeline(&pool, bootstrap_handle.controller().cloned())?;
        let mut auth_cfg = config.access.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (probes, start_authority) = open_readonly_gateway_authority_with_tables(
            &pool,
            config.base.metrics_bind,
            config.authz.security_max_staleness_secs,
            auth_cfg,
        )?;
        let (authority, authorizer, sync_tracker) = start_authority.await?;
        let mut s3_cfg = build_s3_config(
            &config,
            &pipeline,
            authority.clone(),
            authorizer,
            Arc::clone(&sync_tracker),
            cluster_tls.clone(),
        )
        .await?;
        let (notif_store, notif_sink) = crate::notification::build_notification_adapters(&pool)?;
        s3_cfg.security.notification_store = Some(notif_store);
        s3_cfg.security.notification_sink = Some(notif_sink);
        s3_cfg.security.auto_index = Some(Arc::new(AutoRagBucketAutoIndexAdapter {
            client: pool.autorag_client()?,
        }));
        let live_events_publisher = if let Some(ref endpoint) = config.function_endpoint {
            let live_events_publisher = pool
                .live_events_client()?
                .into_async_publisher(tokio::runtime::Handle::current());
            let dispatcher = crate::function_trigger::HttpFunctionEventDispatcher::new(
                endpoint,
                authority.clone(),
                cluster_tls.clone(),
                live_events_publisher.clone(),
            )?;
            s3_cfg.security.function_dispatcher = Some(Arc::new(dispatcher));
            Some(live_events_publisher)
        } else {
            None
        };

        let gateway = s3::Gateway::new(pipeline.objects, s3_cfg)?;
        let listener = TcpListener::bind(config.base.bind).await?;
        let s3_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let quarantine_state = Arc::clone(&pipeline.quarantine);
        let sync_task = gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stop.subscribe(),
            sync_tracker,
            pool.clone(),
            Arc::clone(&authority),
            move |authority, records| {
                apply_quarantine_targets(&quarantine_state, Some(authority), records)
            },
        );
        let task =
            spawn_s3_listener_task(gateway.clone(), listener, cluster_tls, stopping, exited_tx);

        let (ready, metrics, metrics_addr) = probes.into_handles(None);
        ready.store(true, Ordering::Release);

        Ok(Self {
            s3_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task: Some(sync_task),
            gateway: Some(gateway),
            authority,
            #[cfg(test)]
            quarantine: pipeline.quarantine,
            outbox: pipeline.outbox,
            live_events_publisher,
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn s3_addr(&self) -> SocketAddr {
        self.s3_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    #[cfg(test)]
    pub(crate) fn authority(&self) -> &Arc<auth::Authority> {
        &self.authority
    }

    #[cfg(test)]
    pub(crate) fn outbox_stats(&self) -> S3OutboxStatsSnapshot {
        self.outbox.stats()
    }

    #[cfg(test)]
    pub(crate) fn unquarantine_principal(
        &self,
        principal_id: &str,
    ) -> Option<QuarantinedPrincipal> {
        let local = self.quarantine.unquarantine(principal_id);
        let auth = self.authority.unquarantine_principal(principal_id);
        local.or(auth)
    }

    #[cfg(test)]
    pub(crate) fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id) || self.authority.is_quarantined(principal_id)
    }

    #[cfg(test)]
    pub(crate) fn sync_quarantine_now(&self) -> Result<()> {
        let Some(boot) = &self.bootstrap else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| {
                apply_quarantine_targets(&self.quarantine, Some(self.authority.as_ref()), records)
            },
            || Ok(()),
            || Ok(()),
        )
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(self.exited.take(), "S3 listener stopped unexpectedly")
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce S3 & Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let gw = self.gateway.take();
        let auth = self.authority;
        let outbox = self.outbox;
        let live_events_publisher = self.live_events_publisher;
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "S3 listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                let mut err = None;
                if let Some(gw) = gw {
                    capture_error(&mut err, gw.quiesce(remaining_drain(deadline)).await);
                    drop(gw);
                }
                capture_error(&mut err, auth.quiesce(remaining_drain(deadline)).await);
                if let Some(publisher) = live_events_publisher {
                    publisher.shutdown();
                }
                outbox.shutdown(remaining_drain(deadline)).await;
                err.map_or(Ok(()), Err)
            },
        )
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
