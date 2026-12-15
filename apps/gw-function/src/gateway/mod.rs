//! Live stateless `gamja-gw-function` runtime (`:8087` HTTP/1.1 + `:9090` probes).

mod async_destination;
mod async_worker;
mod handler;
mod id_vault;
pub(crate) mod plane;
mod service;
pub use async_worker::{AsyncWorkerConfig, AsyncWorkerPool};
pub(crate) use handler::BODY_PERMIT_BYTES;
pub use handler::{FunctionGatewayApp, serve_http};
pub use id_vault::IdVaultRoleAssumer;
pub use service::{GatewayService, GatewayServiceExtras, build_service, build_service_with_events};

use crate::config::FunctionGatewayConfig;
use contracts::sqs::SqsPort;
use function::{
    ports::AsyncInvocationQueue,
    runtime::SandboxWorkerSpec,
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gateway_kit::sigv4::GatewaySigV4Authorizer;
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_mtls_async, drain_async_gateway,
    open_readonly_gateway_authority, remaining_drain,
};
use model::Result;
use std::{
    net::SocketAddr,
    pin::Pin,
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
use transport::{AsyncLiveEventPublisher, BootstrapHandle, BootstrapMode, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-function";

/// Running stateless `gamja-gw-function` server handle.
pub struct FunctionGatewayNode {
    app: Arc<FunctionGatewayApp>,
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    cleanup_task: JoinHandle<()>,
    async_workers: Option<AsyncWorkerPool>,
    esm_supervisor: Option<function::esm::EsmSupervisor>,
    live_events_publisher: Arc<AsyncLiveEventPublisher>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl FunctionGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8087` + `:9090`.
    pub async fn start(config: FunctionGatewayConfig) -> Result<Self> {
        config.validate()?;
        config.validate_container_memory(model::sys_mem::detect().cgroup_limit_bytes)?;

        let boot_cfg = config.build_bootstrap_config()?;
        let mut denied_read_paths = match &boot_cfg.mode {
            BootstrapMode::Cluster { pki_dir, .. } => vec![pki_dir.clone()],
            BootstrapMode::ClusterK8s {
                pki_dir,
                k8s_sa_token_file,
                ..
            } => {
                vec![pki_dir.clone(), k8s_sa_token_file.clone()]
            }
            BootstrapMode::DirectAgent { tls_dir, .. } => vec![tls_dir.clone()],
        };
        denied_read_paths.extend(config.config_dir.clone());
        denied_read_paths.extend(config.authz.bootstrap_file.clone());
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, tls) = bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();

        let mut auth_cfg = config.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (probes, start_authority) = open_readonly_gateway_authority(
            &pool,
            config.base.metrics_bind,
            config.authz.security_max_staleness_secs,
            auth_cfg,
        )?;
        let (authority, sync_tracker) = start_authority.await?;

        let tables = pool.platform_tables();
        let metadata =
            tokio::task::spawn_blocking(move || PlatformFunctionMetadataStore::new(tables))
                .await
                .map_err(model::Error::backend)?
                .map_err(service::startup_error)?;
        let objects = Arc::new(pool.pooled_objects(None, Some("protocol:function"))?);
        let sqs_port: Arc<dyn SqsPort> = Arc::new(pool.sqs_client()?);
        let async_queue: Arc<dyn AsyncInvocationQueue> = Arc::new(
            SqsAsyncInvocationQueue::ensure(sqs_port, &config.region)
                .await
                .map_err(service::startup_error)?,
        );
        let live_events_publisher = pool
            .live_events_client()?
            .into_async_publisher(tokio::runtime::Handle::current());
        let service = build_service_with_events(
            &config,
            metadata,
            objects,
            Arc::new(IdVaultRoleAssumer::new(
                config.id_vault_url.as_deref(),
                tls.clone(),
            )?),
            SandboxWorkerSpec {
                program: std::env::current_exe()?,
                args: vec!["_sandbox-worker".into()],
                extra_env: Vec::new(),
                denied_read_paths,
            },
            async_queue,
            GatewayServiceExtras {
                cluster_tls: tls.clone(),
                event_publisher: Arc::clone(&live_events_publisher)
                    as Arc<dyn contracts::events::TraceEventPublisher>,
            },
        )?;
        let mut verifier = GatewaySigV4Authorizer::new(
            config.region.clone(),
            &["lambda"],
            300,
            Some(Arc::clone(&authority)),
        )
        .with_sync_tracker(Arc::clone(&sync_tracker));
        verifier.stack_pool = Some(pool.clone());
        let app = FunctionGatewayApp::new(Arc::clone(&service), verifier, &config)?;

        let listener = TcpListener::bind(config.base.bind).await?;
        let http_addr = listener.local_addr()?;

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task = Some(gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stop.subscribe(),
            sync_tracker,
            pool.clone(),
            Arc::clone(&authority),
            auth::Authority::replace_quarantine_list,
        ));

        let max_conns = config.max_connections;
        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let extra_metrics = gateway_metrics(Arc::clone(service.metrics()), Arc::clone(app.plane()));
        let async_workers = Some(AsyncWorkerPool::spawn(
            Arc::clone(&service),
            AsyncWorkerConfig::from_gateway(
                config.effective_async_workers(),
                config.runtime.max_timeout_seconds,
            ),
        ));
        let esm_owner_id = function::new_uuid_v4().map_err(service::startup_error)?;
        let esm_poller: Arc<dyn function::esm::EventSourcePoller> =
            Arc::new(function::esm::SqsEventSourcePoller::new(
                Arc::clone(&service),
                function::esm::SqsPollerConfig::default(),
            ));
        let schedule_poller = Arc::new(function::esm::schedule::ScheduleEventSourcePoller::new(
            Arc::clone(&service),
            esm_owner_id.clone(),
        ));
        let supervisor_config = function::esm::EsmSupervisorConfig::from_gateway(
            esm_owner_id,
            config.runtime.max_isolates,
        );
        let stream_poller = Arc::new(function::esm::table_stream::TableStreamPoller::new(
            Arc::clone(&service),
            supervisor_config.clone(),
        ));
        let esm_supervisor = Some(function::esm::EsmSupervisor::spawn(
            Arc::new(service.metadata().clone()),
            vec![esm_poller, schedule_poller, stream_poller],
            supervisor_config,
        ));
        let cleanup_task = service::spawn_cleanup(service, stop.subscribe());
        let listener_app = Arc::clone(&app);
        let task = tokio::spawn(async move {
            let res = serve_http(
                listener,
                tls,
                listener_app,
                max_conns,
                req_timeout,
                drain,
                stopping,
            )
            .await;
            let _ = exited_tx.send(());
            res
        });

        let (ready, metrics, metrics_addr) = probes.into_handles(Some(extra_metrics));
        ready.store(true, Ordering::Release);
        Ok(Self {
            app,
            http_addr,
            metrics_addr,
            drain_timeout: drain,
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            cleanup_task,
            async_workers,
            esm_supervisor,
            live_events_publisher,
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "Function HTTP listener stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, drain async workers, quiesce Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        let app = self.app;
        let mut cleanup = self.cleanup_task;
        let async_workers = self.async_workers.take();
        let esm_supervisor = self.esm_supervisor.take();
        let live_events_publisher = self.live_events_publisher;
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "Function HTTP listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                if let Some(esm) = esm_supervisor {
                    esm.shutdown(remaining_drain(deadline)).await;
                }
                if let Some(workers) = async_workers {
                    workers.shutdown(remaining_drain(deadline)).await;
                }
                if tokio::time::timeout(remaining_drain(deadline), &mut cleanup)
                    .await
                    .is_err()
                {
                    cleanup.abort();
                    let _ = cleanup.await;
                }
                app.drain(remaining_drain(deadline)).await?;
                live_events_publisher.shutdown();
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}

/// OpenMetrics output for Function and plane isolation.
fn gateway_metrics(
    service_metrics: Arc<function::metrics::FunctionMetrics>,
    plane: Arc<gateway_kit::PlaneIsolation>,
) -> gateway_kit::ExtraMetricsProvider {
    Arc::new(move || {
        format!(
            "{}{}",
            service_metrics.render_prometheus(),
            plane.render_openmetrics()
        )
    })
}
