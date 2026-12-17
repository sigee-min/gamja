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

use crate::function::config::FunctionGatewayConfig;
use contracts::sqs::SqsPort;
use function::{
    ports::AsyncInvocationQueue,
    runtime::SandboxWorkerSpec,
    store::{PlatformFunctionMetadataStore, SqsAsyncInvocationQueue},
};
use gateway_kit::sigv4::GatewaySigV4Authorizer;
use gateway_kit::{
    AsyncGateway, BootstrappedGateway, GatewayConfigSpec, GatewayLifecycle, LifecycleOptions,
    remaining_drain,
};
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, task::JoinHandle};
use transport::{AsyncLiveEventPublisher, BootstrapMode};

/// Running stateless `gamja-gw-function` server handle.
pub struct FunctionGatewayNode {
    app: Arc<FunctionGatewayApp>,
    http_addr: SocketAddr,
    cleanup_task: JoinHandle<()>,
    async_workers: Option<AsyncWorkerPool>,
    esm_supervisor: Option<function::esm::EsmSupervisor>,
    live_events_publisher: Arc<AsyncLiveEventPublisher>,
    pub(crate) lifecycle: GatewayLifecycle,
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

        let mut auth_cfg = config.auth.to_auth_config()?;
        config.authz.apply_to_auth_config(&mut auth_cfg);
        let boot = BootstrappedGateway::start_with(
            boot_cfg,
            &config.base,
            Arc::new(model::time::SystemClock),
            |_| Ok(auth_cfg),
        )
        .await?;

        let tables = boot.pool.platform_tables();
        let metadata =
            tokio::task::spawn_blocking(move || PlatformFunctionMetadataStore::new(tables))
                .await
                .map_err(model::Error::backend)?
                .map_err(service::startup_error)?;
        let objects = Arc::new(boot.pool.pooled_objects(None, Some("protocol:function"))?);
        let sqs_port: Arc<dyn SqsPort> = Arc::new(boot.pool.sqs_client()?);
        let async_queue: Arc<dyn AsyncInvocationQueue> = Arc::new(
            SqsAsyncInvocationQueue::ensure(sqs_port, &config.region)
                .await
                .map_err(service::startup_error)?,
        );
        let live_events_publisher = boot
            .pool
            .live_events_client()?
            .into_async_publisher(tokio::runtime::Handle::current());
        let service = build_service_with_events(
            &config,
            metadata,
            objects,
            Arc::new(IdVaultRoleAssumer::new(
                config.id_vault_url.as_deref(),
                boot.tls.clone(),
            )?),
            SandboxWorkerSpec {
                program: std::env::current_exe()?,
                args: vec!["_sandbox-worker".into()],
                extra_env: Vec::new(),
                denied_read_paths,
            },
            async_queue,
            GatewayServiceExtras {
                cluster_tls: boot.tls.clone(),
                event_publisher: Arc::clone(&live_events_publisher)
                    as Arc<dyn contracts::events::TraceEventPublisher>,
            },
        )?;
        let mut verifier = GatewaySigV4Authorizer::new(
            config.region.clone(),
            &["lambda"],
            300,
            Some(Arc::clone(&boot.authority)),
        )
        .with_sync_tracker(Arc::clone(&boot.sync_tracker));
        verifier.stack_pool = Some(boot.pool.clone());
        let app = FunctionGatewayApp::new(Arc::clone(&service), verifier, &config)?;

        let listener = TcpListener::bind(config.base.bind).await?;
        let http_addr = listener.local_addr()?;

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
        let listener_app = Arc::clone(&app);
        let lifecycle = boot.probes.start_with(
            (Self::SERVICE_NAME, "Function HTTP listener"),
            drain,
            boot.bootstrap,
            Arc::clone(app.plane()),
            (boot.authority, boot.sync_tracker),
            LifecycleOptions {
                extra_metrics: Some(extra_metrics),
                ..Default::default()
            },
            |stopping| {
                serve_http(
                    listener,
                    boot.tls,
                    listener_app,
                    max_conns,
                    req_timeout,
                    drain,
                    stopping,
                )
            },
        );
        let cleanup_task = service::spawn_cleanup(service, lifecycle.stop_receiver());
        Ok(Self {
            app,
            http_addr,
            cleanup_task,
            async_workers,
            esm_supervisor,
            live_events_publisher,
            lifecycle,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, drain async workers, quiesce Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let app = self.app;
        let mut cleanup = self.cleanup_task;
        let async_workers = self.async_workers.take();
        let esm_supervisor = self.esm_supervisor.take();
        let live_events_publisher = self.live_events_publisher;
        self.lifecycle
            .shutdown_custom(|deadline, auth| async move {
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
                auth.quiesce(remaining_drain(deadline)).await
            })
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
