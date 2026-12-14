//! Live stateless `gamja-gw-table` runtime: `:8000` DynamoDB JSON 1.0 + Vector HTTP + `:9090` probes.

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod cluster_tests;
#[path = "../gateway_backend.rs"]
pub(crate) mod gateway_backend;
pub(crate) mod plane;
#[cfg(test)]
mod plane_tests;
pub mod router;
pub(crate) mod schema_pin;
pub mod validate;

pub use gateway_backend::LiveTableBackend;
pub use router::{GatewayApp, GatewayLimits, GatewayRuntimeConfig, serve_http};

use crate::{
    admission::TableAdmissionController, auth_sigv4::SigV4Verifier, config::TableGatewayConfig,
};
use gateway_kit::{
    GatewayDrainSpec, PlaneIsolation, bootstrap_gateway_mtls_async, drain_async_gateway,
    remaining_drain, security::open_readonly_gateway_authority_with_tables,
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
use transport::{BootstrapHandle, MetricsServerHandle};

const COMPONENT: &str = "gamja-gw-table";

/// Running stateless `gamja-gw-table` server handle.
pub struct TableGatewayNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    plane: Arc<PlaneIsolation>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl TableGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8000` + `:9090`.
    pub async fn start(config: TableGatewayConfig) -> Result<Self> {
        Self::start_with_clock(config, Arc::new(model::time::SystemClock)).await
    }

    pub async fn start_with_clock(
        config: TableGatewayConfig,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        config.validate()?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, tls) = bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let controller = bootstrap_handle.controller().cloned();

        let mut auth_cfg = config.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (probes, start_authority) = open_readonly_gateway_authority_with_tables(
            &pool,
            config.base.metrics_bind,
            config.authz.security_max_staleness_secs,
            auth_cfg,
            clock,
        )?;
        let (authority, _, sync_tracker) = start_authority.await?;

        let backend = Arc::new(LiveTableBackend::with_cache_capacity(
            pool.clone(),
            controller,
            config.directory_cache_capacity,
            config.region.clone(),
        ));
        let admission = Arc::new(TableAdmissionController::new(
            config.max_inflight_body_bytes,
            config.default_rcu,
            config.default_wcu,
            config.burst_seconds,
        )?);
        let plane = PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.max_active_requests),
        )?;
        let body_read_timeout = Duration::from_secs(config.effective_body_read_timeout_seconds());
        let verifier = Arc::new(
            SigV4Verifier::new(
                config.region,
                config.max_clock_skew_seconds,
                Some(Arc::clone(&authority)),
            )?
            .with_stack_pool(pool.clone())
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );

        let stream_token_key = authority.derive_domain_key(crate::streams::STREAM_ITERATOR_DOMAIN);
        let app = GatewayApp::new_with_stream_runtime(
            Arc::clone(&backend) as _,
            Arc::clone(&backend) as _,
            backend,
            admission,
            Arc::clone(&plane),
            verifier,
            GatewayRuntimeConfig {
                limits: GatewayLimits {
                    max_body_bytes: config.max_body_bytes,
                    body_read_timeout,
                    request_timeout: Duration::from_secs(config.request_timeout_seconds),
                },
                stream_token_key: Some(stream_token_key),
                clock: Arc::new(model::time::SystemClock),
            },
        );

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
        let task = tokio::spawn(async move {
            let res = serve_http(listener, tls, app, max_conns, req_timeout, stopping).await;
            let _ = exited_tx.send(());
            res
        });

        let metrics_plane = Arc::clone(&plane);
        let (ready, metrics, metrics_addr) =
            probes.into_handles(Some(Arc::new(move || metrics_plane.render_openmetrics())));
        ready.store(true, Ordering::Release);

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            plane,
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

    #[cfg(test)]
    pub(crate) fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| auth.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
        )
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "Table HTTP listener stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, drain planes, quiesce Authority, stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        let plane = Arc::clone(&self.plane);
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "Table HTTP listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                let _ = tokio::time::timeout(remaining_drain(deadline), plane.drain()).await;
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}
