//! Live stateless `gamja-gw-sqs` runtime (`:8085` HTTP/1.1 + `:9090` probes).

pub(crate) mod authz;
pub(crate) mod plane;
mod response;
pub mod router;

use crate::{
    auth_sigv4::SigV4Verifier,
    config::SqsGatewayConfig,
    gateway::router::{SqsGatewayApp, SqsGatewayLimits},
};
use contracts::sqs::SqsPort;
use gateway_kit::{
    AsyncGateway, PlaneIsolation, bootstrap_gateway_mtls_async, lifecycle::GatewayLifecycle,
    security::open_readonly_gateway_authority_with_tables,
};
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Running stateless `gamja-gw-sqs` server handle.
pub struct SqsGatewayNode {
    http_addr: SocketAddr,
    pub(crate) lifecycle: GatewayLifecycle,
}

impl SqsGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:8085` + `:9090`.
    pub async fn start(config: SqsGatewayConfig) -> Result<Self> {
        Self::start_with_clock(config, Arc::new(model::time::SystemClock)).await
    }

    pub async fn start_with_clock(
        config: SqsGatewayConfig,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        config.validate()?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, tls) = bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();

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

        let backend: Arc<dyn SqsPort> = Arc::new(pool.sqs_client()?);
        let verifier = Arc::new(
            SigV4Verifier::new(
                config.region.clone(),
                config.max_clock_skew_seconds,
                Some(Arc::clone(&authority)),
            )?
            .with_stack_pool(pool.clone())
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );

        let plane = PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.max_active_requests),
        )?;
        let app = SqsGatewayApp::new(
            backend,
            verifier,
            Arc::clone(&plane),
            SqsGatewayLimits {
                max_body_bytes: config.max_body_bytes,
                max_inflight_body_bytes: config.max_inflight_body_bytes,
                max_inflight_response_bytes: config.max_inflight_response_bytes,
                body_read_timeout: Duration::from_secs(config.body_read_timeout_seconds),
                request_timeout: Duration::from_secs(config.request_timeout_seconds),
            },
        );

        let listener = TcpListener::bind(config.base.bind).await?;
        let http_addr = listener.local_addr()?;

        let max_conns = config.max_connections;
        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let lifecycle = probes.start(
            (Self::SERVICE_NAME, "SQS HTTP listener"),
            drain,
            bootstrap_handle,
            plane,
            (authority, sync_tracker),
            |stopping| {
                router::serve_http(listener, tls, app, max_conns, req_timeout, drain, stopping)
            },
        );

        Ok(Self {
            http_addr,
            lifecycle,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    pub async fn shutdown(self) -> Result<()> {
        self.lifecycle.shutdown().await
    }
}
