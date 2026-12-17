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
use gateway_kit::{AsyncGateway, BootstrappedGateway, GatewayLifecycle, PlaneIsolation};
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

        let mut auth_cfg = config.auth.to_auth_config()?;
        config.authz.apply_to_auth_config(&mut auth_cfg);
        let boot =
            BootstrappedGateway::start(&config.base, Self::SERVICE_NAME, auth_cfg, clock).await?;

        let backend: Arc<dyn SqsPort> = Arc::new(boot.pool.sqs_client()?);
        let verifier = Arc::new(
            SigV4Verifier::new(
                config.region.clone(),
                config.max_clock_skew_seconds,
                Some(Arc::clone(&boot.authority)),
            )?
            .with_stack_pool(boot.pool.clone())
            .with_sync_tracker(Arc::clone(&boot.sync_tracker)),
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
        let lifecycle = boot.probes.start(
            (Self::SERVICE_NAME, "SQS HTTP listener"),
            drain,
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            |stopping| {
                router::serve_http(
                    listener,
                    boot.tls,
                    app,
                    max_conns,
                    req_timeout,
                    drain,
                    stopping,
                )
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
