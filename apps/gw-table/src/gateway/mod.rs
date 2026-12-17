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
use gateway_kit::{AsyncGateway, BootstrappedGateway, GatewayLifecycle, PlaneIsolation};
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Running stateless `gamja-gw-table` server handle.
pub struct TableGatewayNode {
    http_addr: SocketAddr,
    pub(crate) lifecycle: GatewayLifecycle,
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

        let mut auth_cfg = config.auth.to_auth_config()?;
        config.authz.apply_to_auth_config(&mut auth_cfg);
        let boot =
            BootstrappedGateway::start(&config.base, Self::SERVICE_NAME, auth_cfg, clock).await?;
        let controller = boot.bootstrap.controller().cloned();

        let backend = Arc::new(LiveTableBackend::with_cache_capacity(
            boot.pool.clone(),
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
                Some(Arc::clone(&boot.authority)),
            )?
            .with_stack_pool(boot.pool.clone())
            .with_sync_tracker(Arc::clone(&boot.sync_tracker)),
        );

        let stream_token_key = boot
            .authority
            .derive_domain_key(crate::streams::STREAM_ITERATOR_DOMAIN);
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

        let max_conns = config.max_connections;
        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let lifecycle = boot.probes.start(
            (Self::SERVICE_NAME, "Table HTTP listener"),
            drain,
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            |stopping| serve_http(listener, boot.tls, app, max_conns, req_timeout, stopping),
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

    #[cfg(test)]
    pub(crate) fn authority(&self) -> Option<&Arc<auth::Authority>> {
        Some(self.lifecycle.authority())
    }

    #[cfg(test)]
    pub(crate) fn sync_quarantine_now(&self) -> Result<()> {
        self.lifecycle.sync_quarantine_now()
    }

    pub async fn shutdown(self) -> Result<()> {
        self.lifecycle.shutdown().await
    }
}
