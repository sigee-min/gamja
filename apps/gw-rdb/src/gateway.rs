//! Live stateless `gamja-gw-rdb` runtime (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use crate::{
    auth::{RdsDataVerifier, RdsIamVerifier},
    config::RdbGatewayConfig,
    data_api::{
        DataApiOptions, RdsDataApiApp, TX_TOKEN_DOMAIN,
        secret::{HttpSecretsManagerResolver, SecretResolver},
        serve_data_api,
    },
    pgwire::{PgWireLimits, PgWireServer, serve_pgwire},
};
use contracts::rdb::RdbPort;
use gateway_kit::{
    AsyncGateway, PlaneIsolation, bootstrap_gateway_mtls_async, lifecycle::GatewayLifecycle,
    open_readonly_gateway_authority,
};
use model::Result;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Running stateless `gamja-gw-rdb` server handle.
pub struct RdbGatewayNode {
    pg_addr: SocketAddr,
    data_api_addr: SocketAddr,
    pub(crate) lifecycle: GatewayLifecycle,
}

impl RdbGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent` and start `:5432` + `:8086` + `:9090`.
    pub async fn start(config: RdbGatewayConfig) -> Result<Self> {
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, data_tls) =
            bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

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

        let backend: Arc<dyn RdbPort> = Arc::new(pool.rdb_client()?);
        let iam_verifier = Arc::new(
            RdsIamVerifier::new(
                config.region.clone(),
                config.cluster.clone(),
                config.max_clock_skew_seconds,
                config.auth.allow_insecure_loopback,
                Some(Arc::clone(&authority)),
            )
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );
        let data_verifier = Arc::new(
            RdsDataVerifier::new(
                config.region.clone(),
                config.max_clock_skew_seconds,
                Some(Arc::clone(&authority)),
            )
            .with_stack_pool(pool.clone())
            .with_sync_tracker(Arc::clone(&sync_tracker)),
        );

        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let pg_server = PgWireServer::new(
            Arc::clone(&backend),
            iam_verifier,
            config.cluster.clone(),
            config.pg_tls.mode,
            data_tls.clone(),
            PgWireLimits::new(req_timeout),
        )?;
        let secret_resolver: Option<Arc<dyn SecretResolver>> = config
            .id_vault_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|url| {
                HttpSecretsManagerResolver::new(url, &config.region, data_tls.clone())
                    .map(|r| Arc::new(r) as Arc<dyn SecretResolver>)
            })
            .transpose()?;
        let tx_token_key = authority.derive_domain_key(TX_TOKEN_DOMAIN);
        let plane = PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.max_active_requests),
        )?;
        let data_app = RdsDataApiApp::new(
            backend,
            data_verifier,
            secret_resolver,
            DataApiOptions {
                default_cluster: config.cluster.clone(),
                tx_token_key,
                plane: Arc::clone(&plane),
                max_body_bytes: config.max_body_bytes,
                max_inflight_body_bytes: config.effective_max_inflight_body_bytes(),
                body_read_timeout: Duration::from_secs(
                    config.effective_body_read_timeout_seconds(),
                ),
                request_timeout: req_timeout,
            },
        );

        let pg_listener = TcpListener::bind(config.base.bind).await?;
        let pg_addr = pg_listener.local_addr()?;
        let data_listener = TcpListener::bind(config.data_api_bind).await?;
        let data_api_addr = data_listener.local_addr()?;

        let max_conns = config.max_connections;
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let lifecycle = probes.start(
            (Self::SERVICE_NAME, "RDB gateway listeners"),
            drain,
            bootstrap_handle,
            plane,
            (authority, sync_tracker),
            |stopping| async move {
                let pg_fut =
                    serve_pgwire(pg_listener, pg_server, max_conns, drain, stopping.clone());
                let data_fut = serve_data_api(
                    data_listener,
                    data_tls,
                    data_app,
                    max_conns,
                    req_timeout,
                    drain,
                    stopping,
                );
                let (pg_res, data_res) = tokio::join!(pg_fut, data_fut);
                pg_res.and(data_res)
            },
        );

        Ok(Self {
            pg_addr,
            data_api_addr,
            lifecycle,
        })
    }

    pub fn pg_addr(&self) -> SocketAddr {
        self.pg_addr
    }

    pub fn data_api_addr(&self) -> SocketAddr {
        self.data_api_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        Some(self.lifecycle.authority())
    }

    pub async fn shutdown(self) -> Result<()> {
        self.lifecycle.shutdown().await
    }
}
