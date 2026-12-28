//! Live stateless `gamja-gw-rdb` runtime (`:5432` PostgreSQL v3 + `:8086` RDS Data API + `:9090` probes).

use crate::rdb::{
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
use gateway_kit::{AsyncGateway, BootstrappedGateway, GatewayLifecycle, PlaneIsolation};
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
        let boot = BootstrappedGateway::start_origin_auth(
            &config.base,
            Self::SERVICE_NAME,
            &config.auth,
            &config.authz,
            Arc::new(model::time::SystemClock),
        )
        .await?;

        let backend: Arc<dyn RdbPort> = Arc::new(boot.pool.rdb_client()?);
        let iam_verifier = Arc::new(
            RdsIamVerifier::new(
                config.region.clone(),
                config.cluster.clone(),
                config.max_clock_skew_seconds,
                config.auth.allow_insecure_loopback,
                Some(Arc::clone(&boot.authority)),
            )
            .with_sync_tracker(Arc::clone(&boot.sync_tracker)),
        );
        let data_verifier = Arc::new(RdsDataVerifier::from_authorizer(boot.sigv4_authorizer(
            config.region.clone(),
            &["rds-data"],
            config.max_clock_skew_seconds,
        )));

        let req_timeout = Duration::from_secs(config.request_timeout_seconds);
        let pg_server = PgWireServer::new(
            Arc::clone(&backend),
            iam_verifier,
            config.cluster.clone(),
            config.pg_tls.mode,
            boot.tls.clone(),
            PgWireLimits::new(req_timeout),
        )?;
        let secret_resolver: Option<Arc<dyn SecretResolver>> = config
            .id_vault_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|url| {
                HttpSecretsManagerResolver::new(url, &config.region, boot.tls.clone())
                    .map(|r| Arc::new(r) as Arc<dyn SecretResolver>)
            })
            .transpose()?;
        let tx_token_key = boot.authority.derive_domain_key(TX_TOKEN_DOMAIN);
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
                cluster: config.cluster.clone(),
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
        let listener_plane = Arc::clone(&plane);
        let lifecycle = boot.probes.start(
            (Self::SERVICE_NAME, "RDB gateway listeners"),
            drain,
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            |stopping| {
                crate::serve_paired_listeners(
                    stopping,
                    listener_plane,
                    "RDB gateway listeners exited unexpectedly",
                    move |stop| serve_pgwire(pg_listener, pg_server, max_conns, drain, stop),
                    move |stop| {
                        serve_data_api(
                            data_listener,
                            boot.tls,
                            data_app,
                            max_conns,
                            req_timeout,
                            drain,
                            stop,
                        )
                    },
                )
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
