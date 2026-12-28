//! Live stateless `gamja-gw-kvstore` runtime (`:6379` TCP/TLS RESP2/RESP3 + `:9090` probes).

use crate::kvstore::{
    auth::{KvAuthVerifier, KvAuthVerifierConfig},
    config::{KvGatewayConfig, KvTlsMode},
    control_api::{ControlApiApp, ControlApiConfig, serve_control_api},
    executor::PlaneExecutors,
    resp_server::{
        PreAuthMemoryBudget, RespServer, RespServerConfig, RespServerLimits, serve_resp,
    },
};
use contracts::table::platform_specs::kvstore_platform_table_specs;
use gateway_kit::{
    AsyncGateway, BootstrappedGateway, ExtraMetricsProvider, GatewayLifecycle, LifecycleOptions,
    PlaneIsolation, http::ListenerTlsAcceptor,
};
use kvstore::pubsub::PubSubOrigin;
use kvstore::{KvEngine, KvstoreControlStore, PubSubBroker, PubSubConfig};
use model::{Error, Result, time::SystemClock};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

/// Running stateless `gamja-gw-kvstore` server handle.
pub struct KvGatewayNode {
    resp_addr: SocketAddr,
    api_addr: SocketAddr,
    pubsub: Arc<PubSubBroker>,
    preauth_budget: Arc<PreAuthMemoryBudget>,
    executors: Arc<PlaneExecutors>,
    pub(crate) lifecycle: GatewayLifecycle,
}

impl KvGatewayNode {
    /// Bootstrap against `gamja-controller` / `gamja-agent`, ensure `_gamja.kvstore.*`
    /// platform tables, and start `:6379` RESP2/RESP3 + `:9090` probes.
    pub async fn start(config: KvGatewayConfig) -> Result<Self> {
        Self::start_with_clock(config, Arc::new(SystemClock)).await
    }

    /// Use the same decision clock as the embedded storage owner.
    pub async fn start_with_clock(
        config: KvGatewayConfig,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        let pod_id = resolve_origin(config.validate_with_origin()?, |bytes| {
            getrandom::fill(bytes).map_err(Error::backend)
        })?;
        let mut auth_cfg = config.auth.to_auth_config()?;
        config.authz.apply_to_auth_config(&mut auth_cfg);
        let boot =
            BootstrappedGateway::start(&config.base, Self::SERVICE_NAME, auth_cfg, clock.clone())
                .await?;
        let tls_acceptor = match config.tls.mode {
            KvTlsMode::EdgeMtls => ListenerTlsAcceptor::edge_mtls(boot.tls.clone(), "kvstore")?,
            KvTlsMode::ServerTls => ListenerTlsAcceptor::server_tls_from_files(
                config.tls.cert_path.as_deref(),
                config.tls.key_path.as_deref(),
                "kvstore",
            )?,
            KvTlsMode::Direct => ListenerTlsAcceptor::PlaintextLoopback,
        };

        let platform_tables = boot.pool.platform_tables();
        let table_ids = tokio::task::spawn_blocking({
            let pt = platform_tables.clone();
            move || pt.ensure_tables(&kvstore_platform_table_specs())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("kvstore platform table bootstrap failed".into())
        })??;
        let (data_table_id, pubsub_table_id, clusters_table_id) = match table_ids.as_slice() {
            [data_id, pubsub_id, clusters_id] => (*data_id, *pubsub_id, *clusters_id),
            _ => {
                return Err(Error::backend_message(
                    "unexpected kvstore platform table id count",
                ));
            }
        };

        let table_port = Arc::clone(platform_tables.tables());
        let engine = Arc::new(KvEngine::new(
            data_table_id,
            Arc::clone(&table_port),
            clock.clone(),
            None,
        ));
        let mut pubsub_cfg = PubSubConfig::new(pod_id, pubsub_table_id);
        pubsub_cfg.poll_interval = Duration::from_millis(config.pubsub_poll_interval_ms);
        let pubsub = PubSubBroker::new(pubsub_cfg, Arc::clone(&table_port), clock.clone());
        let control_store = Arc::new(KvstoreControlStore::new(
            clusters_table_id,
            table_port,
            clock,
            config.public_endpoint()?,
        ));

        let auth_verifier = Arc::new(
            KvAuthVerifier::new(
                KvAuthVerifierConfig {
                    region: config.region.clone(),
                    store: Arc::clone(&control_store),
                    role_claim: config.authz.role_claim.clone(),
                    max_clock_skew_secs: config.max_clock_skew_seconds,
                    allow_loopback_plaintext_auth: config.auth.allow_insecure_loopback,
                },
                Arc::clone(&boot.authority),
                Arc::clone(&boot.sync_tracker),
            )
            .with_branches(Arc::new(boot.pool.platform_table_client()?)),
        );

        let plane = PlaneIsolation::new(config.effective_plane_isolation())?;
        let executors = PlaneExecutors::new(config.max_blocking_workers)?;
        let limits = RespServerLimits::new(
            config.preauth_memory_budget_bytes,
            config.max_pipeline_commands,
            config.max_pipeline_bytes,
            Duration::from_secs(config.handshake_timeout_seconds),
            Duration::from_secs(config.idle_timeout_seconds),
        );
        let preauth_budget = Arc::clone(&limits.preauth_memory_budget);
        let resp_server = RespServer::new(
            engine,
            Arc::clone(&pubsub),
            auth_verifier,
            RespServerConfig {
                tls: tls_acceptor,
                limits,
            },
            Arc::clone(&plane),
            Arc::clone(&executors),
        );

        let listener = TcpListener::bind(config.base.bind).await?;
        let resp_addr = listener.local_addr()?;
        let api_listener = TcpListener::bind(config.api_bind).await?;
        let api_addr = api_listener.local_addr()?;
        if !resp_server.requires_tls() && !resp_addr.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "direct kvstore mode is restricted to loopback; use server_tls or edge_mtls".into(),
            ));
        }
        if boot.tls.is_none() && !api_addr.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "plaintext serve_http requires a loopback bind when mTLS is required".into(),
            ));
        }

        let control_app = ControlApiApp::new(
            control_store,
            Arc::clone(&boot.authority),
            Arc::clone(&boot.sync_tracker),
            Arc::clone(&plane),
            Arc::clone(&executors),
            ControlApiConfig {
                pool: boot.pool.clone(),
                region: config.region.clone(),
                role_claim: config.authz.role_claim.clone(),
                max_clock_skew_secs: config.max_clock_skew_seconds,
                default_tls_enabled: config.tls.mode != KvTlsMode::Direct,
            },
        );

        let max_conns = config.max_connections;
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let header_timeout = Duration::from_secs(config.handshake_timeout_seconds);
        let extra_metrics = gateway_metrics(Arc::clone(&pubsub), Arc::clone(&plane));
        let listener_plane = Arc::clone(&plane);
        let lifecycle = boot.probes.start_with(
            (Self::SERVICE_NAME, "KVStore gateway listener"),
            drain,
            boot.bootstrap,
            plane,
            (boot.authority, boot.sync_tracker),
            LifecycleOptions {
                extra_metrics: Some(extra_metrics),
                ..Default::default()
            },
            |stopping| {
                crate::serve_paired_listeners(
                    stopping,
                    "KVStore listener exited unexpectedly",
                    move || async move {
                        listener_plane.drain().await;
                    },
                    move |stop| serve_resp(listener, resp_server, max_conns, drain, stop),
                    move |stop| {
                        serve_control_api(
                            api_listener,
                            boot.tls,
                            control_app,
                            max_conns,
                            header_timeout,
                            drain,
                            stop,
                        )
                    },
                )
            },
        );

        Ok(Self {
            resp_addr,
            api_addr,
            pubsub,
            preauth_budget,
            executors,
            lifecycle,
        })
    }

    pub fn resp_addr(&self) -> SocketAddr {
        self.resp_addr
    }

    pub fn api_addr(&self) -> SocketAddr {
        self.api_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.lifecycle.metrics_addr
    }

    pub fn pubsub(&self) -> &Arc<PubSubBroker> {
        &self.pubsub
    }

    /// Process-wide pre-auth memory budget shared by every unauthenticated connection.
    pub fn preauth_budget(&self) -> &Arc<PreAuthMemoryBudget> {
        &self.preauth_budget
    }

    /// Shared two-phase Pre-Auth / Control-Plane / Data-Plane isolation controller.
    pub fn plane(&self) -> &Arc<PlaneIsolation> {
        self.lifecycle.plane()
    }

    /// Dedicated per-plane bounded blocking executors (`Control` and `Data`).
    pub fn executors(&self) -> &Arc<PlaneExecutors> {
        &self.executors
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        Some(self.lifecycle.authority())
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listeners and drain all isolation
    /// planes concurrently within the shared shutdown budget, stop Pub/Sub pollers,
    /// quiesce `Authority`, and stop probes.
    pub async fn shutdown(self) -> Result<()> {
        let pubsub = Arc::clone(&self.pubsub);
        self.lifecycle
            .shutdown_with_quiesce(|_| async move {
                pubsub.shutdown().await;
                Ok(())
            })
            .await
    }
}

fn resolve_origin(
    configured: Option<PubSubOrigin>,
    fill: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<PubSubOrigin> {
    if let Some(origin) = configured {
        return Ok(origin);
    }
    let mut rand = [0u8; 8];
    fill(&mut rand)?;
    format!("gw-kvstore-{}", model::hex::encode(&rand)).parse()
}

/// OpenMetrics counters for cross-pod Pub/Sub and CP/DP plane isolation.
fn gateway_metrics(pubsub: Arc<PubSubBroker>, plane: Arc<PlaneIsolation>) -> ExtraMetricsProvider {
    use std::fmt::Write as _;
    Arc::new(move || {
        let c = pubsub.counters();
        let mut out = String::new();
        for (name, help, value) in [
            (
                "gamja_kvstore_pubsub_skew_dropped_total",
                "Cross-pod rows that became visible beyond the clock-skew bound and were not delivered.",
                c.skew_dropped,
            ),
            (
                "gamja_kvstore_pubsub_window_overflows_total",
                "Stripe windows that exceeded the row cap (failed activation or stripe reset).",
                c.window_overflows,
            ),
            (
                "gamja_kvstore_pubsub_window_gaps_total",
                "Stripe resets because part of the delivery window went unobserved.",
                c.window_gaps,
            ),
            (
                "gamja_kvstore_pubsub_slow_consumer_evictions_total",
                "Subscribers disconnected for overflowing their outbound queue caps.",
                c.slow_consumer_evictions,
            ),
            (
                "gamja_kvstore_pubsub_activation_backpressure_retries_total",
                "Baseline query retries performed during stripe activation due to backend back-pressure.",
                c.activation_backpressure_retries,
            ),
        ] {
            let _ = write!(
                out,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
            );
        }
        out.push_str(&plane.render_openmetrics());
        out
    })
}
