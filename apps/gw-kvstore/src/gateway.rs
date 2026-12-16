//! Live stateless `gamja-gw-kvstore` runtime (`:6379` TCP/TLS RESP2/RESP3 + `:9090` probes).

use crate::{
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
    ExtraMetricsProvider, GatewayDrainSpec, PlaneIsolation, bootstrap_gateway_mtls_async,
    drain_async_gateway, http::ListenerTlsAcceptor, remaining_drain,
    security::open_readonly_gateway_authority_with_tables,
};
use kvstore::pubsub::PubSubOrigin;
use kvstore::{KvEngine, KvstoreControlStore, PubSubBroker, PubSubConfig};
use model::{Error, Result, time::SystemClock};
use std::{
    future::{Future, ready as immediately_ready},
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

const COMPONENT: &str = "gamja-gw-kvstore";

/// Running stateless `gamja-gw-kvstore` server handle.
pub struct KvGatewayNode {
    resp_addr: SocketAddr,
    api_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    pubsub: Arc<PubSubBroker>,
    preauth_budget: Arc<PreAuthMemoryBudget>,
    plane: Arc<PlaneIsolation>,
    executors: Arc<PlaneExecutors>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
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
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, cluster_tls) =
            bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let tls_acceptor = match config.tls.mode {
            KvTlsMode::EdgeMtls => ListenerTlsAcceptor::edge_mtls(cluster_tls.clone(), "kvstore")?,
            KvTlsMode::ServerTls => ListenerTlsAcceptor::server_tls_from_files(
                config.tls.cert_path.as_deref(),
                config.tls.key_path.as_deref(),
                "kvstore",
            )?,
            KvTlsMode::Direct => ListenerTlsAcceptor::PlaintextLoopback,
        };

        let platform_tables = pool.platform_tables();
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

        let mut auth_cfg = config.auth.to_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (probes, start_authority) = open_readonly_gateway_authority_with_tables(
            &pool,
            config.base.metrics_bind,
            config.authz.security_max_staleness_secs,
            auth_cfg,
            clock.clone(),
        )?;
        let (authority, _, sync_tracker) = start_authority.await?;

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
                Arc::clone(&authority),
                Arc::clone(&sync_tracker),
            )
            .with_branches(Arc::new(pool.platform_table_client()?)),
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

        let control_app = ControlApiApp::new(
            control_store,
            Arc::clone(&authority),
            Arc::clone(&sync_tracker),
            Arc::clone(&plane),
            Arc::clone(&executors),
            ControlApiConfig {
                pool: pool.clone(),
                region: config.region.clone(),
                role_claim: config.authz.role_claim.clone(),
                max_clock_skew_secs: config.max_clock_skew_seconds,
                default_tls_enabled: config.tls.mode != KvTlsMode::Direct,
            },
        );

        let (stop, stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let (started_tx, started) = oneshot::channel();
        let max_conns = config.max_connections;
        let drain = Duration::from_secs(config.base.drain_timeout_seconds);
        let header_timeout = Duration::from_secs(config.handshake_timeout_seconds);
        let (ready, metrics, metrics_addr) = probes.into_handles(Some(gateway_metrics(
            Arc::clone(&pubsub),
            Arc::clone(&plane),
        )));
        let listener_stop = stop.clone();
        let listener_ready = ready.clone();
        let listener_plane = Arc::clone(&plane);
        let task = tokio::spawn(async move {
            let resp_fut = serve_resp(listener, resp_server, max_conns, drain, stopping.clone());
            let api_fut = serve_control_api(
                api_listener,
                cluster_tls,
                control_app,
                max_conns,
                header_timeout,
                drain,
                stopping,
            );
            supervise_listeners(
                resp_fut,
                api_fut,
                listener_plane,
                listener_stop,
                listener_ready,
                started_tx,
                exited_tx,
            )
            .await
        });
        let startup = started.await.unwrap_or_else(|_| {
            Err(Error::backend_message(
                "KVStore listener task failed during startup",
            ))
        });
        if let Err(err) = startup {
            let _ = task.await;
            plane.drain().await;
            pubsub.shutdown().await;
            let _ = authority.quiesce(drain).await;
            let mut failure = Some(err);
            gateway_kit::shutdown_runtime_async(Some(bootstrap_handle), metrics, &mut failure)
                .await;
            return Err(failure
                .unwrap_or_else(|| Error::backend_message("KVStore listener startup failed")));
        }

        let sync_task = Some(gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stop.subscribe(),
            sync_tracker,
            pool,
            Arc::clone(&authority),
            auth::Authority::replace_quarantine_list,
        ));

        Ok(Self {
            resp_addr,
            api_addr,
            metrics_addr,
            drain_timeout: drain,
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task,
            pubsub,
            preauth_budget,
            plane,
            executors,
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn resp_addr(&self) -> SocketAddr {
        self.resp_addr
    }

    pub fn api_addr(&self) -> SocketAddr {
        self.api_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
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
        &self.plane
    }

    /// Dedicated per-plane bounded blocking executors (`Control` and `Data`).
    pub fn executors(&self) -> &Arc<PlaneExecutors> {
        &self.executors
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "KVStore gateway listener stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listeners and drain all isolation
    /// planes concurrently within the shared shutdown budget, stop Pub/Sub pollers,
    /// quiesce `Authority`, and stop probes.
    pub async fn shutdown(mut self) -> Result<()> {
        let auth = self.authority.take();
        let pubsub = Arc::clone(&self.pubsub);
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "KVStore gateway listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                pubsub.shutdown().await;
                if let Some(auth) = auth {
                    auth.quiesce(remaining_drain(deadline)).await?;
                }
                Ok(())
            },
        )
        .await
    }
}

/// Dropping the listener supervisor (including on a panic or cancellation)
/// always clears readiness and signals any remaining background work.
struct ListenerExit {
    stop: watch::Sender<bool>,
    ready: Arc<AtomicBool>,
    exited: Option<oneshot::Sender<()>>,
}

impl Drop for ListenerExit {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        self.stop.send_replace(true);
        if let Some(exited) = self.exited.take() {
            let _ = exited.send(());
        }
    }
}

enum FirstDone {
    Resp,
    Api,
    Stop,
}

async fn supervise_listeners(
    resp: impl Future<Output = Result<()>>,
    api: impl Future<Output = Result<()>>,
    plane: Arc<PlaneIsolation>,
    stop: watch::Sender<bool>,
    ready: Arc<AtomicBool>,
    started: oneshot::Sender<Result<()>>,
    exited: oneshot::Sender<()>,
) -> Result<()> {
    let lifecycle = ListenerExit {
        stop,
        ready,
        exited: Some(exited),
    };
    tokio::pin!(resp, api);

    // Poll both listener startup paths before declaring the gateway ready.
    // Startup checks (e.g. control HTTP's mTLS/loopback check) run before
    // their accept loops first yield.
    let early_exit = tokio::select! {
        biased;
        result = &mut resp => Some((FirstDone::Resp, result)),
        result = &mut api => Some((FirstDone::Api, result)),
        () = immediately_ready(()) => None,
    };
    let (first_done, first_result) = if let Some((first_done, result)) = early_exit {
        let error = result
            .err()
            .unwrap_or_else(|| Error::backend_message("KVStore listener exited during startup"));
        let _ = started.send(Err(error.duplicate()));
        (first_done, Err(error))
    } else {
        lifecycle.ready.store(true, Ordering::Release);
        let _ = started.send(Ok(()));
        let mut stop_rx = lifecycle.stop.subscribe();
        tokio::select! {
            result = &mut resp => (FirstDone::Resp, result),
            result = &mut api => (FirstDone::Api, result),
            _ = stop_rx.wait_for(|&stopped| stopped) => (FirstDone::Stop, Ok(())),
        }
    };

    let unexpected = !*lifecycle.stop.borrow();
    lifecycle.ready.store(false, Ordering::Release);
    lifecycle.stop.send_replace(true);
    // Coordinate listener drain and plane permit drain concurrently within the
    // single shared shutdown budget enforced by `drain_async_gateway`.
    match first_done {
        FirstDone::Stop => {
            let (resp_result, api_result, ()) = tokio::join!(resp, api, plane.drain());
            resp_result.and(api_result)?;
        }
        FirstDone::Resp => {
            let (api_result, ()) = tokio::join!(api, plane.drain());
            first_result.and(api_result)?;
        }
        FirstDone::Api => {
            let (resp_result, ()) = tokio::join!(resp, plane.drain());
            first_result.and(resp_result)?;
        }
    }
    if unexpected {
        return Err(Error::backend_message(
            "KVStore listener exited unexpectedly",
        ));
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_generation_requires_entropy_only_when_absent() -> Result<()> {
        let fail = |_: &mut [u8]| Err(Error::backend_message("entropy unavailable"));
        assert!(resolve_origin(None, fail).is_err());
        let configured = resolve_origin(Some("Maple-6".parse()?), fail)?;
        assert_eq!(&*configured, "Maple-6");
        let generated = resolve_origin(None, |buf| {
            buf.fill(0xab);
            Ok(())
        })?;
        assert_eq!(&*generated, "gw-kvstore-abababababababab");
        Ok(())
    }

    #[tokio::test]
    async fn listener_startup_failure_never_publishes_ready() {
        let (stop, mut stopping) = watch::channel(false);
        let ready = Arc::new(AtomicBool::new(false));
        let (started_tx, started) = oneshot::channel();
        let (exited_tx, exited) = oneshot::channel();
        let plane = PlaneIsolation::new(gateway_kit::PlaneIsolationLimits::default()).unwrap();
        let result = supervise_listeners(
            async move {
                stopping.changed().await.map_err(Error::backend)?;
                assert!(*stopping.borrow());
                Ok(())
            },
            async { Err(Error::InvalidArgument("injected API startup error".into())) },
            plane,
            stop.clone(),
            ready.clone(),
            started_tx,
            exited_tx,
        )
        .await;
        assert!(result.is_err());
        assert!(matches!(started.await, Ok(Err(_))));
        assert!(!ready.load(Ordering::Acquire));
        assert!(*stop.borrow());
        assert!(exited.await.is_ok());
    }

    #[tokio::test]
    async fn either_listener_exit_clears_readiness_and_drains_the_sibling() {
        for (resp_fails, clean_exit) in [(true, false), (false, false), (true, true), (false, true)]
        {
            let (stop, stopping) = watch::channel(false);
            let ready = Arc::new(AtomicBool::new(false));
            let (started_tx, started) = oneshot::channel();
            let (exited_tx, exited) = oneshot::channel();
            let (fail_tx, fail_rx) = oneshot::channel();
            let plane = PlaneIsolation::new(gateway_kit::PlaneIsolationLimits::default()).unwrap();
            let failure = async move {
                let _ = fail_rx.await;
                if clean_exit {
                    Ok(())
                } else {
                    Err(Error::backend_message("injected listener failure"))
                }
            };
            let sibling = async move {
                let mut stopping = stopping;
                stopping.changed().await.map_err(Error::backend)?;
                assert!(*stopping.borrow());
                Ok(())
            };
            let task = if resp_fails {
                tokio::spawn(supervise_listeners(
                    failure,
                    sibling,
                    Arc::clone(&plane),
                    stop.clone(),
                    ready.clone(),
                    started_tx,
                    exited_tx,
                ))
            } else {
                tokio::spawn(supervise_listeners(
                    sibling,
                    failure,
                    Arc::clone(&plane),
                    stop.clone(),
                    ready.clone(),
                    started_tx,
                    exited_tx,
                ))
            };
            assert!(matches!(started.await, Ok(Ok(()))));
            assert!(ready.load(Ordering::Acquire));
            assert!(fail_tx.send(()).is_ok());
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(1), exited).await,
                Ok(Ok(()))
            ));
            assert!(!ready.load(Ordering::Acquire));
            assert!(*stop.borrow());
            assert!(plane.is_draining());
            assert!(matches!(task.await, Ok(Err(_))));
        }
    }
}
