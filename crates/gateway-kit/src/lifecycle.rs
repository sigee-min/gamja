//! Gateway bootstrap readiness, `:9090` probes/metrics startup, and drain/shutdown helpers.

use contracts::agent::NodeState;
use model::{Error, Result};
#[cfg(feature = "authority")]
use std::sync::OnceLock;
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{
    ActiveBootstrapMode, AgentPool, BootstrapConfig, BootstrapHandle, MetricsServerHandle,
    MetricsSnapshot, MetricsSource, bootstrap, start_metrics_server,
};

/// Synchronously bootstrap `transport` in Cluster or Direct mode and wait for initial cluster readiness.
pub fn bootstrap_gateway_sync(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    bootstrap_ready(boot_cfg, wait_timeout, None)
}

fn bootstrap_ready(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
    on_tls_reload: Option<transport::TlsReloadCallback>,
) -> Result<BootstrapHandle> {
    let handle = bootstrap(boot_cfg, on_tls_reload)?;
    if handle.mode() == ActiveBootstrapMode::Cluster {
        handle.agent_pool().wait_ready(wait_timeout)?;
    }
    Ok(handle)
}

/// Asynchronously bootstrap `transport` on a blocking thread and wait for initial cluster readiness.
pub async fn bootstrap_gateway_async(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<BootstrapHandle> {
    tokio::task::spawn_blocking(move || bootstrap_gateway_sync(boot_cfg, wait_timeout))
        .await
        .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))?
}

/// Bootstrap like [`bootstrap_gateway_async`] and build the hot-reloadable `h2` + `http/1.1`
/// cluster mTLS listener slot (`None` when the active mode carries no cluster PKI).
#[cfg(feature = "http-mtls")]
pub async fn bootstrap_gateway_mtls_async(
    boot_cfg: BootstrapConfig,
    wait_timeout: Duration,
) -> Result<(BootstrapHandle, Option<crate::http::ClusterTlsSlot>)> {
    let reloader = crate::http::ClusterTlsReloader::new();
    let on_tls_reload = reloader.callback();
    let handle = tokio::task::spawn_blocking(move || {
        bootstrap_ready(boot_cfg, wait_timeout, Some(on_tls_reload))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))??;
    let tls = reloader.install(&handle)?;
    Ok((handle, tls))
}

/// Bootstrapped cluster transport, mTLS slot, probes, and read-only authority handles
/// shared by stateless async gateways.
#[cfg(all(feature = "authority", feature = "http-mtls"))]
pub struct BootstrappedGateway {
    pub bootstrap: BootstrapHandle,
    pub pool: AgentPool,
    pub tls: Option<crate::http::ClusterTlsSlot>,
    pub probes: GatewayProbes,
    pub authority: Arc<auth::Authority>,
    pub authorizer: crate::security::GatewayAuthorizer,
    pub sync_tracker: Arc<crate::SecuritySyncTracker>,
}

#[cfg(all(feature = "authority", feature = "http-mtls"))]
impl BootstrappedGateway {
    /// Bootstrap cluster transport + mTLS, bind probes, and open the read-only gateway authority.
    pub async fn start(
        base: &crate::BaseConfig,
        service_name: &str,
        auth_cfg: auth::Config,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        let boot_cfg = base.build_bootstrap_config(service_name)?;
        Self::start_with(boot_cfg, base, clock, |_| Ok(auth_cfg)).await
    }

    /// Bootstrap with origin-auth + authz settings applied into `auth::Config`.
    pub async fn start_origin_auth(
        base: &crate::BaseConfig,
        service_name: &str,
        auth: &auth::OriginAuthFileSettings,
        authz: &crate::AuthzSettings,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Self> {
        let mut auth_cfg = auth.to_auth_config()?;
        authz.apply_to_auth_config(&mut auth_cfg);
        Self::start(base, service_name, auth_cfg, clock).await
    }

    /// Build a [`crate::sigv4::GatewaySigV4Authorizer`] wired to this gateway's authority,
    /// security sync tracker, and agent pool.
    #[cfg(feature = "sigv4")]
    pub fn sigv4_authorizer(
        &self,
        region: impl Into<String>,
        allowed_services: &'static [&'static str],
        max_clock_skew_secs: u64,
    ) -> crate::sigv4::GatewaySigV4Authorizer {
        let mut verifier = crate::sigv4::GatewaySigV4Authorizer::new(
            region,
            allowed_services,
            max_clock_skew_secs,
            Some(Arc::clone(&self.authority)),
        )
        .with_sync_tracker(Arc::clone(&self.sync_tracker));
        verifier.stack_pool = Some(self.pool.clone());
        verifier
    }

    /// Bootstrap with a pre-built `boot_cfg` and a `build_auth` closure that can wire pool-backed
    /// ports into `auth::Config` before opening the read-only authority.
    pub async fn start_with(
        boot_cfg: BootstrapConfig,
        base: &crate::BaseConfig,
        clock: Arc<dyn model::time::Clock>,
        build_auth: impl FnOnce(&AgentPool) -> Result<auth::Config>,
    ) -> Result<Self> {
        let (bootstrap, tls) =
            bootstrap_gateway_mtls_async(boot_cfg, Duration::from_secs(base.agent_wait_seconds))
                .await?;
        let pool = bootstrap.agent_pool().clone();
        let auth_cfg = build_auth(&pool)?;
        let staleness = auth_cfg.authz.security_max_staleness_secs;
        let (probes, start_authority) =
            crate::security::open_readonly_gateway_authority_with_tables(
                &pool,
                base.metrics_bind,
                staleness,
                auth_cfg,
                clock,
            )?;
        let (authority, authorizer, sync_tracker) = start_authority.await?;
        Ok(Self {
            bootstrap,
            pool,
            tls,
            probes,
            authority,
            authorizer,
            sync_tracker,
        })
    }
}

/// Optional callback supplying additional Prometheus/OpenMetrics lines appended to `/metrics`.
pub type ExtraMetricsProvider = Arc<dyn Fn() -> String + Send + Sync>;

/// A bound probe listener whose readiness is published by the gateway after startup.
#[cfg(feature = "authority")]
pub struct GatewayProbes {
    ready: Arc<AtomicBool>,
    metrics: Option<MetricsServerHandle>,
    extra_metrics: Arc<OnceLock<ExtraMetricsProvider>>,
}

#[cfg(feature = "authority")]
impl GatewayProbes {
    pub(crate) fn bind(metrics_bind: Option<SocketAddr>, pool: AgentPool) -> Result<Self> {
        let ready = Arc::new(AtomicBool::new(false));
        let extra_metrics = Arc::new(OnceLock::<ExtraMetricsProvider>::new());
        let provider = Arc::clone(&extra_metrics);
        let (metrics, _) = start_gateway_metrics_with_extra(
            metrics_bind,
            Arc::clone(&ready),
            pool,
            Some(Arc::new(move || {
                provider.get().map_or_else(String::new, |render| render())
            })),
        )?;
        Ok(Self {
            ready,
            metrics,
            extra_metrics,
        })
    }

    /// Install optional gateway-specific metrics and take ownership of the probe handles.
    pub fn into_handles(
        self,
        extra_metrics: Option<ExtraMetricsProvider>,
    ) -> (
        Arc<AtomicBool>,
        Option<MetricsServerHandle>,
        Option<SocketAddr>,
    ) {
        if let Some(provider) = extra_metrics {
            let _ = self.extra_metrics.set(provider);
        }
        let addr = self.metrics.as_ref().map(MetricsServerHandle::address);
        (self.ready, self.metrics, addr)
    }
}

struct GatewayMetricsSource {
    ready: Arc<AtomicBool>,
    pool: Option<AgentPool>,
    extra_metrics: Option<ExtraMetricsProvider>,
}

impl MetricsSource for GatewayMetricsSource {
    fn snapshot(&self) -> MetricsSnapshot {
        let flag = self.ready.load(Ordering::Acquire);
        let is_ready = flag
            && self
                .pool
                .as_ref()
                .is_none_or(|pool| !pool.endpoints().is_empty());
        MetricsSnapshot {
            ready: is_ready,
            fenced: false,
            node_state: if flag {
                NodeState::Active
            } else {
                NodeState::Draining
            },
            telemetry: None,
            rpc: None,
            table: None,
        }
    }

    fn extra_openmetrics(&self) -> Option<String> {
        self.extra_metrics.as_ref().map(|provider| provider())
    }
}

/// Start the optional `:9090` probes/metrics server backed by `ready` and `pool.endpoints()`.
pub fn start_gateway_metrics(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: AgentPool,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    start_gateway_metrics_with_extra(metrics_bind, ready, pool, None)
}

/// Start the optional `:9090` probes/metrics server backed by `ready`, optional `pool.endpoints()`,
/// and an optional `extra_metrics` OpenMetrics callback appended to `/metrics`.
pub fn start_gateway_metrics_with_extra(
    metrics_bind: Option<SocketAddr>,
    ready: Arc<AtomicBool>,
    pool: impl Into<Option<AgentPool>>,
    extra_metrics: Option<ExtraMetricsProvider>,
) -> Result<(Option<MetricsServerHandle>, Option<SocketAddr>)> {
    let pool = pool.into();
    let metrics = if let Some(bind) = metrics_bind {
        Some(start_metrics_server(
            bind,
            Arc::new(GatewayMetricsSource {
                ready,
                pool,
                extra_metrics,
            }),
        )?)
    } else {
        None
    };
    let addr = metrics.as_ref().map(MetricsServerHandle::address);
    Ok((metrics, addr))
}

/// Compute remaining drain budget clamped to at least 100ms.
pub fn remaining_drain(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(100))
}

/// Record the first `Err` encountered during multi-step shutdown without overwriting earlier errors.
pub fn capture_error(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(err) = result
        && failure.is_none()
    {
        *failure = Some(err);
    }
}

/// Shut down optional `BootstrapHandle` and `MetricsServerHandle` synchronously, capturing errors.
pub fn shutdown_all(
    boot: Option<BootstrapHandle>,
    metrics: Option<MetricsServerHandle>,
    failure: &mut Option<Error>,
) {
    if let Some(boot) = boot {
        boot.shutdown();
    }
    if let Some(metrics) = metrics {
        capture_error(failure, metrics.shutdown());
    }
}

/// Shut down optional `BootstrapHandle` and `MetricsServerHandle` from an async context.
pub async fn shutdown_runtime_async(
    boot: Option<BootstrapHandle>,
    metrics: Option<MetricsServerHandle>,
    failure: &mut Option<Error>,
) {
    if let Some(boot) = boot {
        let _ = tokio::task::spawn_blocking(move || boot.shutdown()).await;
    }
    if let Some(metrics) = metrics {
        let res = tokio::task::spawn_blocking(move || metrics.shutdown())
            .await
            .map_err(|_| Error::ResourceExhausted("metrics shutdown worker failed".into()))
            .and_then(|r| r);
        capture_error(failure, res);
    }
}

/// Shared handle bundle for graceful SIGTERM drain across stateless async gateways (`#272`).
pub struct GatewayDrainSpec {
    pub drain_timeout: Duration,
    pub ready: Arc<AtomicBool>,
    pub metrics: Option<MetricsServerHandle>,
    pub stop: tokio::sync::watch::Sender<bool>,
    pub sync_task: Option<tokio::task::JoinHandle<()>>,
    pub listener_task: Option<tokio::task::JoinHandle<Result<()>>>,
    pub listener_label: &'static str,
    pub bootstrap: Option<BootstrapHandle>,
}

/// Canonical SIGTERM drain harness shared across stateless HTTP gateways (`#272`):
/// marks readiness false, signals stop, drains background sync and listener tasks within
/// `drain_timeout`, invokes protocol-specific quiesce hooks, and shuts down runtime/metrics.
pub async fn drain_async_gateway<Q, QFut>(mut spec: GatewayDrainSpec, quiesce: Q) -> Result<()>
where
    Q: FnOnce(Instant) -> QFut,
    QFut: std::future::Future<Output = Result<()>>,
{
    let deadline = Instant::now() + spec.drain_timeout;
    let mut failure = None;

    spec.ready.store(false, Ordering::Release);
    if let Some(metrics) = &spec.metrics {
        metrics.set_ready(false);
    }
    let _ = spec.stop.send(true);
    if let Some(mut sync_task) = spec.sync_task.take()
        && tokio::time::timeout(remaining_drain(deadline), &mut sync_task)
            .await
            .is_err()
    {
        sync_task.abort();
        let _ = sync_task.await;
    }

    if let Some(mut task) = spec.listener_task.take() {
        match tokio::time::timeout(remaining_drain(deadline), &mut task).await {
            Ok(Ok(res)) => capture_error(&mut failure, res),
            Ok(Err(_)) => capture_error(
                &mut failure,
                Err(Error::ResourceExhausted(
                    format!("{} task panicked", spec.listener_label).into(),
                )),
            ),
            Err(_) => {
                task.abort();
                let _ = task.await;
                capture_error(
                    &mut failure,
                    Err(Error::ResourceExhausted(
                        format!("{} exceeded drain deadline", spec.listener_label).into(),
                    )),
                );
            }
        }
    }
    capture_error(&mut failure, quiesce(deadline).await);
    shutdown_runtime_async(spec.bootstrap.take(), spec.metrics.take(), &mut failure).await;
    failure.map_or(Ok(()), Err)
}

/// Custom quarantine applier invoked during periodic security sync.
#[cfg(feature = "authority")]
pub type QuarantineApplier = Box<
    dyn Fn(&auth::Authority, Vec<contracts::security_shield::QuarantinedPrincipal>) -> Result<()>
        + Send
        + Sync,
>;

/// Optional customizations for [`GatewayProbes::start_with`].
#[cfg(feature = "authority")]
#[derive(Default)]
pub struct LifecycleOptions {
    pub extra_metrics: Option<ExtraMetricsProvider>,
    pub apply_quarantine: Option<QuarantineApplier>,
}

/// Running gateway with security sync and ordered plane and authority shutdown.
#[cfg(feature = "authority")]
pub struct GatewayLifecycle {
    pub metrics_addr: Option<SocketAddr>,
    drain: GatewayDrainSpec,
    exited: Option<tokio::sync::oneshot::Receiver<()>>,
    plane: Arc<crate::PlaneIsolation>,
    authority: Arc<auth::Authority>,
}

#[cfg(feature = "authority")]
impl GatewayProbes {
    /// Start security sync and the bound listener, then publish readiness.
    pub fn start<F>(
        self,
        labels: (&'static str, &'static str),
        drain_timeout: Duration,
        bootstrap: BootstrapHandle,
        plane: Arc<crate::PlaneIsolation>,
        security: (Arc<auth::Authority>, Arc<crate::SecuritySyncTracker>),
        serve: impl FnOnce(tokio::sync::watch::Receiver<bool>) -> F,
    ) -> GatewayLifecycle
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        self.start_with(
            labels,
            drain_timeout,
            bootstrap,
            plane,
            security,
            LifecycleOptions::default(),
            serve,
        )
    }

    /// Start security sync and the bound listener with optional custom metrics or quarantine
    /// applier, then publish readiness.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with<F>(
        self,
        (component, listener_label): (&'static str, &'static str),
        drain_timeout: Duration,
        bootstrap: BootstrapHandle,
        plane: Arc<crate::PlaneIsolation>,
        (authority, tracker): (Arc<auth::Authority>, Arc<crate::SecuritySyncTracker>),
        options: LifecycleOptions,
        serve: impl FnOnce(tokio::sync::watch::Receiver<bool>) -> F,
    ) -> GatewayLifecycle
    where
        F: Future<Output = Result<()>> + Send + 'static,
    {
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let apply_quarantine = options
            .apply_quarantine
            .unwrap_or_else(|| Box::new(auth::Authority::replace_quarantine_list));
        let sync_task = crate::security::spawn_authority_security_sync(
            component,
            stop.subscribe(),
            tracker,
            bootstrap.agent_pool().clone(),
            Arc::clone(&authority),
            move |auth, records| apply_quarantine(auth, records),
        );
        let (exit, exited) = tokio::sync::oneshot::channel();
        let listener = serve(stopping);
        let listener_task = tokio::spawn(async move {
            let result = listener.await;
            let _ = exit.send(());
            result
        });
        let extra_metrics = options.extra_metrics.unwrap_or_else(|| {
            let metrics_plane = Arc::clone(&plane);
            Arc::new(move || metrics_plane.render_openmetrics())
        });
        let (ready, metrics, metrics_addr) = self.into_handles(Some(extra_metrics));
        ready.store(true, Ordering::Release);
        GatewayLifecycle {
            drain: GatewayDrainSpec {
                drain_timeout,
                ready,
                metrics,
                stop,
                sync_task: Some(sync_task),
                listener_task: Some(listener_task),
                listener_label,
                bootstrap: Some(bootstrap),
            },
            exited: Some(exited),
            plane,
            authority,
            metrics_addr,
        }
    }
}

#[cfg(feature = "authority")]
impl GatewayLifecycle {
    pub fn authority(&self) -> &Arc<auth::Authority> {
        &self.authority
    }

    pub fn plane(&self) -> &Arc<crate::PlaneIsolation> {
        &self.plane
    }

    pub fn stop_receiver(&self) -> tokio::sync::watch::Receiver<bool> {
        self.drain.stop.subscribe()
    }

    #[cfg(feature = "test-support")]
    pub fn agent_pool(&self) -> Option<&AgentPool> {
        self.drain
            .bootstrap
            .as_ref()
            .map(BootstrapHandle::agent_pool)
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        self.sync_quarantine_now_with(|records| self.authority.replace_quarantine_list(records))
    }

    pub fn sync_quarantine_now_with(
        &self,
        apply: impl FnOnce(Vec<contracts::security_shield::QuarantinedPrincipal>) -> Result<()>,
    ) -> Result<()> {
        let Some(boot) = &self.drain.bootstrap else {
            return Ok(());
        };
        crate::security::sync_security_state(boot.agent_pool(), apply, || Ok(()), || Ok(()))
    }

    pub fn exit_future(
        &mut self,
        message: &'static str,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        crate::listener_exit_future(self.exited.take(), message)
    }

    pub async fn shutdown(self) -> Result<()> {
        self.shutdown_with_quiesce(|_| std::future::ready(Ok(())))
            .await
    }

    /// Drain listener and plane permits, run `quiesce`, then quiesce `Authority`, capturing the
    /// first error without short-circuiting authority shutdown.
    pub async fn shutdown_with_quiesce<Q, QFut>(self, quiesce: Q) -> Result<()>
    where
        Q: FnOnce(Instant) -> QFut,
        QFut: Future<Output = Result<()>>,
    {
        drain_async_gateway(self.drain, |deadline| async move {
            let _ = tokio::time::timeout(remaining_drain(deadline), self.plane.drain()).await;
            let mut err = None;
            capture_error(&mut err, quiesce(deadline).await);
            capture_error(
                &mut err,
                self.authority.quiesce(remaining_drain(deadline)).await,
            );
            err.map_or(Ok(()), Err)
        })
        .await
    }

    /// Run a custom post-listener quiesce sequence (for services with ordered worker/app drain
    /// before authority quiesce).
    pub async fn shutdown_custom<Q, QFut>(self, quiesce: Q) -> Result<()>
    where
        Q: FnOnce(Instant, Arc<auth::Authority>) -> QFut,
        QFut: Future<Output = Result<()>>,
    {
        let authority = self.authority;
        drain_async_gateway(self.drain, |deadline| quiesce(deadline, authority)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::watch;

    fn spec() -> GatewayDrainSpec {
        GatewayDrainSpec {
            drain_timeout: Duration::from_secs(2),
            ready: Arc::new(AtomicBool::new(true)),
            metrics: None,
            stop: watch::channel(false).0,
            sync_task: None,
            listener_task: None,
            listener_label: "SQS HTTP listener",
            bootstrap: None,
        }
    }

    #[tokio::test]
    async fn drain_clears_readiness_before_stop_and_preserves_first_error() {
        let mut spec = spec();
        let mut sync = spec.stop.subscribe();
        let mut listener = spec.stop.subscribe();
        let ready = spec.ready.clone();
        let (finished, synced) = tokio::sync::oneshot::channel();
        spec.sync_task = Some(tokio::spawn(async move {
            sync.changed().await.unwrap();
            assert!(*sync.borrow() && !ready.load(Ordering::Acquire));
            finished.send(Instant::now()).unwrap();
        }));
        spec.listener_task = Some(tokio::spawn(async move {
            listener.changed().await.unwrap();
            assert!(*listener.borrow());
            Err(Error::NotFound)
        }));
        let budget = spec.drain_timeout;
        let earliest = Instant::now() + budget;
        let result = drain_async_gateway(spec, |deadline| async move {
            let stopped = synced.await.unwrap();
            assert!((earliest..=stopped + budget).contains(&deadline));
            Err(Error::Unauthorized)
        })
        .await;
        assert!(matches!(result, Err(Error::NotFound)));
    }

    #[tokio::test(start_paused = true)]
    async fn drain_aborts_both_stalled_tasks_before_quiescing() {
        let mut spec = spec();
        // Expire the shared wall-clock deadline up front. Only the existing
        // 100 ms minimum per wait remains, advanced by the paused Tokio clock.
        spec.drain_timeout = Duration::ZERO;
        spec.sync_task = Some(tokio::spawn(std::future::pending()));
        spec.listener_task = Some(tokio::spawn(std::future::pending()));
        let sync = spec.sync_task.as_ref().unwrap().abort_handle();
        let listener = spec.listener_task.as_ref().unwrap().abort_handle();
        let start = tokio::time::Instant::now();
        let result = drain_async_gateway(spec, |deadline| async move {
            assert!(deadline <= Instant::now());
            assert!(sync.is_finished() && listener.is_finished());
            Ok(())
        })
        .await;
        assert_eq!(start.elapsed(), Duration::from_millis(200));
        assert!(
            matches!(result, Err(Error::ResourceExhausted(msg)) if msg == "SQS HTTP listener exceeded drain deadline")
        );
    }

    #[cfg(feature = "test-support")]
    async fn startup(
        listener: impl Future<Output = Result<()>> + Send + 'static,
    ) -> Result<(GatewayLifecycle, transport::ServerHandle)> {
        use crate::http::test_support::{ClusterTestPki, static_key_authority};
        let pki = ClusterTestPki::new();
        let (cert, key) = pki.leaf(pki::PeerRole::GatewayTable, "test-table");
        let dir = tempfile::tempdir()?;
        transport::bootstrap::write_pki_files_atomic(
            dir.path(),
            pki.ca_pem().as_bytes(),
            cert.as_bytes(),
            key.as_bytes(),
        )?;
        let (agent_cert, agent_key) = pki.leaf(pki::PeerRole::Agent, "test-agent");
        let agent = transport::start_multiplex_tls(
            transport::ServerConfig::mtls("127.0.0.1:0".parse().unwrap()),
            transport::MultiplexServices::default().with_table(transport::TableServices::new(
                Arc::new(contracts::test_support::MemTable::new()),
            )),
            agent_cert.as_bytes(),
            agent_key.as_bytes(),
            pki.ca_pem().as_bytes(),
        )?;
        let bootstrap = bootstrap_gateway_async(
            BootstrapConfig {
                mode: transport::BootstrapMode::DirectAgent {
                    agent_addr: agent.address().to_string(),
                    tls_dir: dir.path().to_owned(),
                },
            },
            Duration::from_secs(2),
        )
        .await?;
        let probes = GatewayProbes::bind(
            Some("127.0.0.1:0".parse().unwrap()),
            bootstrap.agent_pool().clone(),
        )?;
        let (authority, _, _) = static_key_authority(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"*"}]}"#
        ).await;
        Ok((
            probes.start(
                ("gamja-gw-table", "Table HTTP listener"),
                Duration::from_secs(2),
                bootstrap,
                crate::PlaneIsolation::new(crate::PlaneIsolationLimits::default_for_max_active(
                    16,
                ))?,
                (authority, Arc::default()),
                |_| listener,
            ),
            agent,
        ))
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn drain_consumes_exit_once_and_cleans_up_after_listener_failure() -> Result<()> {
        let (mut gateway, _agent) = startup(async { Err(Error::NotFound) }).await?;
        let authority = gateway.authority.clone();
        let plane = gateway.plane.clone();
        let permit = plane.try_acquire_preauth().unwrap();
        // Only the direct bootstrap owns this snapshot. A weak reference lets
        // us observe its release without retaining the handle during shutdown.
        let map = gateway.drain.bootstrap.as_ref().unwrap().cluster_map();
        map.apply_if_current(
            0,
            contracts::controller::WatchTopologyDeltaReply {
                revision: 0,
                epoch: 0,
                leader_id: contracts::replication::ReplicaId([1; 16]),
                leader_addr: String::new(),
                delta: None,
                full_snapshot: Some(Default::default()),
                active_features: Some(vec!["test".into()]),
                next_snapshot_cursor: None,
            },
        )?;
        let snapshot = Arc::downgrade(&map.active_features());
        assert!(snapshot.upgrade().is_some());
        let addr = gateway.metrics_addr.unwrap();
        let message = "Table HTTP listener stopped unexpectedly";
        let exit = gateway.exit_future(message);
        let mut second = gateway.exit_future(message);
        assert!(matches!(exit.await, Err(Error::ResourceExhausted(msg)) if msg == message));
        assert!(
            second
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        let shutdown = tokio::spawn(gateway.shutdown());
        while !plane.is_draining() {
            assert!(!shutdown.is_finished());
            tokio::task::yield_now().await;
        }
        drop(authority.enter_http_request()?);
        drop(permit);
        assert!(matches!(shutdown.await.unwrap(), Err(Error::NotFound)));
        assert!(authority.enter_http_request().is_err());
        assert!(snapshot.upgrade().is_none());
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
        Ok(())
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn drain_reports_sender_loss_and_listener_panic() -> Result<()> {
        let (mut gateway, _agent) = startup(async { panic!("listener panic") }).await?;
        let message = "Table HTTP listener stopped unexpectedly";
        assert!(
            matches!(gateway.exit_future(message).await, Err(Error::ResourceExhausted(msg)) if msg == message)
        );
        assert!(
            matches!(gateway.shutdown().await, Err(Error::ResourceExhausted(msg)) if msg == "Table HTTP listener task panicked")
        );
        Ok(())
    }
}
