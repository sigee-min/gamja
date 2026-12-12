//! Operator runtime orchestrating leader election, HTTP probes/metrics, and registered controllers.

use crate::{
    config::OperatorConfig,
    identity::NamespaceCredentials,
    leader::{LeaderElectionConfig, LeaseElector},
    metrics::OperatorMetrics,
    server::OperatorHttpServer,
};
use async_trait::async_trait;
use kube::Client;
use model::{
    Result,
    time::{Clock, SystemClock},
};
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet};
use transport::http_client::HttpClient;

/// Shared runtime handles injected into each registered controller.
#[derive(Clone)]
pub struct ControllerContext {
    pub client: Client,
    pub config: Arc<OperatorConfig>,
    pub credentials: Arc<NamespaceCredentials>,
    pub metrics: Arc<OperatorMetrics>,
}

/// Pluggable controller started by [`OperatorRuntime::run`] while this replica leads.
/// The runtime cancels the controller future on lease loss. Reconciliation work must be
/// scoped to that future so it stops with the leadership term.
#[async_trait]
pub trait ControllerSpec: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn run(&self, ctx: ControllerContext, shutdown: watch::Receiver<bool>) -> Result<()>;
}

/// Top-level `gamja-operator` runtime.
pub struct OperatorRuntime {
    client: Client,
    config: Arc<OperatorConfig>,
    credentials: Arc<NamespaceCredentials>,
    metrics: Arc<OperatorMetrics>,
    clock: Arc<dyn Clock>,
}

impl OperatorRuntime {
    pub fn new(client: Client, config: OperatorConfig, http_client: HttpClient) -> Self {
        Self::with_clock(client, config, http_client, Arc::new(SystemClock))
    }

    pub fn with_clock(
        client: Client,
        config: OperatorConfig,
        http_client: HttpClient,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let credentials = Arc::new(NamespaceCredentials::with_clock(
            client.clone(),
            http_client,
            config.gamja_endpoint.clone(),
            config.sts_audience.clone(),
            clock.clone(),
        ));
        Self {
            client,
            config: Arc::new(config),
            credentials,
            metrics: Arc::new(OperatorMetrics::new()),
            clock,
        }
    }

    pub fn metrics(&self) -> Arc<OperatorMetrics> {
        self.metrics.clone()
    }

    pub fn credentials(&self) -> Arc<NamespaceCredentials> {
        self.credentials.clone()
    }

    /// Run the operator until `SIGTERM` or `SIGINT` is received.
    pub async fn run(self, controllers: Vec<Box<dyn ControllerSpec>>) -> Result<()> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let signal_tx = shutdown_tx.clone();
        let signal_task = tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = signal_tx.send(true);
        });
        let result = self.run_until(controllers, shutdown_rx).await;
        let _ = shutdown_tx.send(true);
        signal_task.abort();
        result
    }

    /// Run the operator until `shutdown` signals `true` (used by both production and tests).
    pub async fn run_until(
        self,
        controllers: Vec<Box<dyn ControllerSpec>>,
        shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let http_server = self.start_http_server().await?;
        self.run_with_server(controllers, shutdown, http_server)
            .await
    }

    /// Bind and validate the configured probe listener before starting election.
    pub async fn start_http_server(&self) -> Result<OperatorHttpServer> {
        OperatorHttpServer::start(
            self.config.bind,
            self.config.probe_tls_dir.as_deref(),
            self.metrics.clone(),
        )
        .await
    }

    /// Run with an already started probe server, supervising its entire remaining lifetime.
    pub async fn run_with_server(
        self,
        controllers: Vec<Box<dyn ControllerSpec>>,
        mut shutdown: watch::Receiver<bool>,
        mut http_server: OperatorHttpServer,
    ) -> Result<()> {
        self.metrics.set_ready(true);
        model::log::info(
            "gamja-operator",
            "operator HTTP runtime ready",
            &[
                model::log::Field::display("bind", &http_server.addr()),
                model::log::Field::u64("controllers", controllers.len() as u64),
            ],
        );

        let lease_cfg = LeaderElectionConfig {
            lease_name: self.config.lease_name.clone(),
            namespace: self.config.lease_namespace.clone(),
            holder_identity: self.config.holder_identity.clone(),
            lease_duration: Duration::from_secs(self.config.lease_duration_s),
            renew_period: Duration::from_secs(self.config.renew_period_s),
        };
        let elector = LeaseElector::new(self.client.clone(), lease_cfg, self.clock);
        let (leader_tx, mut leader_rx) = watch::channel(None);
        let (stop_election, stopping) = watch::channel(false);
        let elector_task = tokio::spawn(elector.run(leader_tx, stopping));

        let controllers: Arc<Vec<Box<dyn ControllerSpec>>> = Arc::new(controllers);
        let ctx = ControllerContext {
            client: self.client.clone(),
            config: self.config.clone(),
            credentials: self.credentials.clone(),
            metrics: self.metrics.clone(),
        };

        let mut active_stop: Option<watch::Sender<bool>> = None;
        let mut active_tasks: JoinSet<(&'static str, Result<()>)> = JoinSet::new();

        let mut failure = None;
        while !*shutdown.borrow() {
            tokio::select! {
                biased;
                result = http_server.wait() => {
                    failure = Some(crate::server::unexpected_exit(result));
                    break;
                }
                _ = shutdown.changed() => break,
                changed = leader_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let leadership = leader_rx.borrow_and_update().clone();
                    stop_controllers(&mut active_stop, &mut active_tasks).await;
                    self.metrics.set_leader(leadership.is_some());
                    if let Some(leadership) = leadership {
                        let (stop_tx, stop_rx) = watch::channel(false);
                        for idx in 0..controllers.len() {
                            let specs = controllers.clone();
                            let ctrl_ctx = ctx.clone();
                            let ctrl_stop = stop_rx.clone();
                            let mut leadership = leadership.clone();
                            active_tasks.spawn(async move {
                                let spec = &specs[idx];
                                tokio::select! {
                                    biased;
                                    () = leadership.lost() => (spec.kind(), Ok(())),
                                    result = spec.run(ctrl_ctx, ctrl_stop) => (spec.kind(), result),
                                }
                            });
                        }
                        active_stop = Some(stop_tx);
                    }
                }
                Some(joined) = active_tasks.join_next(), if !active_tasks.is_empty() => {
                    if let Ok((kind, Err(err))) = joined {
                        model::log::warn(
                            "gamja-operator",
                            "controller exited with error",
                            &[
                                model::log::Field::str("kind", kind),
                                model::log::Field::display("error", &err),
                            ],
                        );
                    }
                }
            }
        }

        self.metrics.set_ready(false);
        let _ = stop_election.send(true);
        self.metrics.set_leader(false);
        stop_controllers(&mut active_stop, &mut active_tasks).await;
        let _ = elector_task.await;
        match failure {
            Some(err) => Err(err),
            None => http_server.shutdown().await,
        }
    }
}

async fn stop_controllers(
    active_stop: &mut Option<watch::Sender<bool>>,
    active_tasks: &mut JoinSet<(&'static str, Result<()>)>,
) {
    if let Some(stop) = active_stop.take() {
        let _ = stop.send(true);
    }
    while active_tasks.join_next().await.is_some() {}
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let ctrl_c = tokio::signal::ctrl_c();
        if let Some(ref mut term) = sigterm {
            tokio::select! {
                _ = ctrl_c => {}
                _ = term.recv() => {}
            }
        } else {
            let _ = ctrl_c.await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
