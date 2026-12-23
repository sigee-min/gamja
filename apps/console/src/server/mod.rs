//! Shared stateless console runtime core: bootstrap, storage backends, `Authority` + external
//! auth sync, the canonical gateway security sync (quarantine, revocation and authz epochs),
//! `:9090` probes/metrics, and ordered graceful shutdown for both console binaries.

#[cfg(feature = "admin")]
pub mod admin;
#[cfg(feature = "user")]
pub mod user;

use crate::{
    auth_ops::sync::{DEFAULT_AUTH_SYNC_INTERVAL, ExternalAuthSync, ExternalAuthSyncHandle},
    config::ConsoleConfig,
    registry_view::RemoteRegistryView,
    router::{ConsoleHttpServer, RouterConfig},
    storage_usage::ConsoleUsageProvider,
    user_storage::{RemoteBucketStorage, new_file_share_storage},
};
use contracts::{ObjectService, files::FilesPort};
use gateway_kit::{
    CliSpec, GatewayRuntime, capture_error,
    http::{ClusterTlsReloader, ClusterTlsSlot},
    remaining_drain, shutdown_runtime_async, start_gateway_metrics,
};
use model::{DatasetId, Error, Result};
use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
use transport::{
    ActiveBootstrapMode, AgentPool, BootstrapConfig, BootstrapHandle, ControllerClient,
    MetricsServerHandle, bootstrap::TlsReloadCallback,
};

pub(crate) struct StorageBackends {
    pub(crate) tables: contracts::table::PlatformTableClient,
    pub(crate) usage_provider: Arc<ConsoleUsageProvider>,
    #[cfg(feature = "user")]
    pub(crate) user: UserStorageBackends,
}

/// User Portal browse/upload backends (`gamja-console-user` only).
#[cfg(feature = "user")]
pub(crate) struct UserStorageBackends {
    pub(crate) catalog: Arc<dyn contracts::containers::Directory>,
    pub(crate) user_objects: Arc<dyn ObjectService>,
    pub(crate) web_parts: Arc<dyn ObjectService>,
    pub(crate) bucket_storage: Arc<RemoteBucketStorage>,
    pub(crate) file_share_storage: Arc<crate::user_storage::RemoteFileShareStorage>,
    pub(crate) registry_view: Option<Arc<RemoteRegistryView>>,
}

fn build_storage_backends(pool: &AgentPool, config: &ConsoleConfig) -> Result<StorageBackends> {
    let tables = pool.platform_tables();
    let catalog: Arc<dyn contracts::containers::Directory> = Arc::new(pool.pooled_catalog());
    let user_objects: Arc<dyn ObjectService> = Arc::new(pool.pooled_objects(None, Some("user"))?);

    let bucket_storage = Arc::new(RemoteBucketStorage::new(
        Arc::clone(&catalog) as _,
        Arc::clone(&user_objects),
    ));
    let pool_for_files = pool.clone();
    let files_factory = Arc::new(move |dataset: DatasetId| -> Arc<dyn FilesPort> {
        Arc::new(pool_for_files.pooled_files(Some(dataset)))
    });
    let file_share_storage = Arc::new(new_file_share_storage(
        Arc::clone(&catalog) as _,
        files_factory,
        config.nfs_public_host.clone(),
        config.nfs_public_port,
    ));
    let registry_view = if let Some(ref reg_endpoint) = config.registry_endpoint {
        let reg_objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("protocol:registry"))?);
        Some(RemoteRegistryView::new(
            reg_objects,
            tables.clone(),
            reg_endpoint.clone(),
        )?)
    } else {
        None
    };
    let usage_provider = Arc::new(ConsoleUsageProvider::new(
        Arc::clone(&bucket_storage),
        Arc::clone(&file_share_storage),
        registry_view.as_ref().map(Arc::clone),
    ));
    Ok(StorageBackends {
        tables,
        usage_provider,
        #[cfg(feature = "user")]
        user: UserStorageBackends {
            catalog,
            user_objects,
            web_parts: Arc::new(pool.pooled_objects(None, Some("tenant:web-multipart-parts"))?),
            bucket_storage,
            file_share_storage,
            registry_view,
        },
    })
}

/// Bootstrapped shared state every console binary composes its surface on.
pub(crate) struct ConsoleCore {
    pub(crate) bootstrap: BootstrapHandle,
    pub(crate) pool: AgentPool,
    pub(crate) controller: Option<ControllerClient>,
    pub(crate) backends: StorageBackends,
    pub(crate) authority: Arc<auth::Authority>,
    pub(crate) auth_sync: Arc<ExternalAuthSync>,
    pub(crate) router_cfg: RouterConfig,
    pub(crate) drain_timeout: Duration,
    /// Hot-reloadable cluster mTLS slot serving the `:8080` surface (`None` without cluster PKI;
    /// the listener then fails closed on non-loopback binds).
    pub(crate) tls: Option<ClusterTlsSlot>,
}

/// Run one canonical security-sync pass before serving so a healthy console does not start
/// in the fail-closed "never synced" state; on failure the tracker stays stale and every
/// authenticated request is denied until the periodic task succeeds.
async fn initial_security_sync(
    pool: &AgentPool,
    authority: &Arc<auth::Authority>,
    tracker: &Arc<gateway_kit::security::SecuritySyncTracker>,
) {
    let (pool, authority, tracker) = (pool.clone(), Arc::clone(authority), Arc::clone(tracker));
    let res = tokio::task::spawn_blocking(move || {
        gateway_kit::security::sync_authority_security_state(&tracker, &pool, &authority, |r| {
            authority.replace_quarantine_list(r)
        })
        .1
    })
    .await
    .map_err(|_| Error::ResourceExhausted("security sync worker failed".into()))
    .and_then(|r| r);
    if let Err(err) = res {
        model::log::warn(
            "gamja-console",
            "initial security sync failed; authenticated requests fail closed until it succeeds",
            &[model::log::Field::display("error", &err)],
        );
    }
}

/// Validate config, bootstrap via `GAMJA_CONTROLLER`/`GAMJA_AGENT`, build storage backends and
/// the in-process `Authority`. `after_bootstrap` runs on the blocking bootstrap worker and its
/// output is returned alongside the core.
pub(crate) async fn start_core<T, F>(
    config: &ConsoleConfig,
    on_tls_reload: Option<TlsReloadCallback>,
    after_bootstrap: F,
) -> Result<(ConsoleCore, T)>
where
    T: Send + 'static,
    F: FnOnce(&BootstrapHandle) -> Result<T> + Send + 'static,
{
    config.validate()?;
    let boot_cfg: BootstrapConfig = config.build_bootstrap_config()?;
    let mut auth_cfg = config.build_auth_config()?;
    let router_cfg = RouterConfig::from_console(config)?;
    let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
    let listener_tls = ClusterTlsReloader::new();
    let listener_cb = listener_tls.callback();
    let on_tls_reload: TlsReloadCallback = Arc::new(move |cert_pem, key_pem, ca_pem| {
        listener_cb(cert_pem, key_pem, ca_pem)?;
        match &on_tls_reload {
            Some(surface_cb) => surface_cb(cert_pem, key_pem, ca_pem),
            None => Ok(()),
        }
    });
    let (bootstrap, extra) = tokio::task::spawn_blocking(move || {
        let handle = transport::bootstrap(boot_cfg, Some(on_tls_reload))?;
        if handle.mode() == ActiveBootstrapMode::Cluster {
            handle.agent_pool().wait_ready(wait_timeout)?;
        }
        let extra = after_bootstrap(&handle)?;
        Ok::<_, Error>((handle, extra))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))??;

    let tls = listener_tls.install(&bootstrap)?;
    let pool = bootstrap.agent_pool().clone();
    let controller = bootstrap.controller().cloned();
    if bootstrap.mode() == ActiveBootstrapMode::Cluster && controller.is_none() {
        return Err(Error::backend_message(
            "cluster bootstrap missing controller client",
        ));
    }
    let backends = build_storage_backends(&pool, config)?;
    auth_cfg.network.console_redirect_enabled = true;
    let authority = auth::Authority::new(backends.tables.clone(), auth_cfg).await?;
    crate::shared::auth_gate::ensure_root_admin_role(&authority).await?;
    let auth_sync = Arc::new(ExternalAuthSync::new(
        Arc::clone(&authority),
        controller.clone(),
        config.allow_insecure_loopback,
    ));
    if controller.is_some()
        && let Err(err) = auth_sync.sync_from_backend().await
    {
        model::log::warn(
            "gamja-console",
            "initial external auth sync failed; will retry periodically",
            &[model::log::Field::display("error", &err)],
        );
    }
    initial_security_sync(&pool, &authority, &router_cfg.security_sync).await;
    let core = ConsoleCore {
        bootstrap,
        pool,
        controller,
        backends,
        authority,
        auth_sync,
        router_cfg,
        drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
        tls,
    };
    Ok((core, extra))
}

/// Log component for the canonical gateway security-sync task.
const SECURITY_SYNC_COMPONENT: &str = "gamja-console";

/// Surface-specific drain step run after the router and `Authority` have quiesced.
pub(crate) type QuiesceStep =
    Box<dyn FnOnce(Instant) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> + Send>;

/// Running console server handle shared by both binaries.
pub(crate) struct ConsoleRuntime {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    auth_sync: Option<ExternalAuthSyncHandle>,
    security_sync: Option<(watch::Sender<bool>, JoinHandle<()>)>,
    maintenance: Option<JoinHandle<()>>,
    router: Option<ConsoleHttpServer>,
    authority: Option<Arc<auth::Authority>>,
    quiesce: Vec<QuiesceStep>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl ConsoleRuntime {
    /// Start the periodic external-auth sync loop, the canonical gateway security sync, and
    /// `:9090` probes for a started router.
    ///
    /// Both binaries hold their own `Authority`, so quarantine, revocation, and authz epochs
    /// come from the shared controller-backed state through
    /// `gateway_kit::security::spawn_authority_security_sync`, exactly as every gateway does.
    #[cfg(feature = "user")]
    pub(crate) fn launch(
        core: ConsoleCore,
        config: &ConsoleConfig,
        router: ConsoleHttpServer,
        quiesce: Vec<QuiesceStep>,
    ) -> Result<Self> {
        let auth_sync = core
            .controller
            .is_some()
            .then(|| core.auth_sync.spawn_sync_loop(DEFAULT_AUTH_SYNC_INTERVAL));
        Self::launch_with_sync_handle(core, config, router, quiesce, auth_sync)
    }

    #[cfg(feature = "admin")]
    pub(crate) fn launch_with_auth_sync_gate(
        core: ConsoleCore,
        config: &ConsoleConfig,
        router: ConsoleHttpServer,
        quiesce: Vec<QuiesceStep>,
        gate: Option<crate::auth_ops::sync::AuthSyncWorkerGate>,
    ) -> Result<Self> {
        let auth_sync = core.controller.is_some().then(|| match gate {
            Some(gate) => core
                .auth_sync
                .spawn_sync_loop_with_gate(DEFAULT_AUTH_SYNC_INTERVAL, gate),
            None => core.auth_sync.spawn_sync_loop(DEFAULT_AUTH_SYNC_INTERVAL),
        });
        Self::launch_with_sync_handle(core, config, router, quiesce, auth_sync)
    }

    fn launch_with_sync_handle(
        core: ConsoleCore,
        config: &ConsoleConfig,
        router: ConsoleHttpServer,
        quiesce: Vec<QuiesceStep>,
        auth_sync: Option<ExternalAuthSyncHandle>,
    ) -> Result<Self> {
        let (security_stop, security_stopping) = watch::channel(false);
        let security_task = gateway_kit::security::spawn_authority_security_sync(
            SECURITY_SYNC_COMPONENT,
            security_stopping,
            Arc::clone(&core.router_cfg.security_sync),
            core.pool.clone(),
            Arc::clone(&core.authority),
            auth::Authority::replace_quarantine_list,
        );
        // Its own task and timing; only the stop signal is shared with the security sync.
        let maintenance = tokio::spawn(
            Arc::clone(&core.authority).run_expiry_maintenance(security_stop.subscribe()),
        );
        let ready = Arc::new(AtomicBool::new(true));
        let (metrics, metrics_addr) =
            start_gateway_metrics(config.base.metrics_bind, Arc::clone(&ready), core.pool)?;
        Ok(Self {
            http_addr: router.local_addr(),
            metrics_addr,
            drain_timeout: core.drain_timeout,
            ready,
            auth_sync,
            security_sync: Some((security_stop, security_task)),
            maintenance: Some(maintenance),
            router: Some(router),
            authority: Some(core.authority),
            quiesce,
            metrics,
            bootstrap: Some(core.bootstrap),
        })
    }

    pub(crate) fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub(crate) fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub(crate) fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub(crate) async fn shutdown(mut self) -> Result<()> {
        let deadline = Instant::now() + self.drain_timeout;
        let mut failure = None;

        self.ready.store(false, Ordering::Release);
        if let Some(metrics) = &self.metrics {
            metrics.set_ready(false);
        }
        if let Some(auth_sync) = self.auth_sync.take() {
            auth_sync.shutdown().await;
        }
        if let Some((stop, task)) = self.security_sync.take() {
            let _ = stop.send(true);
            let _ = task.await;
        }
        if let Some(mut task) = self.maintenance.take()
            && tokio::time::timeout(remaining_drain(deadline), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        if let Some(router) = self.router.take() {
            capture_error(&mut failure, router.shutdown().await);
        }
        if let Some(authority) = self.authority.take() {
            capture_error(
                &mut failure,
                authority.quiesce(remaining_drain(deadline)).await,
            );
            drop(authority);
        }
        for step in std::mem::take(&mut self.quiesce) {
            capture_error(&mut failure, step(deadline).await);
        }
        shutdown_runtime_async(self.bootstrap.take(), self.metrics.take(), &mut failure).await;
        failure.map_or(Ok(()), Err)
    }
}

/// Log the bound `:8080` / `:9090` addresses for a started console binary.
pub fn log_listening(binary: &'static str, http: SocketAddr, metrics: Option<SocketAddr>) {
    model::log::info(
        binary,
        &format!("listening on http://{http}"),
        &[model::log::Field::display("http", &http)],
    );
    if let Some(metrics) = metrics {
        model::log::info(
            binary,
            &format!("probes/metrics listening on http://{metrics}"),
            &[model::log::Field::display("metrics", &metrics)],
        );
    }
}

const RUNTIME: GatewayRuntime = GatewayRuntime::multi_thread_with_blocking(2, Some(16))
    .with_thread_keep_alive(Duration::from_secs(10));

/// Run the Console CLI with the node selected by the binary.
pub fn launch<N, F: Future<Output = Result<()>>>(
    binary: &'static str,
    usage: &'static str,
    start: impl AsyncFnOnce(ConsoleConfig) -> Result<N>,
    shutdown: impl FnOnce(N) -> F,
    addresses: fn(&N) -> (SocketAddr, Option<SocketAddr>),
) -> std::process::ExitCode {
    let spec = CliSpec::new(binary, usage).with_help_on_empty(true);
    let serve = |config| {
        let boot = async move || {
            let node = start(config).await?;
            let (http, metrics) = addresses(&node);
            log_listening(binary, http, metrics);
            Ok(node)
        };
        gateway_kit::run_async_gateway(RUNTIME, boot, shutdown)
    };
    gateway_kit::run_daemon(binary, |args| gateway_kit::run_cli(&spec, args, serve))
}

#[test]
fn console_runtime_caps_blocking_pool_and_keep_alive() {
    assert_eq!(RUNTIME.worker_threads(), 2);
    assert_eq!(RUNTIME.max_blocking_workers(), Some(16));
    assert_eq!(RUNTIME.thread_keep_alive(), Some(Duration::from_secs(10)));
}
