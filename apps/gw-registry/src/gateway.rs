//! Live stateless `gamja-gw-registry` runtime: `:5000` OCI Distribution + AWS ECR JSON 1.1
//! HTTP + `:9090` probes.

use crate::{config::RegistryGatewayConfig, identity::IdentityAuthorizer};
use contracts::ObjectService;
use gateway_kit::{
    GatewayDrainSpec, bootstrap_gateway_mtls_async, capture_error, drain_async_gateway,
    open_readonly_gateway_authority, remaining_drain,
};
use model::Result;
use std::{
    net::SocketAddr,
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

const COMPONENT: &str = "gamja-gw-registry";

/// Running stateless `gamja-gw-registry` server handle.
pub struct RegistryGatewayNode {
    registry_addr: SocketAddr,
    plane: Arc<gateway_kit::PlaneIsolation>,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    task: Option<JoinHandle<Result<()>>>,
    sync_task: Option<JoinHandle<()>>,
    gateway: Option<registry::Gateway>,
    authority: Option<Arc<auth::Authority>>,
    metrics: Option<MetricsServerHandle>,
    bootstrap: Option<BootstrapHandle>,
}

impl RegistryGatewayNode {
    /// Bootstrap via `GAMJA_CONTROLLER` or `GAMJA_AGENT`, wire `ObjectClient(protocol:registry)`,
    /// `_gamja.registry.*` / `_gamja.auth.*` platform tables, and start `:5000` + `:9090`.
    pub async fn start(config: RegistryGatewayConfig) -> Result<Self> {
        Self::start_with_authorizer(config, None).await
    }

    /// Start with an optional custom [`registry::Authorizer`] (useful for integration tests).
    pub async fn start_with_authorizer(
        config: RegistryGatewayConfig,
        custom_authorizer: Option<Arc<dyn registry::Authorizer>>,
    ) -> Result<Self> {
        config.validate()?;

        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);
        let (bootstrap_handle, tls) = bootstrap_gateway_mtls_async(boot_cfg, wait_timeout).await?;

        let pool = bootstrap_handle.agent_pool().clone();
        let objects: Arc<dyn ObjectService> =
            Arc::new(pool.pooled_objects(None, Some("protocol:registry"))?);
        let tables = pool.platform_tables();
        let mut auth_cfg = config.build_auth_config()?;
        auth_cfg.authz.bootstrap_file = config.authz.bootstrap_file.clone();
        auth_cfg.authz.security_max_staleness_secs = config.authz.security_max_staleness_secs;
        let (probes, start_authority) = open_readonly_gateway_authority(
            &pool,
            config.base.metrics_bind,
            config.authz.security_max_staleness_secs,
            auth_cfg,
        )?;
        let (authority, sync_tracker) = start_authority.await?;
        let identity = Arc::new(IdentityAuthorizer::new(
            authority.clone(),
            &config,
            Arc::clone(&sync_tracker),
            gateway_kit::http::IdVaultStsClient::new(&config.id_vault_url, tls.clone())?,
        )?);
        let ecr_hook: Arc<dyn registry::ecr::EcrHook> = identity.ecr_hook();
        let authorizer: Arc<dyn registry::Authorizer> = custom_authorizer.unwrap_or(identity);

        let mut reg_cfg = config.build_registry_config();
        let plane = gateway_kit::PlaneIsolation::new(
            config
                .base
                .effective_plane_isolation(config.limits.stream.max_active_requests),
        )?;
        reg_cfg.plane = Some(Arc::new(gateway_kit::streaming::Adapter(plane.clone())));
        reg_cfg.ecr_hook = Some(ecr_hook);
        let persistent_state = registry::PersistentState::new(objects, tables);
        let gateway =
            registry::Gateway::with_persistent_state(persistent_state, reg_cfg, authorizer)?;

        let listener = TcpListener::bind(config.base.bind).await?;
        let registry_addr = listener.local_addr()?;

        let (stop, mut stopping) = watch::channel(false);
        let (exited_tx, exited) = oneshot::channel();
        let sync_task = gateway_kit::security::spawn_authority_security_sync(
            COMPONENT,
            stop.subscribe(),
            sync_tracker,
            pool.clone(),
            Arc::clone(&authority),
            auth::Authority::replace_quarantine_list,
        );
        let gw_clone = gateway.clone();
        let task = tokio::spawn(async move {
            let res = gw_clone
                .serve(listener, tls, async move {
                    if !*stopping.borrow() {
                        let _ = stopping.changed().await;
                    }
                })
                .await;
            let _ = exited_tx.send(());
            res
        });

        let metrics_plane = plane.clone();
        let (ready, metrics, metrics_addr) =
            probes.into_handles(Some(Arc::new(move || metrics_plane.render_openmetrics())));
        ready.store(true, Ordering::Release);

        Ok(Self {
            registry_addr,
            plane,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
            ready,
            stop,
            exited: Some(exited),
            task: Some(task),
            sync_task: Some(sync_task),
            gateway: Some(gateway),
            authority: Some(authority),
            metrics,
            bootstrap: Some(bootstrap_handle),
        })
    }

    pub fn registry_addr(&self) -> SocketAddr {
        self.registry_addr
    }

    pub fn plane(&self) -> &Arc<gateway_kit::PlaneIsolation> {
        &self.plane
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn gateway(&self) -> Option<&registry::Gateway> {
        self.gateway.as_ref()
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.authority.as_ref()
    }

    pub fn sync_quarantine_now(&self) -> Result<()> {
        let (Some(boot), Some(auth)) = (&self.bootstrap, &self.authority) else {
            return Ok(());
        };
        gateway_kit::security::sync_security_state(
            boot.agent_pool(),
            |records| auth.replace_quarantine_list(records),
            || Ok(()),
            || Ok(()),
        )
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        gateway_kit::listener_exit_future(
            self.exited.take(),
            "registry listener stopped unexpectedly",
        )
    }

    /// Graceful SIGTERM shutdown: fail `/readyz`, stop listener, quiesce Registry & Authority.
    pub async fn shutdown(mut self) -> Result<()> {
        let gw = self.gateway.take();
        let auth = self.authority.take();
        let plane = self.plane;
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.sync_task.take(),
                listener_task: self.task.take(),
                listener_label: "registry listener",
                bootstrap: self.bootstrap.take(),
            },
            |deadline| async move {
                let _ = tokio::time::timeout(remaining_drain(deadline), plane.drain()).await;
                let mut err = None;
                if let Some(gw) = gw {
                    capture_error(&mut err, gw.quiesce(remaining_drain(deadline)).await);
                    drop(gw);
                }
                if let Some(auth) = auth {
                    capture_error(&mut err, auth.quiesce(remaining_drain(deadline)).await);
                    drop(auth);
                }
                err.map_or(Ok(()), Err)
            },
        )
        .await
    }
}
