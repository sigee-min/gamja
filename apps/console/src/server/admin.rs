//! `gamja-console-admin` runtime: Admin Console shell, cluster snapshot/telemetry, 4-layer guarded
//! admin ops, autopilot, events/SSE, hooks, ops, shield, and every `/auth/*` IAM route.

use super::{ConsoleCore, ConsoleRuntime, QuiesceStep, start_core};
use crate::{
    admin::{
        AdminGuard, AdminOpExecuteRequest, AdminOpPreviewRequest, shield::ConsoleShieldService,
    },
    auth_ops::ConsoleAuthService,
    autopilot_proxy::AutopilotProxy,
    config::ConsoleConfig,
    console_http::{ConsoleAsset, ConsoleUi},
    ops_proxy::OpsProxyService,
    provider::{ClusterProvider, TelemetryPeerReloader},
    router::{AdminRouterParams, start_admin_router},
    shared::{hooks_client::HooksClient, resource_catalogs::ResourceCatalogs},
};
use dashboard::{Dashboard, Settings as DashboardSettings};
use gateway_kit::remaining_drain;
use model::{Error, Result};
use serde::Serialize;
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use transport::DirectPeerPool;

struct ConsoleApp {
    dashboard: Arc<Dashboard>,
    provider: Arc<ClusterProvider>,
    admin: Arc<AdminGuard>,
}

fn spawn_json_blocking<T, F>(
    worker_label: &'static str,
    task: F,
) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'static>>
where
    T: Serialize,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    Box::pin(async move {
        tokio::task::spawn_blocking(move || {
            let reply = task()?;
            serde_json::to_vec(&reply).map_err(Error::backend)
        })
        .await
        .map_err(|_| Error::ResourceExhausted(worker_label.into()))?
    })
}

impl ConsoleUi for ConsoleApp {
    fn preview_placement(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.dashboard.preview_placement(bytes)
    }

    fn command(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.dashboard.command(bytes)
    }

    fn asset(&self, path: &str) -> Option<ConsoleAsset> {
        self.dashboard.asset(path)
    }

    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        self.dashboard.snapshot()
    }

    fn cluster_snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let provider = Arc::clone(&self.provider);
        spawn_json_blocking("cluster snapshot worker failed", move || {
            provider.cluster_view()
        })
    }

    fn audit_log(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = Arc::clone(&self.admin);
        spawn_json_blocking("audit list worker failed", move || {
            admin.list_audit(after_seq, limit)
        })
    }

    fn preview_admin_op(
        &self,
        actor: String,
        session_id: String,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = Arc::clone(&self.admin);
        spawn_json_blocking("admin op preview worker failed", move || {
            let req: AdminOpPreviewRequest = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid admin op preview JSON".into()))?;
            admin.preview(&actor, &session_id, req)
        })
    }

    fn execute_admin_op(
        &self,
        actor: String,
        session_id: String,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        let admin = Arc::clone(&self.admin);
        let provider = Arc::clone(&self.provider);
        spawn_json_blocking("admin op execute worker failed", move || {
            let req: AdminOpExecuteRequest = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid admin op execute JSON".into()))?;
            let reply = admin.execute(&actor, &session_id, req)?;
            provider.invalidate_cluster_view_cache();
            Ok(reply)
        })
    }

    fn quiesce(&self, timeout: Duration) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        self.dashboard.quiesce(timeout)
    }
}

/// Post-bootstrap admin wiring: mTLS telemetry peers and the autopilot proxy.
struct AdminBootstrap {
    telemetry_peers: Option<DirectPeerPool>,
    autopilot: Arc<AutopilotProxy>,
}

fn admin_tls_reload() -> (
    transport::bootstrap::TlsReloadCallback,
    TelemetryPeerReloader,
    Arc<parking_lot::RwLock<Option<Arc<AutopilotProxy>>>>,
) {
    let reloader = TelemetryPeerReloader::new();
    let telemetry_cb = reloader.reload_callback();
    let ap_slot: Arc<parking_lot::RwLock<Option<Arc<AutopilotProxy>>>> =
        Arc::new(parking_lot::RwLock::new(None));
    let ap_cb = Arc::clone(&ap_slot);
    let on_tls_reload: transport::bootstrap::TlsReloadCallback =
        Arc::new(move |cert_pem, key_pem, ca_pem| {
            telemetry_cb(cert_pem, key_pem, ca_pem)?;
            if let Some(proxy) = ap_cb.read().as_ref() {
                proxy.reload_mtls(ca_pem, cert_pem, key_pem)?;
            }
            Ok(())
        });
    (on_tls_reload, reloader, ap_slot)
}

async fn build_console_ui(
    core: &ConsoleCore,
    provider: Arc<ClusterProvider>,
    config: &ConsoleConfig,
) -> Result<Arc<dyn ConsoleUi>> {
    let dashboard = Dashboard::new(
        Arc::clone(&provider) as _,
        DashboardSettings {
            interval: Duration::from_secs(config.interval_seconds),
            history_samples: config.history_samples,
        },
    )
    .await?;
    let admin = Arc::new(AdminGuard::new(core.pool.clone(), core.controller.clone())?);
    Ok(Arc::new(ConsoleApp {
        dashboard,
        provider,
        admin,
    }))
}

/// Running `gamja-console-admin` server handle.
pub struct ConsoleAdminNode {
    runtime: ConsoleRuntime,
}

impl ConsoleAdminNode {
    /// Bootstrap, wire the cluster provider, dashboard sampler, guarded admin ops, ops proxy,
    /// shield, and autopilot proxy, and start `:8080` HTTP + optional `:9090` probes.
    pub async fn start(config: ConsoleConfig) -> Result<Self> {
        let listener = TcpListener::bind(config.base.bind)
            .await
            .map_err(Error::backend)?;
        Self::start_with_listener(config, listener).await
    }

    /// Start on a caller-owned listening socket, without rebinding. Its local address
    /// replaces `config.base.bind`, so validation uses the actual listener address.
    /// This lets callers configure a public origin from an OS-assigned port before startup.
    pub async fn start_with_listener(config: ConsoleConfig, listener: TcpListener) -> Result<Self> {
        Box::pin(Self::start_with_listener_inner(config, listener, None)).await
    }

    /// Test-only variant that holds the first periodic external-auth sync tick on `gate`.
    #[doc(hidden)]
    pub async fn start_with_listener_and_auth_sync_gate(
        config: ConsoleConfig,
        listener: TcpListener,
        gate: crate::auth_ops::sync::AuthSyncWorkerGate,
    ) -> Result<Self> {
        Box::pin(Self::start_with_listener_inner(
            config,
            listener,
            Some(gate),
        ))
        .await
    }

    async fn start_with_listener_inner(
        mut config: ConsoleConfig,
        listener: TcpListener,
        auth_sync_gate: Option<crate::auth_ops::sync::AuthSyncWorkerGate>,
    ) -> Result<Self> {
        config.base.bind = listener.local_addr().map_err(Error::backend)?;
        let (on_tls_reload, reloader, ap_slot) = admin_tls_reload();
        let autopilot_url = config.autopilot_url.clone();
        let (core, extra) = start_core(&config, Some(on_tls_reload), move |handle| {
            let pki = handle.pki();
            let telemetry_peers = reloader.bind_from_pki(pki.as_ref())?;
            let autopilot = Arc::new(AutopilotProxy::new(autopilot_url.as_deref(), pki.as_ref())?);
            *ap_slot.write() = Some(Arc::clone(&autopilot));
            Ok(AdminBootstrap {
                telemetry_peers,
                autopilot,
            })
        })
        .await?;
        // A deployment bootstrapped without a Controller commits its static providers here.
        if core.bootstrap.mode() == transport::ActiveBootstrapMode::DirectAgent {
            core.auth_sync.register_static().await;
        }

        let mut provider = ClusterProvider::new(core.pool.clone(), core.controller.clone())
            .with_usage(Arc::clone(&core.backends.usage_provider) as _);
        if let Some(peers) = extra.telemetry_peers.clone() {
            provider = provider.with_telemetry_peers(peers);
        }
        let provider = Arc::new(provider);
        let console_ui = build_console_ui(&core, Arc::clone(&provider), &config).await?;
        let hooks = Arc::new(HooksClient::new(
            core.controller.clone(),
            config.allow_insecure_loopback,
        )?);
        let ops = Arc::new(OpsProxyService::new(
            provider,
            core.controller.clone(),
            hooks,
        ));
        let shield = Arc::new(ConsoleShieldService::new(
            Arc::clone(&core.authority),
            core.controller.clone(),
        ));
        let _ = shield.status().await;

        let router = start_admin_router(AdminRouterParams {
            id_vault_region: config.id_vault_region.clone(),
            listener,
            authority: Arc::clone(&core.authority),
            auth_ops: Arc::new(ConsoleAuthService::new(
                Arc::clone(&core.auth_sync),
                core.router_cfg.public_origin.clone(),
            )),
            console_ui: Arc::clone(&console_ui),
            autopilot: Arc::clone(&extra.autopilot),
            ops,
            catalogs: Arc::new(ResourceCatalogs::new(&core.pool)),
            shield,
            cfg: core.router_cfg.clone(),
            drain_timeout: core.drain_timeout,
            tls: core.tls.clone(),
        })?;
        let quiesce: Vec<QuiesceStep> = vec![Box::new(move |deadline| {
            Box::pin(async move { console_ui.quiesce(remaining_drain(deadline)).await })
        })];
        Ok(Self {
            runtime: ConsoleRuntime::launch_with_auth_sync_gate(
                core,
                &config,
                router,
                quiesce,
                auth_sync_gate,
            )?,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.runtime.http_addr()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.runtime.metrics_addr()
    }

    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.runtime.authority()
    }

    pub async fn shutdown(self) -> Result<()> {
        self.runtime.shutdown().await
    }
}
