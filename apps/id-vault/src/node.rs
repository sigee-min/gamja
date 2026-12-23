//! `gamja-id` live daemon: cluster mTLS HTTP/2 `:8084` listener, `:9090` probes, and
//! arbitrary-order `Bootstrapping -> Sealed -> Ready` cold-boot reconciler.
//!
//! The `:8084` socket is bound at start but accepts connections only once bootstrap has
//! enrolled the cluster leaf (the mTLS slot exists); `/livez` and `/readyz` stay reachable on the
//! `:9090` probe server during the whole `Bootstrapping` phase.

use crate::config::IdVaultAppConfig;
use bytes::{Buf, Bytes};
use contracts::{agent::NodeState, table::TablePort};
use gateway_kit::{
    DEFAULT_SECURITY_SYNC_INTERVAL, GatewayDrainSpec, drain_async_gateway,
    http::{ClusterTlsReloader, ClusterTlsSlot, HttpServerConfig, serve_api_http},
    listener_exit_future,
    security::{open_gateway_authority, sync_authority_security_state},
};
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Body;
use id_vault::{
    IdVaultConfig, IdVaultService,
    crypto::{ShamirUnsealProvider, StaticAutoUnseal, UnsealProvider},
    http::{handle_http_body, listener_peer_roles, serve_peer_rpc_unavailable},
    tables::{VaultStore, ensure_vault_tables},
};
use model::Result;
use parking_lot::{Mutex, RwLock};
use std::{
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
use transport::{
    BootstrapConfig, BootstrapHandle, MetricsServerHandle, MetricsSnapshot, start_metrics_server,
};
use zeroize::Zeroizing;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodePhase {
    Bootstrapping = 0,
    Sealed = 1,
    Ready = 2,
}

impl NodePhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bootstrapping => "Bootstrapping",
            Self::Sealed => "Sealed",
            Self::Ready => "Ready",
        }
    }
}

struct RuntimeSlot {
    service: RwLock<Option<Arc<IdVaultService>>>,
    bootstrap: Mutex<Option<BootstrapHandle>>,
}

impl RuntimeSlot {
    fn new() -> Self {
        Self {
            service: RwLock::new(None),
            bootstrap: Mutex::new(None),
        }
    }

    fn probe_state(&self, accepting: &AtomicBool) -> (NodePhase, bool) {
        let service = self.service.read();
        let Some(svc) = service.as_ref() else {
            return (NodePhase::Bootstrapping, false);
        };
        let state = svc.readiness();
        let phase = if state.sealed {
            NodePhase::Sealed
        } else {
            NodePhase::Ready
        };
        (phase, accepting.load(Ordering::Acquire) && state.ready)
    }
}

pub struct IdVaultNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    drain_timeout: Duration,
    ready: Arc<AtomicBool>,
    slot: Arc<RuntimeSlot>,
    stop: watch::Sender<bool>,
    exited: Option<oneshot::Receiver<()>>,
    listener_task: Option<JoinHandle<Result<()>>>,
    converge_task: Option<JoinHandle<()>>,
    metrics: Option<MetricsServerHandle>,
}

impl IdVaultNode {
    pub async fn start(config: IdVaultAppConfig) -> Result<Self> {
        config.validate()?;
        let unseal = build_unseal_provider(&config)?;
        let svc_cfg = IdVaultConfig {
            issuer: config.issuer.clone(),
            region: config.region.clone(),
            admin_token: config.admin_token.clone().map(Zeroizing::new),
            allow_loopback_webhooks: config.allow_loopback_webhooks,
            ..IdVaultConfig::default()
        };

        let ready = Arc::new(AtomicBool::new(true));
        let slot = Arc::new(RuntimeSlot::new());
        let (stop, stop_rx) = watch::channel(false);

        let metrics = if let Some(mbind) = config.base.metrics_bind {
            let r_gate = Arc::clone(&ready);
            let m_slot = Arc::clone(&slot);
            Some(start_metrics_server(
                mbind,
                Arc::new(move || {
                    let (_, is_ready) = m_slot.probe_state(&r_gate);
                    MetricsSnapshot {
                        ready: is_ready,
                        fenced: false,
                        node_state: if is_ready {
                            NodeState::Active
                        } else {
                            NodeState::Draining
                        },
                        telemetry: None,
                        rpc: None,
                        table: None,
                    }
                }),
            )?)
        } else {
            None
        };
        let metrics_addr = metrics.as_ref().map(MetricsServerHandle::address);

        let listener = TcpListener::bind(config.base.bind).await?;
        let http_addr = listener.local_addr()?;

        let (exited_tx, exited_rx) = oneshot::channel();
        let l_slot = Arc::clone(&slot);
        let l_ready = Arc::clone(&ready);
        let l_stop = stop_rx.clone();
        let max_conns = config.max_connections.max(1);
        let drain_timeout = Duration::from_secs(config.base.drain_timeout_seconds);
        let (tls_tx, tls_rx) = oneshot::channel();
        let listener_task = tokio::spawn(async move {
            let res = serve_http(
                listener,
                tls_rx,
                l_slot,
                l_ready,
                max_conns,
                drain_timeout,
                l_stop,
            )
            .await;
            let _ = exited_tx.send(());
            res
        });

        let boot_cfg = config.build_bootstrap_config()?;
        let app_cfg = Arc::new(config.clone());
        let c_slot = Arc::clone(&slot);
        let mut c_stop = stop_rx;
        let converge_task = Some(tokio::spawn(async move {
            converge_cluster_loop(
                c_slot,
                boot_cfg,
                tls_tx,
                unseal,
                svc_cfg,
                app_cfg,
                &mut c_stop,
            )
            .await;
        }));

        Ok(Self {
            http_addr,
            metrics_addr,
            drain_timeout: Duration::from_secs(config.base.drain_timeout_seconds),
            ready,
            slot,
            stop,
            exited: Some(exited_rx),
            listener_task: Some(listener_task),
            converge_task,
            metrics,
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn phase(&self) -> NodePhase {
        self.slot.probe_state(&self.ready).0
    }

    pub(crate) fn exit_future(
        &mut self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>> {
        listener_exit_future(
            self.exited.take(),
            "gamja-id HTTP listener stopped unexpectedly",
        )
    }

    pub async fn shutdown(mut self) -> Result<()> {
        let boot = self.slot.bootstrap.lock().take();
        drain_async_gateway(
            GatewayDrainSpec {
                drain_timeout: self.drain_timeout,
                ready: self.ready,
                metrics: self.metrics.take(),
                stop: self.stop,
                sync_task: self.converge_task.take(),
                listener_task: self.listener_task.take(),
                listener_label: "gamja-id HTTP listener",
                bootstrap: boot,
            },
            |_deadline| async move { Ok(()) },
        )
        .await
    }
}

fn build_unseal_provider(cfg: &IdVaultAppConfig) -> Result<Arc<dyn UnsealProvider>> {
    if let Some(raw) = cfg.load_auto_unseal_key()? {
        return Ok(Arc::new(StaticAutoUnseal::parse(&raw)?));
    }
    Ok(Arc::new(ShamirUnsealProvider::new(
        cfg.shamir_threshold,
        cfg.shamir_shares,
    )?))
}

async fn activate_cluster_vault(
    slot: &RuntimeSlot,
    pool: &transport::AgentPool,
    unseal: Arc<dyn UnsealProvider>,
    svc_cfg: IdVaultConfig,
    app_cfg: &IdVaultAppConfig,
) -> Result<(
    Arc<auth::Authority>,
    Arc<gateway_kit::security::SecuritySyncTracker>,
)> {
    // `_gamja.{idp,vault}.*` are ensured through the agent like every other platform table: the
    // agent is the single `TableId` allocator for platform-managed tables.
    let client = Arc::new(pool.pooled_platform_table());
    let ensure_client = Arc::clone(&client);
    let ids = tokio::task::spawn_blocking(move || {
        let ids = ensure_vault_tables(ensure_client.as_ref(), ensure_client.as_ref())?;
        auth::scim::ensure_scim_lookup_index_ready(ensure_client.as_ref(), ids.idp_directory)?;
        Ok::<_, model::Error>(ids)
    })
    .await
    .map_err(|_| model::Error::ResourceExhausted("id-vault table ensure task failed".into()))??;

    // gamja-id owns the public `/auth/*` front door: its origin is the public origin.
    let auth_cfg = app_cfg.build_auth_config()?;
    let max_staleness = auth_cfg.authz.security_max_staleness_secs;
    let (authority, tracker) = open_gateway_authority(pool, max_staleness, |tables| async move {
        auth::Authority::new(tables, auth_cfg).await
    })
    .await?;

    let auth_boot = Arc::clone(&authority);
    let issuer_boot = svc_cfg.issuer.clone();
    tokio::task::spawn_blocking(move || auth_boot.activate_local_idp_issuer(&issuer_boot))
        .await
        .map_err(|_| {
            model::Error::ResourceExhausted("id-vault local issuer activation task failed".into())
        })??;

    let tp: Arc<dyn TablePort> = client;
    let vstore = VaultStore::new(tp, ids);
    let svc = IdVaultService::new_with_sync_tracker(
        vstore,
        Arc::clone(&authority),
        unseal,
        svc_cfg,
        None,
        Some(Arc::clone(&tracker)),
    )
    .with_stack_pool(pool.clone());
    let svc_boot = Arc::clone(&svc);
    tokio::task::spawn_blocking(move || svc_boot.bootstrap_auto_unseal())
        .await
        .map_err(|_| model::Error::ResourceExhausted("id-vault unseal task failed".into()))??;
    *slot.service.write() = Some(svc);
    Ok((authority, tracker))
}

async fn converge_cluster_loop(
    slot: Arc<RuntimeSlot>,
    boot_cfg: BootstrapConfig,
    tls_tx: oneshot::Sender<Option<ClusterTlsSlot>>,
    unseal: Arc<dyn UnsealProvider>,
    svc_cfg: IdVaultConfig,
    app_cfg: Arc<IdVaultAppConfig>,
    stop: &mut watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_millis(50);
    let max_backoff = Duration::from_secs(2);

    // Phase 1: Converge bootstrap (Controller + AgentPool) and publish the `:8084` mTLS slot.
    let reloader = ClusterTlsReloader::new();
    let (handle, tls) = loop {
        if *stop.borrow() {
            return;
        }
        let cfg_clone = boot_cfg.clone();
        let on_reload = reloader.callback();
        let attempt =
            tokio::task::spawn_blocking(move || transport::bootstrap(cfg_clone, Some(on_reload)))
                .await
                .map_err(|_| model::Error::ResourceExhausted("bootstrap worker failed".into()))
                .and_then(|r| r)
                .and_then(|h| reloader.install(&h).map(|tls| (h, tls)));
        match attempt {
            Ok(ready) => break ready,
            Err(err) => log_converge_retry("cluster bootstrap", &err, backoff),
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(max_backoff);
    };

    let pool = handle.agent_pool().clone();
    *slot.bootstrap.lock() = Some(handle);
    let _ = tls_tx.send(tls);

    // Phase 2: Wait for AgentPool + EnsurePlatformTables (`_gamja.{idp,vault,auth}.*`) with backoff
    backoff = Duration::from_millis(50);
    let (authority, tracker) = loop {
        if *stop.borrow() {
            return;
        }
        let p_clone = pool.clone();
        let waited =
            tokio::task::spawn_blocking(move || p_clone.wait_ready(Duration::from_millis(250)))
                .await
                .map_err(|_| model::Error::ResourceExhausted("agent wait worker failed".into()))
                .and_then(|r| r);
        match waited {
            Ok(_) => {
                match activate_cluster_vault(
                    &slot,
                    &pool,
                    Arc::clone(&unseal),
                    svc_cfg.clone(),
                    &app_cfg,
                )
                .await
                {
                    Ok(activated) => break activated,
                    Err(err) => log_converge_retry("vault activation", &err, backoff),
                }
            }
            Err(err) => log_converge_retry("agent pool wait", &err, backoff),
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => return,
        }
        backoff = (backoff * 2).min(max_backoff);
    };

    // Expiry maintenance runs beside the security sync with its own timing. Dropping the set, as
    // when the drain deadline aborts this task, aborts it.
    let mut maintenance = tokio::task::JoinSet::new();
    maintenance.spawn(Arc::clone(&authority).run_expiry_maintenance(stop.clone()));

    // Phase 3: Periodic unified quarantine + revocation-epoch + authz-epoch sync.
    // First sync is immediate; later ticks use deadline-bounded jitter (never exceeding the
    // nominal interval) so security-state freshness is preserved while peers desynchronize.
    let mut schedule = model::JitterSchedule::new_default(DEFAULT_SECURITY_SYNC_INTERVAL);
    let mut wait = Duration::ZERO;
    let mut sync_warn_limiter = PeriodicSyncWarnLimiter::new(SECURITY_SYNC_WARN_INTERVAL);
    loop {
        tokio::select! {
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep(wait) => {
                wait = schedule.next_bounded_interval();
                let p = pool.clone();
                let a = Arc::clone(&authority);
                let t = Arc::clone(&tracker);
                let outcome = tokio::task::spawn_blocking(move || {
                    sync_authority_security_state(&t, &p, &a, |records| {
                        a.replace_quarantine_list(records)
                    })
                })
                .await;
                sync_warn_limiter.observe(tokio::time::Instant::now(), outcome);
            }
        }
    }
    let _ = maintenance.join_next().await;
}

const SECURITY_SYNC_WARN_INTERVAL: Duration = Duration::from_secs(30);

struct PeriodicSyncWarnLimiter {
    min_interval: Duration,
    last_warned: Option<tokio::time::Instant>,
    suppressed: u64,
}

impl PeriodicSyncWarnLimiter {
    const fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_warned: None,
            suppressed: 0,
        }
    }

    fn observe(
        &mut self,
        now: tokio::time::Instant,
        outcome: std::result::Result<
            (gateway_kit::security::SecuritySyncStatus, Result<()>),
            tokio::task::JoinError,
        >,
    ) {
        let (quarantine, revocation, authz_epoch, category) = match outcome {
            Ok((status, Ok(()))) if status.all_ok() => {
                self.last_warned = None;
                self.suppressed = 0;
                return;
            }
            Ok((status, res)) => (
                component_status(status.quarantine_ok),
                component_status(status.revocation_ok),
                component_status(status.authz_epoch_ok),
                res.err().map_or("partial_failure", |err| err.kind().code()),
            ),
            Err(_) => ("unknown", "unknown", "unknown", "worker_failed"),
        };

        if let Some(last) = self.last_warned
            && now.saturating_duration_since(last) < self.min_interval
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return;
        }

        let suppressed = self.suppressed;
        self.last_warned = Some(now);
        self.suppressed = 0;
        model::log::warn(
            "gamja-id",
            "periodic security sync failed; freshness not advanced",
            &[
                model::log::Field::display("quarantine", &quarantine),
                model::log::Field::display("revocation", &revocation),
                model::log::Field::display("authz_epoch", &authz_epoch),
                model::log::Field::display("category", &category),
                model::log::Field::display("suppressed", &suppressed),
            ],
        );
    }
}

const fn component_status(ok: bool) -> &'static str {
    if ok { "ok" } else { "failed" }
}

/// Structured warning for one failed cold-boot converge attempt (retried after `backoff`), so a
/// `gamja-id` stuck in `Bootstrapping` names its cause instead of failing `/readyz` silently.
fn log_converge_retry(stage: &str, err: &model::Error, backoff: Duration) {
    model::log::warn(
        "gamja-id",
        "cold-boot converge attempt failed; retrying",
        &[
            model::log::Field::display("stage", &stage),
            model::log::Field::display("error", err),
            model::log::Field::debug("backoff", &backoff),
        ],
    );
}

async fn serve_http(
    listener: TcpListener,
    tls_rx: oneshot::Receiver<Option<ClusterTlsSlot>>,
    slot: Arc<RuntimeSlot>,
    ready_gate: Arc<AtomicBool>,
    max_conns: usize,
    drain_timeout: Duration,
    mut stop: watch::Receiver<bool>,
) -> Result<()> {
    let tls = tokio::select! {
        tls = tls_rx => match tls {
            Ok(tls) => tls,
            // Converge loop stopped before bootstrap completed: nothing to serve.
            Err(_) => return Ok(()),
        },
        _ = stop.wait_for(|s| *s) => return Ok(()),
    };
    serve_api_http(
        listener,
        tls,
        HttpServerConfig::api(max_conns, Duration::from_secs(15), drain_timeout)
            .with_allowed_roles(listener_peer_roles()),
        stop,
        move |req, peer| {
            let slot = Arc::clone(&slot);
            let gate = Arc::clone(&ready_gate);
            let remote_ip = peer.map(|addr| addr.ip());
            async move { route_node_request(slot, gate, req, remote_ip).await }
        },
    )
    .await
}

async fn route_node_request<B>(
    slot: Arc<RuntimeSlot>,
    ready_gate: Arc<AtomicBool>,
    req: Request<B>,
    remote_ip: Option<std::net::IpAddr>,
) -> Response<Full<Bytes>>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let Some(remote_ip) = remote_ip else {
        return json_status(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error":"missing peer address"}),
        );
    };
    let path = req.uri().path();
    let (phase, is_ready) = slot.probe_state(&ready_gate);
    if req.method() == http::Method::GET && path == "/livez" {
        return json_status(
            StatusCode::OK,
            serde_json::json!({ "status": "live", "phase": phase.as_str() }),
        );
    }
    if req.method() == http::Method::GET && path == "/readyz" {
        let code = if is_ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return json_status(
            code,
            serde_json::json!({ "ready": is_ready, "phase": phase.as_str() }),
        );
    }
    let principal = gateway_kit::http::verified_peer(req.extensions()).cloned();
    let svc = slot.service.read().clone();
    match svc {
        Some(s) => handle_http_body(s, req, Some(remote_ip), principal.as_ref()).await,
        // mTLS is accepted before the service is installed: peer RPC callers get the typed
        // retriable envelope, front-door callers the bootstrap status.
        None => serve_peer_rpc_unavailable(req.method(), path, principal.as_ref()).unwrap_or_else(
            || {
                json_status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    serde_json::json!({ "error": "id-vault is bootstrapping", "phase": phase.as_str() }),
                )
            },
        ),
    }
}

fn json_status(code: StatusCode, payload: serde_json::Value) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}
