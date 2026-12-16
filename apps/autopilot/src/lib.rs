//! Standalone AI Ops Autopilot MSA service (`gamja-autopilot`, `:8082` mTLS API + `:9090` probes/metrics).
#![forbid(unsafe_code)]

mod ask_confirm;
mod backend;
mod config;
mod dto;
mod read_snapshot;
mod server;
mod service;
mod subscriber;

pub use backend::ControllerBackend;
pub use config::AutopilotAppConfig;
pub use service::{AskRequest, AutopilotService, SetModeRequest};
pub use subscriber::EventSubscriberHandle;

use autopilot::PlatformTableAutopilotStore;
use gateway_kit::{CliSpec, GatewayRuntime, http::ClusterTlsReloader};
use model::{Error, Result};
use server::{AutopilotHttpServer, start_api_server, start_ops_server};
use std::{
    ffi::OsString,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{BootstrapHandle, MetricsServerHandle, bootstrap};

static REPLICA_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

const USAGE: &str = "Usage:
  gamja-autopilot serve [config.toml]
  gamja-autopilot check-config [config.toml]
  gamja-autopilot probe <http://127.0.0.1:9090/readyz|livez>

Standalone Gamja AI Ops Autopilot (:8082 mTLS API + :9090 OpenMetrics/probes).
Sole component holding GAMJA_AI_API_KEY and external LLM egress.";

const CLI_SPEC: CliSpec = CliSpec::new("gamja-autopilot", USAGE)
    .with_subcommand_usages(
        "usage: gamja-autopilot serve [config.toml]",
        "usage: gamja-autopilot check-config [config.toml]",
        "usage: gamja-autopilot probe <http://127.0.0.1:9090/readyz|livez>",
    )
    .with_help_on_empty(true);

/// Execute the `gamja-autopilot` CLI (`serve` | `check-config` | `probe`).
pub fn run(args: &[OsString]) -> Result<()> {
    gateway_kit::run_cli(&CLI_SPEC, args, serve_blocking)
}

fn serve_blocking(config: AutopilotAppConfig) -> Result<()> {
    gateway_kit::run_async_gateway(
        GatewayRuntime::multi_thread(2),
        || async move {
            let node = AutopilotNode::start(config).await?;
            model::log::info(
                "gamja-autopilot",
                &format!("listening on https://{}", node.http_addr()),
                &[model::log::Field::display("https", &node.http_addr())],
            );
            if let Some(metrics) = node.metrics_addr() {
                model::log::info(
                    "gamja-autopilot",
                    &format!("probes/metrics listening on http://{metrics}"),
                    &[model::log::Field::display("metrics", &metrics)],
                );
            }
            Ok(node)
        },
        AutopilotNode::shutdown,
    )
}

/// Running standalone `gamja-autopilot` node handle.
pub struct AutopilotNode {
    http_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    service: Arc<AutopilotService>,
    api_server: Option<AutopilotHttpServer>,
    ops_server: Option<MetricsServerHandle>,
    subscriber: Option<EventSubscriberHandle>,
    state_store: Option<Arc<PlatformTableAutopilotStore>>,
    bootstrap: Option<BootstrapHandle>,
}

impl AutopilotNode {
    /// Start `gamja-autopilot` from `config` using Zero-Touch mTLS cluster bootstrap,
    /// mandatory live `ControllerClient`, and mandatory durable `_gamja.autopilot.*` tables.
    pub async fn start(mut config: AutopilotAppConfig) -> Result<Self> {
        config.ai.apply_process_decision_ai_env().map_err(|_| {
            Error::InvalidArgument("invalid GAMJA_DECISION_AI_* configuration".into())
        })?;
        config.validate()?;
        let boot_cfg = config.build_bootstrap_config()?;
        let wait_timeout = Duration::from_secs(config.base.agent_wait_seconds);

        let tls_reloader = ClusterTlsReloader::new();
        let on_tls_reload = tls_reloader.callback();

        let handle = tokio::task::spawn_blocking(move || -> Result<BootstrapHandle> {
            let handle = bootstrap(boot_cfg, Some(on_tls_reload))?;
            handle.agent_pool().wait_ready(wait_timeout)?;
            Ok(handle)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("bootstrap worker failed".into()))??;

        let controller = handle.controller().cloned().ok_or_else(|| {
            Error::backend_message("cluster bootstrap missing live controller client")
        })?;
        let tls_slot = tls_reloader.install(&handle)?.ok_or_else(|| {
            Error::backend_message("cluster bootstrap missing mTLS PKI material for :8082 listener")
        })?;

        let platform_tables = handle.agent_pool().platform_tables();
        let drain_timeout = Duration::from_secs(config.base.drain_timeout_seconds);
        let poll_interval = Duration::from_millis(config.event_poll_interval_ms);
        let seq = REPLICA_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let holder_id = format!(
            "{}-pid{}-{seq}",
            config.effective_node_id(),
            std::process::id()
        );
        let ttl_ms = config.replica_lease_ttl_ms;

        let bootstrap_mode = config.ai.tier2_approval_mode;
        let state_store = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok(Arc::new(
                PlatformTableAutopilotStore::open(platform_tables, holder_id, ttl_ms)?
                    .with_bootstrap_mode(bootstrap_mode),
            ))
        })
        .await
        .map_err(|_| Error::ResourceExhausted("autopilot store init failed".into()))??;

        let role = subscriber::wait_for_policy(
            &state_store,
            poll_interval,
            Arc::new(model::time::SystemClock),
        )
        .await?;

        let backend = Arc::new(ControllerBackend::new(controller.clone()));
        let ai_cfg = config.ai;
        let store_for_svc = Arc::clone(&state_store);
        let service = tokio::task::spawn_blocking(move || {
            AutopilotService::new(ai_cfg, backend, store_for_svc).map(Arc::new)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("autopilot service init failed".into()))??;

        // A standby serves committed reads only. The subscriber opens the write
        // gate under the engine lock after acquiring and restoring both rows.
        if matches!(role, autopilot::LeaseAcquireOutcome::Standby { .. }) {
            service.engine_lock().await.suspend_writes();
        }
        let api_server = start_api_server(
            config.base.bind,
            Arc::clone(&service),
            tls_slot,
            drain_timeout,
        )
        .await?;
        let http_addr = api_server.local_addr();

        let (ops_server, metrics_addr) = if let Some(bind) = config.base.metrics_bind {
            let srv = start_ops_server(bind, Arc::clone(service.metrics()))?;
            let addr = srv.address();
            (Some(srv), Some(addr))
        } else {
            (None, None)
        };

        let subscriber = EventSubscriberHandle::start(
            controller,
            Arc::clone(&service),
            poll_interval,
            Arc::clone(&state_store),
        )
        .await;
        service.metrics().set_ready(true);

        Ok(Self {
            http_addr,
            metrics_addr,
            service,
            api_server: Some(api_server),
            ops_server,
            subscriber: Some(subscriber),
            state_store: Some(state_store),
            bootstrap: Some(handle),
        })
    }

    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.metrics_addr
    }

    pub fn service(&self) -> &Arc<AutopilotService> {
        &self.service
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.service.metrics().set_ready(false);
        if let Some(sub) = self.subscriber.take() {
            sub.shutdown().await;
        }
        if let Some(store) = self.state_store.take() {
            let _ = tokio::task::spawn_blocking(move || store.release_lease()).await;
        }
        let mut first_err: Option<Error> = None;
        if let Some(api) = self.api_server.take()
            && let Err(e) = api.shutdown().await
        {
            first_err = Some(e);
        }
        gateway_kit::shutdown_runtime_async(
            self.bootstrap.take(),
            self.ops_server.take(),
            &mut first_err,
        )
        .await;
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}
