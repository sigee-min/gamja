#![forbid(unsafe_code)]
//! `gamja-controller`: embedded 3-node quorum HA authority, ECDSA P-256 CA,
//! one-time `GAMJA_JOIN_TOKEN` enrollment, dynamic agent discovery, and BLAKE3 immutable audit log.
//!
//! Data-plane I/O never queries `gamja-controller`, preserving the `control_outage` failure boundary.

mod admin_proxy;
pub mod api;
mod api_pki;
pub mod audit;
mod ca;
pub mod config;
pub mod consensus;
pub mod election_timing;
pub mod enroll_k8s;
pub mod failover;
pub mod liveness;
mod metrics;
mod ops_api;
mod ops_telemetry;
pub mod planes;
pub mod store;
pub mod svc;
mod table_api;
mod table_split;
#[cfg(feature = "test-support")]
pub use table_split::test_support as split_test_support;
mod tree;

pub use planes::{
    DurableControlPlane, EphemeralControlPlane, EphemeralRuntime, PeerHealth, PeerHealthTable,
    PeerProbeEpoch, SelfReplicaView,
};

use config::{ControllerConfig, ensure_single_node_pki, init_cluster, validate_ensemble};
use consensus::{ConsensusEngine, ConsensusRole};
use contracts::{
    controller::{JoinTokenSpec, PeerRole},
    validation::MAX_PEM_BYTES,
};
use failover::FailoverReconciler;
use gateway_kit::SupervisedWorker;
use model::{Error, Result};
use std::{ffi::OsString, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use store::ControllerStore;
use transport::{
    ControllerClient, MetricsServerHandle, MultiplexServices, PreboundListener, ServerConfig,
    ServerHandle, control, start_controller_tls, start_metrics_server,
};

/// Running `gamja-controller` node handle (`:7443` mTLS + optional `:9090` probes/metrics + consensus).
pub struct ControllerNode {
    config: ControllerConfig,
    store: Arc<ControllerStore>,
    ephemeral: Arc<EphemeralRuntime>,
    consensus: Arc<ConsensusEngine>,
    failover: Option<FailoverReconciler>,
    ddl_worker: Option<SupervisedWorker>,
    hooks_worker: Option<SupervisedWorker>,
    server: Option<ServerHandle>,
    metrics: Option<MetricsServerHandle>,
}

impl ControllerNode {
    /// Start a live `gamja-controller` node (`r=1` or `r=3/5/7`) with `:7443` mTLS listener,
    /// `/v1/repl/quorum/*` replication, `/v1/ctrl/*` API, and optional `:9090` probes/metrics.
    pub fn start(config: ControllerConfig) -> Result<Self> {
        Self::start_with_listener(config, None)
    }

    pub fn start_with_listener(
        mut config: ControllerConfig,
        prebound_listener: Option<PreboundListener>,
    ) -> Result<Self> {
        config.validate()?;
        if let Some(listener) = prebound_listener.as_ref() {
            let bound = listener.addr();
            let ip_matches = bound.ip() == config.bind.ip();
            let port_matches = config.bind.port() == 0 || bound.port() == config.bind.port();
            if !ip_matches || !port_matches {
                return Err(Error::InvalidArgument(
                    format!(
                        "prebound listener address {bound} does not match controller config.bind {}",
                        config.bind
                    )
                    .into(),
                ));
            }
            config.bind = bound;
        }
        let _ = ensure_single_node_pki(&config)?;
        let pki_dir = config.pki_dir();
        let ca_pem = control::read_file(&pki_dir.join("ca.crt"), MAX_PEM_BYTES)?.to_vec();
        let cert_pem = control::read_file(&pki_dir.join("tls.crt"), MAX_PEM_BYTES)?.to_vec();
        let key_pem = control::read_file(&pki_dir.join("tls.key"), MAX_PEM_BYTES)?;

        let store = Arc::new(ControllerStore::open_with_capacity(
            &config.state_dir,
            config.group_id,
            config.replica_id,
            config.state_capacity_bytes,
        )?);
        store.set_allow_loopback_hooks(config.allow_loopback_hooks);
        let leader_grace_ms = config.heartbeat_interval_ms.saturating_mul(2);
        let ephemeral = Arc::new(EphemeralRuntime::new(
            leader_grace_ms,
            &config.peers,
            &store,
        )?);
        let ephemeral_port: Arc<dyn EphemeralControlPlane> = ephemeral.clone();
        let consensus = ConsensusEngine::with_ephemeral(
            config.clone(),
            store.clone(),
            ephemeral_port,
            ca_pem.clone(),
            cert_pem.clone(),
            key_pem.clone(),
        )?;

        let mut server_cfg = ServerConfig::mtls(config.bind);
        server_cfg.prebound_listener = prebound_listener;
        server_cfg.max_connections = 128;
        server_cfg.max_workers = consensus::CONTROLLER_API_BLOCKING_WORKERS;
        server_cfg.request_timeout = Duration::from_secs(20);

        let services = MultiplexServices::default()
            .with_quorum(consensus.clone())
            .with_controller_api(api::build_handler(consensus.clone()));
        let server = start_controller_tls(server_cfg, services, &cert_pem, &key_pem, &ca_pem)?;

        let metrics = if let Some(metrics_bind) = config.metrics_bind {
            let handle = start_metrics_server(
                metrics_bind,
                Arc::new(metrics::ControllerMetrics {
                    consensus: consensus.clone(),
                    rpc: server.rpc_metrics(),
                }),
            )?;
            handle.set_ready(true);
            Some(handle)
        } else {
            None
        };

        consensus.start_background()?;
        let failover = config
            .background_failover_reconciler_enabled()
            .then(|| FailoverReconciler::start(consensus.clone()))
            .transpose()?;
        let ddl_worker = Some(table_api::publication::start(consensus.clone())?);
        let hooks_worker = Some(svc::hooks::start_outbox_dispatcher(
            consensus.clone(),
            server.runtime_handle().clone(),
        )?);

        Ok(Self {
            config,
            store,
            ephemeral,
            consensus,
            failover,
            ddl_worker,
            hooks_worker,
            server: Some(server),
            metrics,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.server
            .as_ref()
            .map_or(self.config.bind, ServerHandle::address)
    }

    pub fn advertise_addr(&self) -> &str {
        &self.config.advertise_addr
    }
    pub fn metrics_address(&self) -> Option<SocketAddr> {
        self.metrics.as_ref().map(MetricsServerHandle::address)
    }
    pub fn role(&self) -> ConsensusRole {
        self.consensus.role()
    }
    pub fn is_leader(&self) -> bool {
        self.consensus.is_leader()
    }
    pub fn has_active_quorum(&self) -> bool {
        self.consensus.has_active_quorum()
    }
    pub fn store(&self) -> &Arc<ControllerStore> {
        &self.store
    }
    pub fn consensus(&self) -> &Arc<ConsensusEngine> {
        &self.consensus
    }

    pub fn reconcile_table_splits(&self) -> std::result::Result<usize, consensus::ProposeError> {
        table_split::reconcile_all_table_splits(&self.consensus)
    }

    pub fn has_background_failover_reconciler(&self) -> bool {
        self.failover.is_some()
    }

    /// Explicit [`DurableControlPlane`] facade for Raft-replicated state and proposals.
    pub fn durable(&self) -> &dyn DurableControlPlane {
        self.consensus.as_ref()
    }

    /// Explicit [`EphemeralControlPlane`] facade for volatile heartbeats, peer health, and telemetry.
    pub fn ephemeral(&self) -> &dyn EphemeralControlPlane {
        self.ephemeral.as_ref()
    }

    pub fn is_finished(&self) -> bool {
        self.server.as_ref().is_none_or(ServerHandle::is_finished)
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> Result<()> {
        let mut stop_all = || -> Result<()> {
            if let Some(failover) = self.failover.take() {
                failover.shutdown();
            }
            if let Some(worker) = self.ddl_worker.take() {
                let _ = worker.shutdown();
            }
            if let Some(hooks_worker) = self.hooks_worker.take() {
                let _ = hooks_worker.shutdown();
            }
            self.consensus.shutdown();
            if let Some(metrics) = self.metrics.take() {
                let _ = metrics.shutdown();
            }
            if let Some(server) = self.server.take() {
                server.shutdown()?;
            }
            Ok(())
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(stop_all)
            }
            _ => stop_all(),
        }
    }
}

impl Drop for ControllerNode {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [op, inventory] if op == "plan" => {
            println!("{}", placement::plan_json(Path::new(inventory))?);
            Ok(())
        }
        [op, inventory] if op == "plan-quorum" => {
            println!(
                "{}",
                placement::replication::plan_quorum_json(Path::new(inventory))?
            );
            Ok(())
        }
        [op, inventory] if op == "plan-stripe" => {
            println!(
                "{}",
                placement::replication::plan_stripe_json(Path::new(inventory))?
            );
            Ok(())
        }
        [op, config] if op == "init" => init_cli(Path::new(config)),
        [op, config] if op == "check-config" => check_config_cli(Path::new(config)),
        [op, config] if op == "serve" => serve(Path::new(config)),
        [op, target] if op == "probe" => {
            transport::probe_loopback(&target.to_string_lossy())
        }
        [op, sub, rest @ ..] if op == "join-token" => run_join_token_cli(sub, rest),
        _ => Err(Error::InvalidArgument(
            "gamja-controller plan|plan-quorum|plan-stripe <inventory.json> | init <config.json> | check-config <config.json> | serve <config.json> | probe <http://127.0.0.1:9090/readyz> | join-token issue|list|revoke ...".into(),
        )),
    }
}

fn check_config_cli(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let count = if let Ok(single) = serde_json::from_slice::<ControllerConfig>(&raw) {
        single.validate()?;
        1
    } else {
        let configs: Vec<ControllerConfig> = serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid controller JSON configuration".into()))?;
        validate_ensemble(&configs)?;
        configs.len()
    };
    println!("gamja-controller configuration is valid ({count} node(s)).");
    Ok(())
}

fn init_cli(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let configs: Vec<ControllerConfig> = if let Ok(single) = serde_json::from_slice(&raw) {
        vec![single]
    } else {
        serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid controller init configuration".into()))?
    };
    let out = init_cluster(&configs)?;
    let pin_hex = model::hex::encode(&out.ca_sha256_pin);
    println!(
        "{}",
        serde_json::json!({
            "initialized": configs.len(),
            "ca_sha256_pin": pin_hex,
        })
    );
    Ok(())
}

fn run_join_token_cli(sub: &OsString, rest: &[OsString]) -> Result<()> {
    let sub_str = sub.to_str().ok_or(Error::InvalidArgument(
        "invalid join-token subcommand".into(),
    ))?;
    match (sub_str, rest) {
        ("issue", [seeds_raw, pki_dir, role_raw, tail @ ..]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let role: PeerRole = role_raw
                .to_str()
                .ok_or(Error::InvalidArgument("invalid role".into()))?
                .parse()?;
            let node_hint = tail
                .first()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && *s != "-")
                .map(str::to_owned);
            let ttl_secs = tail
                .get(1)
                .and_then(|s| s.to_str())
                .map(|s| s.parse::<u64>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid ttl_secs".into()))?
                .unwrap_or(3_600);
            let max_uses = tail
                .get(2)
                .and_then(|s| s.to_str())
                .map(|s| s.parse::<u32>())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid max_uses".into()))?
                .unwrap_or(1);
            let issued = client.issue_join_token(&JoinTokenSpec {
                role,
                node_hint,
                ttl_secs,
                max_uses,
            })?;
            println!(
                "{}",
                serde_json::to_string_pretty(&issued).map_err(Error::backend)?
            );
            Ok(())
        }
        ("list", [seeds_raw, pki_dir]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let list = client.list_join_tokens()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&list).map_err(Error::backend)?
            );
            Ok(())
        }
        ("revoke", [seeds_raw, pki_dir, token_id_hex]) => {
            let client = connect_cli_client(seeds_raw, Path::new(pki_dir))?;
            let hex = token_id_hex
                .to_str()
                .ok_or(Error::InvalidArgument("invalid token_id hex".into()))?;
            let token_id = model::hex::decode_array_lower::<16>(
                hex,
                "token_id must be 32 lowercase hex digits",
            )?;
            client.revoke_join_token(token_id)?;
            println!("{{\"revoked\":true}}");
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "join-token issue <seeds> <pki-dir> <role> [node_hint|-] [ttl_secs] [max_uses] | list <seeds> <pki-dir> | revoke <seeds> <pki-dir> <token_id_hex>".into(),
        )),
    }
}

fn connect_cli_client(seeds_raw: &OsString, pki_dir: &Path) -> Result<ControllerClient> {
    let seeds_str = seeds_raw
        .to_str()
        .ok_or(Error::InvalidArgument("invalid controller seeds".into()))?;
    let seeds = seeds_str
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    ControllerClient::connect_mtls_files(seeds, pki_dir)
}

fn serve(path: &Path) -> Result<()> {
    let raw = control::read_file(path, 64 * 1024)?;
    let config: ControllerConfig = serde_json::from_slice(&raw)
        .map_err(|_| Error::InvalidArgument("invalid controller JSON configuration".into()))?;
    serve_ha(config)
}

fn serve_ha(mut config: ControllerConfig) -> Result<()> {
    config.apply_env()?;
    let node = ControllerNode::start(config)?;
    model::log::info(
        "gamja-controller",
        &format!("listening on {}", node.address()),
        &[model::log::Field::display("addr", &node.address())],
    );
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = node.shutdown();
            return Err(err.into());
        }
    };
    let signal_result = runtime.block_on(wait_for_controller_shutdown(&node));
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = node.shutdown();
    shutdown_result.and(signal_result)
}

async fn wait_for_controller_shutdown(node: &ControllerNode) -> Result<()> {
    let mut watch = tokio::time::interval(Duration::from_secs(1));
    watch.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let shutdown = gateway_kit::wait_shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            result = &mut shutdown => return result,
            _ = watch.tick() => {
                if node.is_finished() {
                    return Err(Error::OutcomeUnknown("controller listener stopped".into()));
                }
            }
        }
    }
}
