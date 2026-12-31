//! Shared signed-stack, gateway bootstrap, IdVault config, polling, and server-task primitives.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use super::cluster::{LeafIssuer, direct_agent_pool, free_port};
use contracts::{
    controller::PeerRole,
    table::{
        EnsurePlatformTableSpec, PlatformTableClient,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    },
};
use gamja_id::config::{BootstrapSettings as IdBootstrapSettings, IdVaultAppConfig};
use gateway_kit::http::test_support::ClusterTestPki;
use model::time::Clock;
use stack::{
    engine::ResourceGraph,
    lower::{MainTarget, lower},
    spec::{parse_toml, validate},
};
use stack_client::StackRegistryClient;
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::{
    AgentPool,
    http_client::{Bytes, HttpClient, HttpClientConfig},
    public_client::{
        PublicApiError, PublicClient, RequestSigner,
        credentials::{CredentialError, CredentialProvider, Credentials},
    },
};

/// Watch-channel shutdown handle for a background `serve_api_http` / gateway task.
pub struct StopTask {
    stop: watch::Sender<bool>,
    task: Option<JoinHandle<model::Result<()>>>,
}

impl StopTask {
    pub fn new(stop: watch::Sender<bool>, task: JoinHandle<model::Result<()>>) -> Self {
        Self {
            stop,
            task: Some(task),
        }
    }

    pub async fn shutdown(mut self) -> model::Result<()> {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.await
                .map_err(|e| model::Error::backend_message(e.to_string()))??;
        }
        Ok(())
    }
}

impl Drop for StopTask {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub type Stop = std::pin::Pin<Box<dyn Future<Output = model::Result<()>> + Send>>;

pub fn blocking_stop(stop: impl FnOnce() -> model::Result<()> + Send + 'static) -> Stop {
    Box::pin(async {
        tokio::task::spawn_blocking(stop)
            .await
            .expect("stop panicked")
    })
}

/// Stop the stages in order and the services of one stage side by side. All of them finish and
/// every error is reported.
pub async fn stop_all(stages: Vec<Vec<Stop>>) -> model::Result<()> {
    let mut errors = Vec::new();
    for stage in stages {
        let stops: tokio::task::JoinSet<_> = stage.into_iter().collect();
        errors.extend(stops.join_all().await.into_iter().filter_map(Result::err));
    }
    if errors.is_empty() {
        return Ok(());
    }
    Err(model::Error::backend_message(format!(
        "stop failed: {errors:?}"
    )))
}

/// Poll `cond` every `interval` until it returns `true` or `timeout` elapses.
pub async fn wait_until(
    timeout: Duration,
    interval: Duration,
    what: &str,
    mut cond: impl AsyncFnMut() -> bool,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(interval).await;
    }
}

pub struct StaticCreds(pub Credentials);

#[async_trait::async_trait]
impl CredentialProvider for StaticCreds {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

/// Deterministic clock rebased on `AcquireLease` so cold debug operations stay inside the
/// 1-second signed authorization evidence window.
pub struct FixtureClock(pub AtomicU64);

impl FixtureClock {
    pub fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }

    pub fn advance_to(&self, ms: u64) {
        self.0.fetch_max(ms, SeqCst);
    }

    pub fn advance(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, SeqCst);
    }
}

impl Clock for FixtureClock {
    fn now_ms(&self) -> u64 {
        self.0.load(SeqCst)
    }
}

struct RegistrySigner {
    clocks: Vec<Arc<FixtureClock>>,
}

impl RequestSigner for RegistrySigner {
    fn sign(
        &self,
        req: &mut http::Request<Bytes>,
        creds: &Credentials,
        region: &str,
        service: &str,
        seconds: u64,
    ) -> Result<(), PublicApiError> {
        use contracts::stack_rpc::{Call, Operation::AcquireLease};
        let call: Call<stack::registry::Registry> =
            contracts::stack_rpc::decode(req.body()).unwrap();
        if matches!(call.op, AcquireLease { .. }) {
            let now = seconds * 1000;
            for clock in &self.clocks {
                clock.advance_to(now);
            }
        }
        auth::sigv4::SigV4Signer.sign(req, creds, region, service, seconds)
    }
}

pub fn lower_root_graph(toml: &str, region: &str) -> ResourceGraph {
    lower(
        &validate(&parse_toml(toml).unwrap()).unwrap(),
        &MainTarget {
            region,
            account: "root",
        },
    )
    .unwrap()
}

pub fn ensure_auth_tables(platform: &PlatformTableClient) -> model::Result<()> {
    platform.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        auth_sessions_spec(),
        shield_quarantine_spec(),
    ])?;
    Ok(())
}

/// Open a direct controller mTLS table client on `agent_addr`, ensure auth tables, and start `Authority`.
pub async fn bootstrap_agent_authority(
    agent_addr: SocketAddr,
    pki: &LeafIssuer<'_>,
    node_id: &str,
    origin: &str,
    password: &str,
    extra_tables: &[EnsurePlatformTableSpec],
) -> model::Result<(
    transport::DirectPeerPool,
    PlatformTableClient,
    Arc<auth::Authority>,
)> {
    let (cert, key) = pki.material(PeerRole::Controller, node_id)?;
    let controller = transport::DirectPeerPool::new_mtls(pki.ca_bytes(), &cert, &key)?;
    let platform = PlatformTableClient::from_unified(Arc::new(
        controller
            .table_client(agent_addr, Duration::from_secs(30))?
            .with_platform(),
    ));
    ensure_auth_tables(&platform)?;
    if !extra_tables.is_empty() {
        platform.ensure_tables(extra_tables)?;
    }
    let mut auth_cfg = auth::Config::new(origin)?;
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password = Some(password.to_owned().into());
    let authority = auth::Authority::new(platform.clone(), auth_cfg).await?;
    Ok((controller, platform, authority))
}

/// Open a direct `PeerRole::IdVault` pool on `agent_addr` and initialize a gateway `Authority`.
pub async fn open_id_vault_authority(
    agent_addr: SocketAddr,
    pki: &ClusterTestPki,
    node_id: &str,
    configure: impl FnOnce(&mut auth::Config),
) -> (AgentPool, Arc<auth::Authority>, Vec<u8>, Vec<u8>) {
    let (ic, ik) = pki.leaf_bytes(PeerRole::IdVault, node_id);
    let id_pool = direct_agent_pool(agent_addr, pki.ca_pem().as_bytes(), &ic, &ik).unwrap();
    let mut id_auth_cfg = auth::OriginAuthFileSettings {
        allow_insecure_loopback: true,
        ..Default::default()
    }
    .to_auth_config()
    .unwrap();
    configure(&mut id_auth_cfg);
    let (id_authority, _) =
        gateway_kit::open_gateway_authority(&id_pool, 120, |tables| async move {
            auth::Authority::new(tables, id_auth_cfg).await
        })
        .await
        .unwrap();
    (id_pool, id_authority, ic, ik)
}

/// Configure a direct-agent gateway's `BaseConfig` and `OriginAuthFileSettings` for loopback E2E tests.
pub fn configure_direct_gateway(
    base: &mut gateway_kit::BaseConfig,
    auth: &mut auth::OriginAuthFileSettings,
    bind: SocketAddr,
    agent_addr: SocketAddr,
    tls_dir: PathBuf,
    origin: &str,
) {
    base.bind = bind;
    base.metrics_bind = None;
    base.bootstrap = Some(transport::BootstrapSettings {
        agent_addr: Some(agent_addr.to_string()),
        tls_dir: Some(tls_dir),
        ..Default::default()
    });
    auth.public_origin = origin.to_owned();
    auth.allow_insecure_loopback = true;
}

#[allow(clippy::too_many_arguments)]
pub fn id_vault_cluster_cfg(
    ctrl_seed: String,
    pki_dir: PathBuf,
    node_id: &str,
    region: &str,
    issuer: Option<String>,
    auto_unseal_key: Option<String>,
    shamir: Option<(u8, u8)>,
    admin_token: Option<&str>,
) -> (SocketAddr, IdVaultAppConfig) {
    let bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("bind");
    let metrics_bind: SocketAddr = format!("127.0.0.1:{}", free_port())
        .parse()
        .expect("metrics");
    let mut cfg = IdVaultAppConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(metrics_bind),
            bootstrap: Some(IdBootstrapSettings {
                controller_seeds: vec![ctrl_seed],
                pki_dir: Some(pki_dir),
                node_id: Some(node_id.to_owned()),
                ..IdBootstrapSettings::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(bind)
        },
        issuer: issuer.unwrap_or_else(|| format!("https://localhost:{}", bind.port())),
        region: region.to_owned(),
        auto_unseal_key,
        auto_unseal_key_file: None,
        admin_token: admin_token.map(str::to_owned),
        allow_loopback_webhooks: true,
        ..IdVaultAppConfig::default()
    };
    if let Some((threshold, shares)) = shamir {
        cfg.shamir_threshold = threshold;
        cfg.shamir_shares = shares;
    }
    (bind, cfg)
}

pub fn id_vault_direct_cfg(
    agent_addr: SocketAddr,
    tls_dir: &Path,
    region: &str,
    issuer: &str,
    auto_unseal_key: Option<String>,
) -> IdVaultAppConfig {
    IdVaultAppConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            bootstrap: Some(IdBootstrapSettings {
                agent_addr: Some(agent_addr.to_string()),
                tls_dir: Some(tls_dir.to_path_buf()),
                ..IdBootstrapSettings::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        issuer: issuer.to_owned(),
        region: region.to_owned(),
        auto_unseal_key,
        allow_loopback_webhooks: true,
        ..IdVaultAppConfig::default()
    }
}

/// Running loopback `IdVaultService` + `StackRegistryClient` for signed stack lease & registry calls.
pub struct StackRegistryServer {
    pub client: StackRegistryClient,
    pub public_client: Arc<PublicClient>,
    server: StopTask,
}

impl StackRegistryServer {
    pub async fn start(
        agent_addr: SocketAddr,
        pki: &LeafIssuer<'_>,
        authority: Arc<auth::Authority>,
        region: &str,
        creds: Arc<StaticCreds>,
        clocks: Vec<Arc<FixtureClock>>,
        spec_bytes: &[u8],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let pool = pki.direct_pool(agent_addr, PeerRole::IdVault, "stack-vault-1")?;
        let tables = Arc::new(pool.pooled_platform_table());
        let ids = id_vault::tables::ensure_vault_tables(tables.as_ref(), tables.as_ref())?;
        let vault = id_vault::IdVaultService::new(
            id_vault::tables::VaultStore::new(tables, ids),
            authority,
            Arc::new(id_vault::crypto::StaticAutoUnseal::from_bytes([42; 32])),
            Default::default(),
            None,
        )
        .with_stack_pool(pool);
        vault.bootstrap_auto_unseal()?;
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let addr = listener.local_addr()?;
        let (stop, rx) = watch::channel(false);
        let task = tokio::spawn(gateway_kit::http::serve_api_http(
            listener,
            None,
            gateway_kit::http::HttpServerConfig::api(
                8,
                Duration::from_secs(5),
                Duration::from_millis(200),
            ),
            rx,
            move |request, peer| {
                id_vault::http::handle_hyper_request(
                    vault.clone(),
                    request,
                    peer.map(|a| a.ip()),
                    None,
                )
            },
        ));
        let registry = Arc::new(PublicClient::new(
            &format!("http://{addr}"),
            region,
            creds,
            Arc::new(RegistrySigner { clocks }),
            HttpClient::new(HttpClientConfig::default())?,
        )?);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(spec_bytes)?;
        let client = StackRegistryClient::public(registry.clone(), gz.finish()?);
        Ok(Self {
            client,
            public_client: registry,
            server: StopTask::new(stop, task),
        })
    }

    pub async fn shutdown(self) -> Result<(), Box<dyn std::error::Error>> {
        self.server.shutdown().await?;
        Ok(())
    }
}
