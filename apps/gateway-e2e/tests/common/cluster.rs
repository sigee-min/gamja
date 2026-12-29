//! Single-controller fixture, cluster-issued mTLS leaves, agent enrollment, and TLS connectors.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use contracts::{
    agent::AgentAdmin,
    controller::{AgentRecord, PeerRole},
    replication::{ReplicaGroupId, ReplicaId},
};
use gamja_agent::{AgentConfig, AgentNode, test_support::replicated_pair::k4_agent_cfg};
use gamja_controller::{
    ControllerNode,
    config::{
        ClusterInitOutput, ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        DEFAULT_FAILOVER_GRACE_MS, DEFAULT_STATE_CAPACITY_BYTES, init_cluster,
    },
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    },
    store::ControllerCommand,
};
use gateway_kit::http::{ClusterTlsReloader, ClusterTlsSlot, test_support::ClusterTestPki};
use model::{Error, Result, fs::read_text, time::now_secs};
use pki::CaAuthority;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::Value;
use std::{
    cell::Cell,
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio_rustls::TlsConnector;
use transport::{AgentEndpoint, AgentPool, AgentPoolConfig, bootstrap::write_pki_files_atomic};

pub fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

pub fn sign_leaf_bytes(
    ca: &CaAuthority,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let (cert_pem, key_pem, _) =
        pki::test_support::sign_test_leaf(ca, serial, role, node_id, &dns, &ips, now_secs())?;
    Ok((cert_pem.into_bytes(), key_pem.as_bytes().to_vec()))
}

pub fn sign_and_write_leaf(
    ca: &CaAuthority,
    pki_dir: &Path,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<()> {
    let (cert_pem, key_pem) = sign_leaf_bytes(ca, serial, role, node_id)?;
    write_pki_files_atomic(pki_dir, ca.cert_pem().as_bytes(), &cert_pem, &key_pem)
}

pub fn write_cluster_leaf(
    pki: &ClusterTestPki,
    pki_dir: &Path,
    role: PeerRole,
    node_id: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (cert_pem, key_pem) = pki.leaf_bytes(role, node_id);
    write_pki_files_atomic(pki_dir, pki.ca_pem().as_bytes(), &cert_pem, &key_pem)?;
    Ok((cert_pem, key_pem))
}

pub fn direct_agent_pool(
    agent_addr: SocketAddr,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<AgentPool> {
    AgentPool::direct(
        AgentEndpoint::direct(agent_addr),
        AgentPoolConfig::mtls(ca_pem, cert_pem, key_pem)?,
    )
}

pub fn prepare_controller(
    state_dir: PathBuf,
    cluster_id: &str,
    node: &str,
    id: u8,
    metrics_bind: Option<SocketAddr>,
    extra_dns: &[&str],
) -> Result<(ControllerConfig, ClusterInitOutput, CaAuthority, String)> {
    let ctrl_port = free_port();
    let ctrl_seed = format!("https://127.0.0.1:{ctrl_port}");
    let mut cert_dns_names = vec!["localhost".to_owned()];
    cert_dns_names.extend(extra_dns.iter().map(|s| (*s).to_owned()));
    let ctrl_cfg = ControllerConfig {
        cluster_id: cluster_id.to_owned(),
        group_id: ReplicaGroupId([id; 16]),
        replica_id: ReplicaId([id; 16]),
        node_id: node.to_owned(),
        bind: format!("127.0.0.1:{ctrl_port}").parse().expect("addr"),
        advertise_addr: ctrl_seed.clone(),
        metrics_bind,
        state_dir,
        peers: Vec::new(),
        cert_dns_names,
        cert_ip_addrs: vec!["127.0.0.1".to_owned()],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let init = init_cluster(std::slice::from_ref(&ctrl_cfg))?;
    let root: Value =
        serde_json::from_str(&read_text(&ctrl_cfg.ca_seed_path(), 1 << 20)?).expect("seed");
    let root_key: Vec<u8> = serde_json::from_value(root["root_key_pkcs8_der"].clone()).expect("rk");
    let ca = CaAuthority::from_parts(
        root["cluster_id"].as_str().expect("cid").to_owned(),
        root["root_cert_pem"].as_str().expect("cpem"),
        &root_key,
    )?;
    Ok((ctrl_cfg, init, ca, ctrl_seed))
}

pub fn controller(dir: &tempfile::TempDir) -> Result<(ControllerNode, CaAuthority, String)> {
    let (cfg, ca, seed) = prepare(dir, "platform-ids", "ctrl-1", 3)?;
    Ok((ControllerNode::start(cfg)?, ca, seed))
}

pub fn prepare(
    dir: &tempfile::TempDir,
    cluster_id: &str,
    node: &str,
    id: u8,
) -> Result<(ControllerConfig, CaAuthority, String)> {
    let (ctrl_cfg, _init, ca, ctrl_seed) = prepare_controller(
        dir.path().join("ctrl-state"),
        cluster_id,
        node,
        id,
        None,
        &[],
    )?;
    Ok((ctrl_cfg, ca, ctrl_seed))
}

pub fn k4_cluster_agent_cfg(
    node_id: &str,
    rack: &str,
    data_dir: &Path,
    bind: SocketAddr,
    memory_mb: usize,
    ctrl_seed: &str,
    pki_dir: &Path,
) -> Result<AgentConfig> {
    let mut cfg = k4_agent_cfg(node_id, rack, data_dir, bind, false, memory_mb);
    cfg.security.tls_dir = None;
    cfg.cluster = Some(
        toml::from_str(&format!(
            "controller_seeds = [{ctrl_seed:?}]\npki_dir = {pki_dir:?}"
        ))
        .map_err(Error::backend)?,
    );
    Ok(cfg)
}

pub struct AgentEnrollMeta {
    zone: Option<String>,
    media_class: Option<String>,
    tier_role: Option<String>,
    labels: BTreeMap<String, String>,
    primary_affinity: Option<u8>,
}

impl AgentEnrollMeta {
    pub fn from_cfg(cfg: &AgentConfig) -> Self {
        Self {
            zone: cfg.storage.zone.clone(),
            media_class: Some(cfg.storage.media_class_str().to_owned()),
            tier_role: cfg.storage.tier_role_str().map(str::to_owned),
            labels: cfg.storage.labels.clone(),
            primary_affinity: cfg.storage.primary_affinity,
        }
    }
}

pub fn fence_agent_shards(agent: &AgentNode) -> Result<()> {
    for shard in agent.microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    Ok(())
}

pub fn enroll_agent(
    controller: &ControllerNode,
    agent: &AgentNode,
    meta: AgentEnrollMeta,
) -> Result<()> {
    let status = AgentAdmin::status(&agent.agent_admin())?;
    let record = AgentRecord {
        replica_id: status.replica_id,
        pool_id: status.pool_id.clone(),
        node_id: status.node_id.clone(),
        rack: status.rack.clone(),
        rpc_addr: agent.rpc_addr().to_string(),
        metrics_addr: None,
        role: status.role,
        node_state: status.node_state,
        last_heartbeat_ms: model::time::now_ms(),
        last_status: Some(status),
        zone: meta.zone,
        media_class: meta.media_class,
        tier_role: meta.tier_role,
        labels: meta.labels,
        primary_affinity: meta.primary_affinity,
        disks: Vec::new(),
    };
    controller
        .consensus()
        .propose(ControllerCommand::UpsertAgent {
            record: Box::new(record),
        })?
        .into_result()?;
    Ok(())
}

pub fn tls_client_connector(ca_pem: &[u8], client_auth: Option<(&[u8], &[u8])>) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert.unwrap()).unwrap();
    }
    let builder = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match client_auth {
        Some((cert_pem, key_pem)) => {
            let certs = pki::tls::parse_cert_chain(cert_pem).unwrap();
            let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    TlsConnector::from(Arc::new(cfg))
}

pub fn edge_http1_connector(
    cert_pem: &[u8],
    key_pem: &[u8],
    ca_pem: &[u8],
) -> Result<TlsConnector> {
    let material = pki::tls::ClusterPeerMaterial::from_pem(cert_pem, key_pem, ca_pem)?;
    let mut cfg = (*material.client_config()?).clone();
    cfg.alpn_protocols = vec![pki::tls::ALPN_HTTP11.to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub struct LeafIssuer<'a> {
    dir: &'a Path,
    ca: &'a CaAuthority,
    serial: Cell<u64>,
}

impl<'a> LeafIssuer<'a> {
    pub fn new(dir: &'a Path, ca: &'a CaAuthority, start_serial: u64) -> Self {
        Self {
            dir,
            ca,
            serial: Cell::new(start_serial),
        }
    }

    pub fn ca_bytes(&self) -> &[u8] {
        self.ca.cert_pem().as_bytes()
    }

    fn next_serial(&self) -> u64 {
        let next = self.serial.get() + 1;
        self.serial.set(next);
        next
    }

    pub fn write_leaf(&self, role: PeerRole, name: &str) -> Result<PathBuf> {
        let path = self.dir.join(name);
        sign_and_write_leaf(self.ca, &path, self.next_serial(), role, name)?;
        Ok(path)
    }

    pub fn material(&self, role: PeerRole, name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        sign_leaf_bytes(self.ca, self.next_serial(), role, name)
    }

    pub fn tls_slot(&self, role: PeerRole, name: &str) -> Result<ClusterTlsSlot> {
        let (cert, key) = self.material(role, name)?;
        ClusterTlsReloader::new().install_material(&cert, &key, self.ca_bytes())
    }

    pub fn direct_pool(
        &self,
        agent_addr: SocketAddr,
        role: PeerRole,
        name: &str,
    ) -> Result<AgentPool> {
        let (cert, key) = self.material(role, name)?;
        direct_agent_pool(agent_addr, self.ca_bytes(), &cert, &key)
    }
}
