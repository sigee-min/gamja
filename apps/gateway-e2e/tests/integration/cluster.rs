//! Single-controller fixture and cluster-issued mTLS leaves.
use contracts::{
    controller::PeerRole,
    replication::{ReplicaGroupId, ReplicaId},
};
use gamja_controller::{
    ControllerNode,
    config::{
        ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
        DEFAULT_STATE_CAPACITY_BYTES, init_cluster,
    },
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    },
};
use gateway_kit::http::{ClusterTlsReloader, ClusterTlsSlot};
use model::{Result, fs::read_text, time::now_secs};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde_json::Value;
use std::{
    cell::Cell,
    net::{IpAddr, Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
};
use transport::bootstrap::write_pki_files_atomic;
pub fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

pub fn sign_and_write_leaf(
    ca: &CaAuthority,
    pki_dir: &Path,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<()> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let dns = vec!["localhost".to_owned()];
    let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names: &dns,
        ip_addrs: &ips,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    write_pki_files_atomic(
        pki_dir,
        ca.cert_pem().as_bytes(),
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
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
    let ctrl_port = free_port();
    let ctrl_seed = format!("https://127.0.0.1:{ctrl_port}");
    let ctrl_cfg = ControllerConfig {
        cluster_id: cluster_id.to_owned(),
        group_id: ReplicaGroupId([id; 16]),
        replica_id: ReplicaId([id; 16]),
        node_id: node.to_owned(),
        bind: format!("127.0.0.1:{ctrl_port}").parse().expect("addr"),
        advertise_addr: ctrl_seed.clone(),
        metrics_bind: None,
        state_dir: dir.path().join("ctrl-state"),
        peers: Vec::new(),
        cert_dns_names: vec!["localhost".to_owned()],
        cert_ip_addrs: vec!["127.0.0.1".to_owned()],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let _init = init_cluster(std::slice::from_ref(&ctrl_cfg))?;
    let root: Value =
        serde_json::from_str(&read_text(&ctrl_cfg.ca_seed_path(), 1 << 20)?).expect("seed");
    let root_key: Vec<u8> = serde_json::from_value(root["root_key_pkcs8_der"].clone()).expect("rk");
    let ca = CaAuthority::from_parts(
        root["cluster_id"].as_str().expect("cid").to_owned(),
        root["root_cert_pem"].as_str().expect("cpem"),
        &root_key,
    )?;

    Ok((ctrl_cfg, ca, ctrl_seed))
}

#[allow(dead_code)]
pub struct LeafIssuer<'a> {
    dir: &'a Path,
    ca: &'a CaAuthority,
    serial: Cell<u64>,
}

#[allow(dead_code)]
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

    pub fn write_leaf(&self, role: PeerRole, name: &str) -> Result<PathBuf> {
        let next = self.serial.get() + 1;
        self.serial.set(next);
        let path = self.dir.join(name);
        sign_and_write_leaf(self.ca, &path, next, role, name)?;
        Ok(path)
    }

    pub fn material(&self, role: PeerRole, name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let path = self.write_leaf(role, name)?;
        Ok((
            model::fs::read_bounded(&path.join("tls.crt"), 65536)?,
            model::fs::read_bounded(&path.join("tls.key"), 65536)?,
        ))
    }

    pub fn tls_slot(&self, role: PeerRole, name: &str) -> Result<ClusterTlsSlot> {
        let (cert, key) = self.material(role, name)?;
        ClusterTlsReloader::new().install_material(&cert, &key, self.ca_bytes())
    }
}
