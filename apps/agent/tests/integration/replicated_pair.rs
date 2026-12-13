//! Four-shard replicated agent fixture shared by agent, bench and gateway integration tests.
use contracts::replication::{ReplicaGroupId, ReplicaId};
use contracts::table::{
    AttributeType, KeyAttribute, KeySchema, LocalSecondaryIndex, Projection, ProvisionedThroughput,
    TableOwnership, TableSpec, TtlSpec,
};
use gamja_agent::{AgentConfig, AgentNode};
use model::{DatasetId, Result};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};
use transport::{
    AgentClient, CatalogClient, ClientConfig, FilesClient, ObjectClient, TableClient,
    bootstrap::write_pki_files_atomic,
};

fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
pub fn rid(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}
pub fn gid(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

pub struct TestAgentPki {
    _dir: tempfile::TempDir,
    tls_dir: std::path::PathBuf,
    ca_pem: Vec<u8>,
    cli_cert: Vec<u8>,
    cli_key: Vec<u8>,
    ctrl_cert: Vec<u8>,
    ctrl_key: Vec<u8>,
    console_cert: Vec<u8>,
    console_key: Vec<u8>,
    table_gateway: (Vec<u8>, Vec<u8>),
    nfs_cert: Vec<u8>,
    nfs_key: Vec<u8>,
    csi_cert: Vec<u8>,
    csi_key: Vec<u8>,
}

impl TestAgentPki {
    pub fn tls_dir(&self) -> &Path {
        &self.tls_dir
    }

    pub fn tls_dir_str(&self) -> &str {
        self.tls_dir.to_str().unwrap()
    }

    pub fn admin(&self, addr: SocketAddr) -> Result<AgentClient> {
        AgentClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.ctrl_cert,
            &self.ctrl_key,
        )
    }

    pub fn catalog(&self, addr: SocketAddr) -> Result<CatalogClient> {
        CatalogClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.console_cert,
            &self.console_key,
        )
    }

    pub fn objects(&self, addr: SocketAddr, epoch: u64, scope: &str) -> Result<ObjectClient> {
        ObjectClient::with_tls(
            ClientConfig::mtls(addr),
            epoch,
            &self.ca_pem,
            &self.console_cert,
            &self.console_key,
        )?
        .with_scope(scope)
    }

    pub fn files(&self, addr: SocketAddr, ds: Option<DatasetId>) -> Result<FilesClient> {
        FilesClient::with_tls(
            ClientConfig::mtls(addr),
            ds,
            &self.ca_pem,
            &self.nfs_cert,
            &self.nfs_key,
        )
    }

    pub fn table(&self, addr: SocketAddr) -> Result<TableClient> {
        transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.ctrl_cert, &self.ctrl_key)?
            .table_client(addr, Duration::from_secs(30))
    }

    pub fn platform_table(&self, addr: SocketAddr) -> Result<TableClient> {
        Ok(
            transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.ctrl_cert, &self.ctrl_key)?
                .table_client(addr, Duration::from_secs(30))?
                .with_platform(),
        )
    }

    pub fn block(&self, addr: SocketAddr) -> Result<transport::BlockClient> {
        transport::BlockClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.csi_cert,
            &self.csi_key,
        )
    }

    pub fn console_peer_pool(&self) -> transport::DirectPeerPool {
        transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.console_cert, &self.console_key)
            .unwrap()
    }

    pub fn csi_writer_id(&self) -> [u8; 16] {
        pki::peer_writer_identity(&self.csi_cert).unwrap()
    }

    pub fn table_gateway_tls(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.ca_pem, &self.table_gateway.0, &self.table_gateway.1)
    }

    pub fn cli_pool(&self, addr: SocketAddr) -> Result<transport::AgentPool> {
        let config = transport::AgentPoolConfig::mtls(&self.ca_pem, &self.cli_cert, &self.cli_key)?;
        transport::AgentPool::direct(transport::AgentEndpoint::direct(addr), config)
    }

    pub fn ctrl_tls(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.ca_pem, &self.ctrl_cert, &self.ctrl_key)
    }
}

pub fn test_pki() -> &'static TestAgentPki {
    static PKI: std::sync::OnceLock<TestAgentPki> = std::sync::OnceLock::new();
    PKI.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let now = now_secs();
        let (_, ca) = CaAuthority::generate("agent-integration-shared-ca", now).unwrap();
        let ca_pem = ca.cert_pem().as_bytes().to_vec();
        let (ag_c, ag_k) = sign_leaf(&ca, now, 2, PeerRole::Agent, "test-agent-1").unwrap();
        let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 3, PeerRole::Controller, "ctrl-1").unwrap();
        let (console_cert, console_key) =
            sign_leaf(&ca, now, 4, PeerRole::Console, "console-1").unwrap();
        let (nfs_cert, nfs_key) = sign_leaf(&ca, now, 5, PeerRole::GatewayNfs, "gw-nfs-1").unwrap();
        let (csi_cert, csi_key) = sign_leaf(&ca, now, 7, PeerRole::CsiNode, "csi-node-1").unwrap();
        let (cli_cert, cli_key) = sign_leaf(&ca, now, 9, PeerRole::CliAdmin, "cli-1").unwrap();
        let tls_dir = dir.path().join("pki");
        write_pki_files_atomic(&tls_dir, &ca_pem, &ag_c, &ag_k).unwrap();
        TestAgentPki {
            _dir: dir,
            tls_dir,
            ca_pem,
            cli_cert,
            cli_key,
            ctrl_cert,
            ctrl_key,
            console_cert,
            console_key,
            table_gateway: sign_leaf(&ca, now, 8, PeerRole::GatewayTable, "gw-table-1").unwrap(),
            nfs_cert,
            nfs_key,
            csi_cert,
            csi_key,
        }
    })
}

pub fn bind_ephemeral_listeners(n: usize) -> Vec<transport::PreboundListener> {
    (0..n)
        .map(|_| transport::PreboundListener::bind_loopback_ephemeral(true).unwrap())
        .collect()
}

pub fn sign_leaf(
    ca: &CaAuthority,
    now: u64,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names: &["localhost".into()],
        ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now,
    })?;
    Ok((leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
}

pub fn k4_agent_cfg(
    node_id: &str,
    rack: &str,
    data_dir: &Path,
    rpc_bind: SocketAddr,
    metrics: bool,
    memory_mib: usize,
) -> AgentConfig {
    let pki = test_pki();
    let mut cfg: AgentConfig = toml::from_str(&format!(
        "node_id={node_id:?}\nrack={rack:?}\ndevices=[{:?}]\nrpc_bind={:?}\nheartbeat_interval_ms=1000\nmax_blocking_workers=4\ndrain_timeout_seconds=15\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=true\nshares_enabled=true\n[limits]\nmemory_bytes={}\n[storage]\nmedia_class=\"nvme\"\nnvme_shards_per_disk=4\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[ec]\nauto_seal_enabled=false\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n",
        data_dir.to_str().unwrap(),
        rpc_bind.to_string(),
        pki.tls_dir_str(),
        memory_mib * 1024 * 1024,
    ))
    .unwrap();
    cfg.network.metrics_bind = metrics.then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    cfg
}

pub struct ReplSpec<'a> {
    pub role: &'a str,
    pub replica_id: u8,
    pub group_id: u8,
    pub peer_id: u8,
    pub peer_node: &'a str,
    pub peer_rack: &'a str,
    pub peer_addr: SocketAddr,
    pub root: &'a Path,
}

pub fn attach_repl(cfg: &mut AgentConfig, spec: ReplSpec<'_>) {
    cfg.identity.replica_id = Some(rid(spec.replica_id));
    let catchup_dir = spec.root.join("clog");
    let repl_toml = format!(
        "replica_id=\"{}\"\ngroup_id=\"{}\"\nrole={:?}\nterm=1\ncatchup_directory={:?}\nmax_catchup_bytes=16777216\nrpc_timeout_ms=1000\n[reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n[[peers]]\nreplica_id=\"{}\"\nnode={:?}\nrack={:?}\naddress={:?}\nquorum=true\n",
        rid(spec.replica_id).to_hex(),
        gid(spec.group_id).to_hex(),
        spec.role,
        catchup_dir.to_str().unwrap(),
        rid(spec.peer_id).to_hex(),
        spec.peer_node,
        spec.peer_rack,
        spec.peer_addr.to_string(),
    );
    cfg.replication = Some(toml::from_str(&repl_toml).unwrap());
}

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub(crate) const DEFAULT_TEST_SHARD_COUNT: usize = 4;

/// Reusable `K = 4` Primary + Follower `AgentNode` cluster pair for failover parity proofs.
pub struct K4ReplicatedAgentPair {
    _dir: Option<tempfile::TempDir>,
    pub(crate) primary_cfg: AgentConfig,
    pub(crate) follower_cfg: AgentConfig,
    pub(crate) primary: Option<AgentNode>,
    pub(crate) follower: Option<AgentNode>,
}

impl K4ReplicatedAgentPair {
    pub fn start(tag: &str, group_id: u8) -> Result<Self> {
        Self::start_with_members(tag, group_id, [1, 2])
    }

    pub fn start_with_members(tag: &str, group_id: u8, members: [u8; 2]) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let mut pair = Self::start_in_with_members(dir.path(), tag, group_id, 1, false, members)?;
        pair._dir = Some(dir);
        Ok(pair)
    }

    /// The caller keeps both replica directories alive across process exits.
    /// Promotion changes roles while replica IDs, racks and data paths stay fixed.
    pub fn start_in(
        root: &Path,
        tag: &str,
        group_id: u8,
        term: u64,
        promote_follower: bool,
    ) -> Result<Self> {
        Self::start_in_with_members(root, tag, group_id, term, promote_follower, [1, 2])
    }

    fn start_in_with_members(
        root: &Path,
        tag: &str,
        group_id: u8,
        term: u64,
        promote_follower: bool,
        [first, second]: [u8; 2],
    ) -> Result<Self> {
        let mut listeners = bind_ephemeral_listeners(2).into_iter();
        let p_listener = listeners.next().unwrap();
        let f_listener = listeners.next().unwrap();
        let (p_addr, f_addr) = (p_listener.addr(), f_listener.addr());

        let p_root = root.join("primary");
        let p_name = format!("{tag}-primary");
        let f_name = format!("{tag}-follower");
        let mut p_cfg = k4_agent_cfg(&p_name, "rack-a", &p_root.join("data"), p_addr, false, 32);
        attach_repl(
            &mut p_cfg,
            ReplSpec {
                role: "primary",
                replica_id: first,
                group_id,
                peer_id: second,
                peer_node: &f_name,
                peer_rack: "rack-b",
                peer_addr: f_addr,
                root: &p_root,
            },
        );

        let f_root = root.join("follower");
        let mut f_cfg = k4_agent_cfg(&f_name, "rack-b", &f_root.join("data"), f_addr, false, 32);
        attach_repl(
            &mut f_cfg,
            ReplSpec {
                role: "follower",
                replica_id: second,
                group_id,
                peer_id: first,
                peer_node: &p_name,
                peer_rack: "rack-a",
                peer_addr: p_addr,
                root: &f_root,
            },
        );
        let mut pair = Self {
            _dir: None,
            primary_cfg: p_cfg,
            follower_cfg: f_cfg,
            primary: None,
            follower: None,
        };
        pair.launch(p_listener, f_listener, term, promote_follower)?;
        Ok(pair)
    }

    pub fn primary(&self) -> &AgentNode {
        self.primary.as_ref().expect("primary node running")
    }

    pub fn follower(&self) -> &AgentNode {
        self.follower.as_ref().expect("follower node running")
    }

    /// Boot an empty replacement and let normal startup catch-up hydrate its lanes.
    pub fn replace_follower(&mut self, id: u8, root: &Path) -> Result<()> {
        self.follower_cfg.datasets.devices = vec![root.join("data")];
        self.follower_cfg.identity.replica_id = Some(rid(id));
        let follower = self.follower_cfg.replication.as_mut().unwrap();
        follower.replica_id = rid(id);
        follower.catchup_directory = root.join("clog");
        self.primary_cfg.replication.as_mut().unwrap().peers[0].replica_id = rid(id);
        self.restart(false)
    }

    /// Restart both nodes from their persisted data, optionally promoting the follower.
    pub fn restart(&mut self, swap_roles: bool) -> Result<()> {
        self.primary.take().unwrap().shutdown()?;
        self.follower.take().unwrap().shutdown()?;
        let mut listeners = bind_ephemeral_listeners(2).into_iter();
        let primary = listeners.next().unwrap();
        let follower = listeners.next().unwrap();
        let term = self.primary_cfg.replication.as_ref().unwrap().term + 1;
        self.launch(primary, follower, term, swap_roles)
    }

    fn launch(
        &mut self,
        primary: transport::PreboundListener,
        follower: transport::PreboundListener,
        term: u64,
        swap_roles: bool,
    ) -> Result<()> {
        use gamja_agent::config::ReplicationRole;
        if swap_roles {
            std::mem::swap(&mut self.primary_cfg, &mut self.follower_cfg);
        }
        for (cfg, role, addr, peer) in [
            (
                &mut self.primary_cfg,
                ReplicationRole::Primary,
                primary.addr(),
                follower.addr(),
            ),
            (
                &mut self.follower_cfg,
                ReplicationRole::Follower,
                follower.addr(),
                primary.addr(),
            ),
        ] {
            cfg.network.rpc_bind = addr;
            let repl = cfg.replication.as_mut().unwrap();
            repl.role = role;
            repl.term = term;
            repl.peers[0].address = peer;
        }
        self.primary = Some(AgentNode::start_with_listener(
            self.primary_cfg.clone(),
            primary,
        )?);
        self.follower = Some(AgentNode::start_with_listener(
            self.follower_cfg.clone(),
            follower,
        )?);
        assert_eq!(
            self.primary().microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        assert_eq!(
            self.follower().microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        assert_eq!(
            self.primary().replication_cluster().unwrap().lane_count(),
            DEFAULT_TEST_SHARD_COUNT
        );
        assert_eq!(
            self.follower().replication_cluster().unwrap().lane_count(),
            DEFAULT_TEST_SHARD_COUNT
        );

        Ok(())
    }

    /// Shut down Primary, shut down Follower, and restart Follower alone on its persisted `K = 4` data.
    pub fn failover_restart_follower(&mut self) -> Result<()> {
        if let Some(p) = self.primary.take() {
            p.shutdown()?;
        }
        if let Some(f) = self.follower.take() {
            f.shutdown()?;
        }
        let mut restart_cfg = self.follower_cfg.clone();
        restart_cfg.network.rpc_bind = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let restarted = AgentNode::start(restart_cfg)?;
        assert_eq!(
            restarted.microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        self.follower = Some(restarted);
        Ok(())
    }

    pub fn shutdown(mut self) -> Result<()> {
        if let Some(p) = self.primary.take() {
            p.shutdown()?;
        }
        if let Some(f) = self.follower.take() {
            f.shutdown()?;
        }
        Ok(())
    }
}

/// Count live extents across every slab in `SlabFabric::cas_index()`.
fn slab_live_extent_count(node: &AgentNode) -> u64 {
    let slab = node.slab_fabric();
    let cas = slab.cas_index();
    slab.directory()
        .list_slab_ids(None, usize::MAX)
        .into_iter()
        .filter_map(|id| cas.slab_live_extents(id))
        .sum()
}

pub fn assert_zero_residual_kv(node: &AgentNode, kv_prefixes: &[&[u8]]) -> Result<()> {
    let router = node.microstore_router();
    assert!(
        router.shards().len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        router.shards().len()
    );
    for shard in router.shards().iter() {
        let snap = shard.snapshot()?;
        for &prefix in kv_prefixes {
            let count = snap
                .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                .count();
            assert_eq!(
                count,
                0,
                "shard {} leaked {count} KV keys under prefix {:?}",
                shard.shard_id,
                String::from_utf8_lossy(prefix)
            );
        }
    }
    Ok(())
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// verifies `0` orphaned KV keys under every given prefix across all `K = 4` `MicroStoreShard`s
/// AND `0` leaked live bytes & extents in `AgentNode::slab_fabric().cas_index()`.
pub fn assert_zero_residual_storage(node: &AgentNode, kv_prefixes: &[&[u8]]) -> Result<()> {
    assert_zero_residual_kv(node, kv_prefixes)?;
    let slab = node.slab_fabric();
    let live_bytes = slab.cas_index().live_bytes();
    let live_extents = slab_live_extent_count(node);
    assert_eq!(
        live_bytes, 0,
        "AgentNode SlabFabric CasIndex leaked {live_bytes} live bytes"
    );
    assert_eq!(
        live_extents, 0,
        "AgentNode SlabFabric CasIndex leaked {live_extents} live extents"
    );
    Ok(())
}

pub fn k4_table_spec(name: String) -> TableSpec {
    TableSpec {
        name,
        ownership: TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: vec![LocalSecondaryIndex {
            name: "by_ts".into(),
            sort_key: KeyAttribute {
                name: "ts".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::All,
        }],
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: Some(TtlSpec {
            attr_name: "expires_at".into(),
            enabled: true,
        }),
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
    }
}
