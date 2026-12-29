//! Four-shard replicated agent fixture shared by agent, bench and gateway integration tests.
use crate::{AgentConfig, AgentNode};
use contracts::replication::{ReplicaGroupId, ReplicaId};
use contracts::table::{
    AttributeType, KeyAttribute, KeySchema, LocalSecondaryIndex, Projection, ProvisionedThroughput,
    TableOwnership, TableSpec, TtlSpec,
};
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
    ca: CaAuthority,
    _dir: tempfile::TempDir,
    tls_dir: std::path::PathBuf,
    ca_pem: Vec<u8>,
    ctrl_cert: Vec<u8>,
    ctrl_key: Vec<u8>,
    console_cert: Vec<u8>,
    console_key: Vec<u8>,
    table_gateway: (Vec<u8>, Vec<u8>),
    s3_cert: Vec<u8>,
    s3_key: Vec<u8>,
    nfs_cert: Vec<u8>,
    nfs_key: Vec<u8>,
    csi_cert: Vec<u8>,
    csi_key: Vec<u8>,
}

impl TestAgentPki {
    pub fn leaf(&self, role: PeerRole, node: &str) -> (Vec<u8>, Vec<u8>) {
        static SERIAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(100);
        sign_leaf(
            &self.ca,
            now_secs(),
            SERIAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            role,
            node,
        )
        .unwrap()
    }
    pub fn node_dir(&self, root: &Path, node: &str) -> std::path::PathBuf {
        let (cert, key) = self.leaf(PeerRole::Agent, node);
        let dir = root.join("node-pki");
        write_pki_files_atomic(&dir, &self.ca_pem, &cert, &key).unwrap();
        dir
    }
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

    pub fn s3_catalog(&self, addr: SocketAddr) -> Result<CatalogClient> {
        CatalogClient::with_tls(
            ClientConfig::mtls(addr),
            &self.ca_pem,
            &self.s3_cert,
            &self.s3_key,
        )
    }

    pub fn s3_objects(&self, addr: SocketAddr, scope: &str) -> Result<ObjectClient> {
        ObjectClient::with_tls(
            ClientConfig::mtls(addr),
            1,
            &self.ca_pem,
            &self.s3_cert,
            &self.s3_key,
        )?
        .with_scope(scope)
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
        Ok(self.table(addr)?.with_platform())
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
        let (s3_cert, s3_key) = sign_leaf(&ca, now, 6, PeerRole::GatewayS3, "gw-s3-1").unwrap();
        let (csi_cert, csi_key) = sign_leaf(&ca, now, 7, PeerRole::CsiNode, "csi-node-1").unwrap();
        let tls_dir = dir.path().join("pki");
        write_pki_files_atomic(&tls_dir, &ca_pem, &ag_c, &ag_k).unwrap();
        TestAgentPki {
            _dir: dir,
            tls_dir,
            ca_pem,
            ctrl_cert,
            ctrl_key,
            console_cert,
            console_key,
            table_gateway: sign_leaf(&ca, now, 8, PeerRole::GatewayTable, "gw-table-1").unwrap(),
            s3_cert,
            s3_key,
            nfs_cert,
            nfs_key,
            csi_cert,
            csi_key,
            ca,
        }
    })
}

pub fn bind_ephemeral_listeners(n: usize) -> Vec<transport::PreboundListener> {
    (0..n)
        .map(|_| transport::PreboundListener::bind_loopback_ephemeral().unwrap())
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
    let cfg = k4_storage::agent_config(
        node_id,
        rack,
        data_dir,
        rpc_bind,
        metrics,
        memory_mib,
        test_pki().tls_dir_str(),
    );
    super::create_storage_images(&cfg, 64 << 20).unwrap();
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
        "replica_id=\"{}\"\ngroup_id=\"{}\"\nrole={:?}\ncatchup_directory={:?}\nmax_catchup_bytes=16777216\nrpc_timeout_ms=1000\n[reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n[[peers]]\nreplica_id=\"{}\"\nnode={:?}\nrack={:?}\naddress={:?}\nquorum=true\n",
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

#[path = "k4_storage.rs"]
pub mod k4_storage;
pub use k4_storage::{
    DEFAULT_TEST_SHARD_COUNT, assert_zero_residual_kv, assert_zero_residual_storage,
};

/// Reusable `K = 4` Primary + Follower `AgentNode` cluster pair for failover parity proofs.
pub struct K4ReplicatedAgentPair {
    clock: std::sync::Arc<dyn model::time::Clock>,
    pub primary_cfg: AgentConfig,
    pub follower_cfg: AgentConfig,
    pub primary: Option<AgentNode>,
    pub follower: Option<AgentNode>,
    _dir: Option<tempfile::TempDir>,
}

impl K4ReplicatedAgentPair {
    pub fn start(tag: &str, group_id: u8) -> Result<Self> {
        Self::start_with_members(tag, group_id, [1, 2])
    }

    pub fn start_with_members(tag: &str, group_id: u8, members: [u8; 2]) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let mut pair = Self::start_in_with_members(dir.path(), tag, group_id, false, members)?;
        pair._dir = Some(dir);
        Ok(pair)
    }

    /// The caller keeps both replica directories alive across process exits.
    /// Promotion changes roles while replica IDs, racks and data paths stay fixed.
    pub fn start_in(root: &Path, tag: &str, group_id: u8, promote_follower: bool) -> Result<Self> {
        Self::start_in_with_members(root, tag, group_id, promote_follower, [1, 2])
    }

    fn start_in_with_members(
        root: &Path,
        tag: &str,
        group_id: u8,
        promote_follower: bool,
        members: [u8; 2],
    ) -> Result<Self> {
        Self::start_with_runtime(
            root,
            tag,
            group_id,
            promote_follower,
            members,
            (None, std::sync::Arc::new(model::time::SystemClock)),
        )
    }

    pub fn start_with_runtime(
        root: &Path,
        tag: &str,
        group_id: u8,
        promote_follower: bool,
        members: [u8; 2],
        (tls, clock): (
            Option<[std::path::PathBuf; 2]>,
            std::sync::Arc<dyn model::time::Clock>,
        ),
    ) -> Result<Self> {
        let [p_listener, f_listener]: [_; 2] = bind_ephemeral_listeners(2).try_into().ok().unwrap();
        let (p_addr, f_addr) = (p_listener.addr(), f_listener.addr());

        let names = [format!("{tag}-primary"), format!("{tag}-follower")];
        let racks = ["rack-a", "rack-b"];
        let addrs = [p_addr, f_addr];
        let [p_cfg, f_cfg] = [0, 1].map(|i| {
            let role = ["primary", "follower"][i];
            let root = root.join(role);
            let mut cfg =
                k4_agent_cfg(&names[i], racks[i], &root.join("data"), addrs[i], false, 32);
            cfg.security.tls_dir = Some(tls.as_ref().map_or_else(
                || test_pki().node_dir(&root, &names[i]),
                |paths| paths[i].clone(),
            ));
            attach_repl(
                &mut cfg,
                ReplSpec {
                    role,
                    replica_id: members[i],
                    group_id,
                    peer_id: members[1 - i],
                    peer_node: &names[1 - i],
                    peer_rack: racks[1 - i],
                    peer_addr: addrs[1 - i],
                    root: &root,
                },
            );
            cfg
        });
        let mut pair = Self {
            clock,
            _dir: None,
            primary_cfg: p_cfg,
            follower_cfg: f_cfg,
            primary: None,
            follower: None,
        };
        pair.launch(p_listener, f_listener, promote_follower)?;
        Ok(pair)
    }

    pub fn primary(&self) -> &AgentNode {
        self.primary.as_ref().expect("primary node running")
    }

    pub fn follower(&self) -> &AgentNode {
        self.follower.as_ref().expect("follower node running")
    }

    /// Both old voters stay up through the joint decision.
    pub fn replace_follower(&mut self, id: u8, root: &Path) -> Result<()> {
        use crate::config::MembershipChange;
        self.stop()?;
        let [primary, old, incoming]: [_; 3] = bind_ephemeral_listeners(3).try_into().ok().unwrap();
        let mut next = self.follower_cfg.clone();
        next.identity.node_id = format!("learner-{id}");
        next.identity.rack = format!("rack-{id}");
        next.security.tls_dir = Some(test_pki().node_dir(root, &next.identity.node_id));
        next.identity.replica_id = Some(rid(id));
        next.datasets.devices = vec![root.join("data")];
        next.network.rpc_bind = incoming.addr();
        let member = next.replication.as_mut().unwrap();
        let change = Some(MembershipChange::Replace {
            retiring: member.replica_id,
            learner: rid(id),
        });
        member.replica_id = rid(id);
        member.catchup_directory = root.join("clog");
        member.peers[0].address = primary.addr();
        let config = self.primary_cfg.replication.as_mut().unwrap();
        let mut outgoing = config.peers[0].clone();
        outgoing.address = old.addr();
        member.peers.push(outgoing.clone());
        member.membership = change;
        outgoing.address = incoming.addr();
        outgoing.replica_id = rid(id);
        outgoing.node = next.identity.node_id.clone();
        outgoing.rack = Some(next.identity.rack.clone());
        config.membership = change;
        config.peers.push(outgoing);
        let timeout = member.rpc_timeout();
        super::create_storage_images(&next, 64 << 20)?;
        self.launch(primary, old, false)?;
        let fresh =
            AgentNode::start_with_listener_and_clock(next.clone(), incoming, self.clock.clone())?;
        let started = std::time::Instant::now();
        let switched = || -> Result<bool> {
            for (lane, shard) in fresh.microstore_router().shards().iter().enumerate() {
                let Some(config) = shard.repl_state().configuration()? else {
                    return Ok(false);
                };
                if !config.voters.contains_key(&rid(id)) || !config.joint.is_empty() {
                    return Ok(false);
                }
                for old in [self.primary(), self.follower()] {
                    if old.microstore_router().shards()[lane]
                        .repl_state()
                        .configuration()?
                        .as_ref()
                        != Some(&config)
                    {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        };
        while !fresh.replication_cluster().unwrap().ready() || !switched()? {
            if started.elapsed() >= timeout * 10 {
                return Err(model::Error::conflict("replacement did not finish"));
            }
            std::thread::park_timeout(Duration::from_millis(5));
        }
        assert!(!self.follower().replication_cluster().unwrap().ready());
        self.follower.replace(fresh).unwrap().shutdown()?;
        self.follower_cfg = next;
        let config = self.primary_cfg.replication.as_mut().unwrap();
        config.membership = None;
        config.peers.remove(0);
        let config = self.follower_cfg.replication.as_mut().unwrap();
        config.membership = None;
        config.peers.pop();
        Ok(())
    }

    /// Restart both nodes from their persisted data, optionally promoting the follower.
    pub fn restart(&mut self, swap_roles: bool) -> Result<()> {
        assert!(self.primary.is_some() && self.follower.is_some());
        self.stop()?;
        let [primary, follower]: [_; 2] = bind_ephemeral_listeners(2).try_into().ok().unwrap();
        self.launch(primary, follower, swap_roles)
    }

    fn launch(
        &mut self,
        primary: transport::PreboundListener,
        follower: transport::PreboundListener,
        swap_roles: bool,
    ) -> Result<()> {
        use crate::config::ReplicationRole;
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
            repl.peers[0].address = peer;
        }
        // Start both nodes together so the primary never probes or sends background
        // read fences to a pre-bound follower socket whose server thread has not started.
        let p_cfg = self.primary_cfg.clone();
        let f_cfg = self.follower_cfg.clone();
        let p_clock = self.clock.clone();
        let f_clock = self.clock.clone();
        let (p_res, f_res) = std::thread::scope(|scope| {
            let p_handle = scope
                .spawn(move || AgentNode::start_with_listener_and_clock(p_cfg, primary, p_clock));
            let f_res = AgentNode::start_with_listener_and_clock(f_cfg, follower, f_clock);
            let p_res = p_handle
                .join()
                .unwrap_or_else(|_| Err(model::Error::backend_message("primary start panicked")));
            (p_res, f_res)
        });
        match (p_res, f_res) {
            (Ok(p), Ok(f)) => {
                self.primary = Some(p);
                self.follower = Some(f);
            }
            (Err(err), Ok(f)) => {
                let _ = f.shutdown();
                return Err(err);
            }
            (Ok(p), Err(err)) => {
                let _ = p.shutdown();
                return Err(err);
            }
            (Err(err), Err(_)) => return Err(err),
        }
        let nodes = [self.primary(), self.follower()];
        for node in nodes {
            let cluster = node.replication_cluster().unwrap();
            assert_eq!(
                node.microstore_router().shards().len(),
                DEFAULT_TEST_SHARD_COUNT
            );
            assert_eq!(cluster.lane_count(), DEFAULT_TEST_SHARD_COUNT);
        }
        // Room for one election retry, which waits up to four RPC timeouts.
        let bound = self.primary_cfg.replication.as_ref().unwrap().rpc_timeout() * 5;
        let start = std::time::Instant::now();
        while !nodes
            .iter()
            .all(|node| node.replication_cluster().unwrap().ready())
        {
            if start.elapsed() >= bound {
                return Err(model::Error::conflict("pair did not become ready"));
            }
            std::thread::park_timeout(Duration::from_millis(5));
        }
        // Confirm every shard lane can complete a real quorum read fence against the peer
        // before handing the pair to callers.
        for shard in self.primary().microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }

        Ok(())
    }

    /// Shut down Primary, shut down Follower, and restart Follower alone on its persisted `K = 4` data.
    pub fn failover_restart_follower(&mut self) -> Result<()> {
        self.stop()?;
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

    fn stop(&mut self) -> Result<()> {
        let primary = self.primary.take().map(AgentNode::shutdown).transpose();
        let follower = self.follower.take().map(AgentNode::shutdown).transpose();
        primary.and(follower).map(|_| ())
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.stop()
    }
}

pub fn k4_table_spec(name: String) -> TableSpec {
    TableSpec {
        name,
        ownership: TableOwnership::user("root"),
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

use contracts::{
    containers::{Container, Create, Directory},
    ownership::{Claims, NamespaceRecord},
    table::{PlatformTableClient, platform_specs::auth_policies_spec},
};

// The test controllers have no platform directory. Provision the same
// single-member replica before enrollment, with its actual group identity.
pub fn before_enrollment(cfg: &mut AgentConfig) -> Result<AgentNode> {
    cfg.identity.replica_id.get_or_insert_with(|| rid(7));
    let mut direct = cfg.clone();
    direct.security.tls_dir = direct.cluster.take().map(|c| c.pki_dir);
    AgentNode::start(direct)
}

pub fn fixture_tenant(tables: &PlatformTableClient) -> Result<(&'static str, u64, u64)> {
    tables.ensure_table(&auth_policies_spec())?;
    let claims = Claims::open(tables)?;
    let ns = "catalog-tenant";
    let id = match claims.incarnation(ns) {
        Ok(id) => id,
        Err(model::Error::Unauthorized) => claims.create_namespace(
            &NamespaceRecord {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
                created_at: now_secs(),
                updated_at: now_secs(),
            },
            contracts::authz::DEFAULT_MAX_NAMESPACES,
        )?,
        Err(e) => return Err(e),
    };
    Ok((ns, id, claims.epoch()?))
}

pub fn reserved(tables: &PlatformTableClient, mut request: Create) -> Result<Create> {
    let (ns, id, epoch) = fixture_tenant(tables)?;
    let claim = Claims::open(tables)?.reserve(ns, id, epoch, request.clone())?;
    request.creation_token = Some(claim.token());
    Ok(request)
}

impl TestAgentPki {
    pub fn create(&self, addr: SocketAddr, request: Create) -> Result<Container> {
        let tables =
            PlatformTableClient::from_unified(std::sync::Arc::new(self.platform_table(addr)?));
        self.catalog(addr)?.create(reserved(&tables, request)?)
    }
}

#[cfg(test)]
impl crate::catalog::Catalog {
    pub(crate) fn create_fixture(&self, request: Create) -> Result<Container> {
        let tables = self.claim_tables.get_or_init(|| {
            PlatformTableClient::from_unified(std::sync::Arc::new(
                contracts_test_support::MemTable::new(),
            ))
        });
        self.create(reserved(tables, request)?)
    }
}
