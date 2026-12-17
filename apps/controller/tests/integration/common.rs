use contracts::{
    agent::*,
    controller::{
        AgentRecord, AuditListReply, AuditListRequest, ClusterMapEpoch, EnrollReply,
        HeartbeatRequest, JoinTokenSpec, PeerRole, ReplicaGroupRecord, WatchTopologyDeltaRequest,
        verify_audit_chain,
    },
    replication::{
        AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus,
    },
    table::*,
    test_support::TestTablePort,
};
use gamja_controller::{
    ControllerNode, api,
    config::{ClusterInitOutput, ControllerConfig, ControllerPeerConfig, init_cluster},
    store::ControllerCommand,
};
use model::{Error, Result};
use parking_lot::Mutex;
use pki::{CaAuthority, GeneratedKeypair, JoinToken, LeafCertIdentity, now_ms};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use transport::{
    ControllerClient, ControllerHandler, ControllerHttpRequest, ControllerHttpResponse,
    MultiplexServices, PreboundListener, RpcServiceExtension, ServerConfig, ServerHandle,
    TableServices, TableSplitPort, start_multiplex_tls,
};

pub fn de<T: serde::de::DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
pub fn watch_req(since_revision: u64) -> WatchTopologyDeltaRequest {
    WatchTopologyDeltaRequest {
        since_revision,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    }
}
/// Full topology through the production incremental [`transport::SharedClusterMap`]
/// `/v1/ctrl/watch-delta` sync path.
pub fn topology(client: &ControllerClient) -> Result<ClusterMapEpoch> {
    let map = transport::SharedClusterMap::default();
    map.sync(client, 0)?;
    map.snapshot().ok_or_else(|| {
        model::Error::Corruption("watch-delta full resync did not load cluster map".into())
    })
}
pub fn audit_verified(admin: &ControllerClient) -> Result<AuditListReply> {
    let a = admin.list_audit(&AuditListRequest {
        after_seq: 0,
        limit: 128,
    })?;
    verify_audit_chain(&a.entries, Some([0; 32]))?;
    Ok(a)
}

pub fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
pub fn replica_id(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}
pub fn rep_u16(n: u16) -> ReplicaId {
    let mut b = [0u8; 16];
    b[14..16].copy_from_slice(&n.to_be_bytes());
    ReplicaId(b)
}
pub fn group_id(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

pub fn assert_subset(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => {
            for (k, ev) in e {
                assert_subset(a.get(k).unwrap_or(&Value::Null), ev);
            }
        }
        (Value::Array(a), Value::Array(e)) => {
            assert!(
                a.len() >= e.len(),
                "array too short: {actual} vs {expected}"
            );
            for (av, ev) in a.iter().zip(e.iter()) {
                assert_subset(av, ev);
            }
        }
        _ => assert_eq!(actual, expected),
    }
}

pub fn base_cfg(
    root: &Path,
    cid: &str,
    gid: ReplicaGroupId,
    rid: ReplicaId,
    name: &str,
    port: u16,
    peers: Vec<ControllerPeerConfig>,
) -> ControllerConfig {
    serde_json::from_str(&format!(
        r#"{{"cluster_id":"{cid}","group_id":"{}","replica_id":"{}","node_id":"{name}","bind":"127.0.0.1:{port}","advertise_addr":"https://127.0.0.1:{port}","metrics_bind":"127.0.0.1:0","state_dir":{},"peers":{},"cert_dns_names":["localhost","{name}.gamja.local"],"cert_ip_addrs":["127.0.0.1"]}}"#,
        gid.to_hex(), rid.to_hex(), serde_json::to_string(&root.join(name)).unwrap(), serde_json::to_string(&peers).unwrap()
    )).unwrap()
}

pub fn build_single_node_cluster(
    root: &Path,
    cid: &str,
) -> Result<(ControllerConfig, ClusterInitOutput)> {
    let cfg = base_cfg(
        root,
        cid,
        group_id(1),
        replica_id(1),
        "ctrl-1",
        free_port(),
        vec![],
    );
    let init = init_cluster(std::slice::from_ref(&cfg))?;
    Ok((cfg, init))
}

pub fn build_three_node_cluster(
    root: &Path,
    cid: &str,
) -> Result<(
    Vec<ControllerConfig>,
    Vec<PreboundListener>,
    ClusterInitOutput,
)> {
    let listeners = vec![
        PreboundListener::bind_loopback_ephemeral()?,
        PreboundListener::bind_loopback_ephemeral()?,
        PreboundListener::bind_loopback_ephemeral()?,
    ];
    let (ports, names, ids) = (
        [
            listeners[0].addr().port(),
            listeners[1].addr().port(),
            listeners[2].addr().port(),
        ],
        ["ctrl-1", "ctrl-2", "ctrl-3"],
        [replica_id(1), replica_id(2), replica_id(3)],
    );
    let addrs: Vec<_> = ports
        .iter()
        .map(|p| format!("https://127.0.0.1:{p}"))
        .collect();
    let cfgs: Vec<_> = (0..3)
        .map(|i| {
            let peers = (0..3)
                .filter(|&j| j != i)
                .map(|j| ControllerPeerConfig {
                    replica_id: ids[j],
                    node_id: names[j].into(),
                    addr: addrs[j].clone(),
                })
                .collect();
            base_cfg(root, cid, group_id(7), ids[i], names[i], ports[i], peers)
        })
        .collect();
    let init = init_cluster(&cfgs)?;
    Ok((cfgs, listeners, init))
}

pub type ThreeNodeCluster = (Vec<Option<ControllerNode>>, usize, Vec<String>, Vec<String>);

pub fn start_three_nodes(
    configs: &[ControllerConfig],
    listeners: Vec<PreboundListener>,
) -> Result<ThreeNodeCluster> {
    let seeds: Vec<_> = configs.iter().map(|c| c.advertise_addr.clone()).collect();
    let nodes: Vec<Option<ControllerNode>> = configs
        .iter()
        .cloned()
        .zip(listeners)
        .map(|(c, listener)| {
            Ok(Some(ControllerNode::start_with_listener(
                c,
                Some(listener),
            )?))
        })
        .collect::<Result<_>>()?;
    let ldr = wait_for_leader(&nodes, Duration::from_secs(5)).expect("leader");
    let f = (ldr + 1) % 3;
    Ok((
        nodes,
        ldr,
        seeds.clone(),
        vec![
            seeds[f].clone(),
            seeds[(f + 1) % 3].clone(),
            seeds[(f + 2) % 3].clone(),
        ],
    ))
}

pub fn wait_for_leader(nodes: &[Option<ControllerNode>], timeout: Duration) -> Option<usize> {
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        for (i, slot) in nodes.iter().enumerate() {
            if let Some(n) = slot
                && n.is_leader()
                && n.store().get_ca_root().ok().flatten().is_some()
            {
                return Some(i);
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    None
}

pub fn mk_admin(seeds: Vec<String>, init: &ClusterInitOutput) -> Result<ControllerClient> {
    ControllerClient::connect_mtls(
        seeds,
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )
}

pub fn enroll_peer(
    admin: &ControllerClient,
    seeds: &[String],
    role: PeerRole,
    node_id: &str,
) -> Result<(EnrollReply, GeneratedKeypair, ControllerClient)> {
    let tok = JoinToken::parse(
        &admin
            .issue_join_token(&JoinTokenSpec {
                role,
                node_hint: Some(node_id.into()),
                ttl_secs: 3600,
                max_uses: 1,
            })?
            .token,
    )?;
    let (cert, kp) = ControllerClient::enroll_with_token(
        seeds,
        &tok,
        node_id,
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let cli = ControllerClient::connect_mtls(
        seeds.to_vec(),
        cert.ca_cert_pem.as_bytes(),
        cert.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )?;
    Ok((cert, kp, cli))
}

pub fn sample_agent_status(
    rep: ReplicaId,
    node_id: &str,
    rpc: SocketAddr,
    role: ReplicaRole,
    state: NodeState,
) -> AgentStatus {
    serde_json::from_str(&format!(
        r#"{{"replica_id":"{}","pool_id":"{}","node_id":"{node_id}","rack":"rack-a","node_state":{},"role":{},"group_id":"{}","last_term":1,"last_order":10,"committed_order":10,"applied_order":10,"generation":42,"uptime_secs":120,"version":"0.1.0-test","rpc_addr":"{rpc}","disk":{{"capacity_bytes":0,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":0,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0}},"memory":{{"budget_bytes":0,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0}},"activity":{{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}}}"#,
        rep.to_hex(), rep.to_hex(), serde_json::to_string(&state).unwrap(), serde_json::to_string(&role).unwrap(), group_id(1).to_hex()
    )).unwrap()
}

pub fn sample_heartbeat(status: AgentStatus) -> HeartbeatRequest {
    HeartbeatRequest {
        status,
        in_flight_maintenance: vec![],
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

pub fn mk_agent_record(
    rep: ReplicaId,
    node_id: impl Into<String>,
    rack: impl Into<String>,
    port: u16,
    role: ReplicaRole,
    last_status: Option<AgentStatus>,
) -> AgentRecord {
    let mut rec: AgentRecord = serde_json::from_str(&format!(
        r#"{{"replica_id":"{}","pool_id":"{}","node_id":{},"rack":{},"rpc_addr":"127.0.0.1:{port}","role":{},"node_state":"active","labels":{{}},"last_heartbeat_ms":{}}}"#,
        rep.to_hex(), rep.to_hex(), serde_json::to_string(&node_id.into()).unwrap(), serde_json::to_string(&rack.into()).unwrap(), serde_json::to_string(&role).unwrap(), now_ms()
    )).unwrap();
    rec.last_status = last_status;
    rec
}

pub fn mk_group(
    group_id: ReplicaGroupId,
    leader_replica: ReplicaId,
    members: Vec<ReplicaId>,
) -> ReplicaGroupRecord {
    ReplicaGroupRecord {
        group_id,
        leader_replica,
        term: AuthorityTerm(1),
        members,
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    }
}

pub struct ApiCaller {
    rt: tokio::runtime::Runtime,
    handler: Arc<ControllerHandler>,
    ca: CaAuthority,
}
impl ApiCaller {
    pub fn new(node: &ControllerNode) -> Self {
        let ca = node
            .store()
            .get_ca_root()
            .unwrap()
            .expect("controller node CA initialized")
            .authority()
            .unwrap();
        Self {
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
            handler: api::build_handler(node.consensus().clone()),
            ca,
        }
    }
    pub fn peer(&self, role: PeerRole, node_id: &str) -> LeafCertIdentity {
        pki::test_support::peer_identity(Some(&self.ca), role, node_id).unwrap()
    }
    pub fn call(&self, p: &LeafCertIdentity, path: &str, body: Vec<u8>) -> ControllerHttpResponse {
        self.rt.block_on((self.handler)(ControllerHttpRequest {
            path: path.into(),
            content_type: "application/json".into(),
            body,
            peer: Some(p.clone()),
            remote_addr: None,
        }))
    }
    pub fn call_unauth(&self, path: &str, body: Vec<u8>) -> ControllerHttpResponse {
        self.rt.block_on((self.handler)(ControllerHttpRequest {
            path: path.into(),
            content_type: "application/json".into(),
            body,
            peer: None,
            remote_addr: None,
        }))
    }
    pub fn call_binary(
        &self,
        p: &LeafCertIdentity,
        path: &str,
        body: Vec<u8>,
    ) -> ControllerHttpResponse {
        self.rt.block_on((self.handler)(ControllerHttpRequest {
            path: path.into(),
            content_type: contracts::controller::CTRL_BINARY_CONTENT_TYPE.into(),
            body,
            peer: Some(p.clone()),
            remote_addr: None,
        }))
    }
    pub fn post_heartbeat(
        &self,
        p: &LeafCertIdentity,
        req: &HeartbeatRequest,
    ) -> ControllerHttpResponse {
        let descriptor = contracts::controller::NodeDescriptor {
            group_id: req.status.group_id,
            node_id: req.status.node_id.clone(),
            pool_id: req.status.pool_id.clone(),
            rack: req.status.rack.clone(),
            rpc_addr: req.status.rpc_addr.clone(),
            metrics_addr: req.status.metrics_addr.clone(),
            zone: req.zone.clone(),
            media_class: req.media_class.clone(),
            tier_role: req.tier_role.clone(),
            labels: req.labels.clone(),
            primary_affinity: req.primary_affinity,
            version: req.status.version.clone(),
        };
        let descriptor_hash = descriptor.descriptor_hash().unwrap();
        let reconcile_report = req
            .status
            .replication
            .as_ref()
            .and_then(|r| r.last_reconcile.clone());
        let batch = contracts::controller::HeartbeatBatchRequest {
            entries: vec![contracts::controller::HeartbeatItem {
                replica_id: req.status.replica_id,
                descriptor_hash,
                descriptor: Some(descriptor),
                node_state: req.status.node_state,
                role: req.status.role,
                last_term: req.status.last_term.get(),
                durable_order: req.status.committed_order,
                in_flight_maintenance: contracts::controller::maintenance_kinds_to_mask(
                    &req.in_flight_maintenance,
                ),
                capacity_bytes: req.status.disk.capacity_bytes,
                committed_bytes: req.status.disk.committed_bytes,
                memory_used_bytes: req.status.memory.used_bytes,
                memory_budget_bytes: req.status.memory.budget_bytes,
                activity_transactions: u32::try_from(req.status.activity.transactions)
                    .unwrap_or(u32::MAX),
                activity_read_views: u32::try_from(req.status.activity.read_views)
                    .unwrap_or(u32::MAX),
                activity_write_waiters: u32::try_from(req.status.activity.write_waiters)
                    .unwrap_or(u32::MAX),
                activity_journal_waiters: u32::try_from(req.status.activity.journal_waiters)
                    .unwrap_or(u32::MAX),
                s3_fifo_hits_total: req.status.memory.s3_fifo_hits_total,
                quorum: contracts::controller::HeartbeatQuorum::from_status(&req.status),
                reconcile_report,
            }],
        };
        let bytes = contracts::controller::binary_codec::encode_heartbeat_batch_request(&batch)
            .expect("encode heartbeat batch");
        self.call_binary(p, "/v1/ctrl/heartbeat", bytes)
    }
    pub fn post(&self, p: &LeafCertIdentity, path: &str, raw: &str) -> ControllerHttpResponse {
        self.call(p, path, raw.as_bytes().to_vec())
    }
    pub fn post_json<T: serde::Serialize>(
        &self,
        p: &LeafCertIdentity,
        path: &str,
        v: &T,
    ) -> ControllerHttpResponse {
        self.call(p, path, serde_json::to_vec(v).unwrap())
    }
    pub fn run_cases(&self, p: &LeafCertIdentity, spec: &str) {
        for line in spec.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut it = line.split(" | ");
            let (path, exp_st): (&str, u16) =
                (it.next().unwrap(), it.next().unwrap().parse().unwrap());
            let body = it
                .next()
                .filter(|s| !s.is_empty() && *s != "-")
                .unwrap_or("");
            let r = self.post(p, path, body);
            let txt = String::from_utf8_lossy(&r.body);
            assert_eq!(r.status, exp_st, "{path}: {txt}");
            if let Some(ej) = it.next().filter(|s| !s.is_empty()) {
                assert_subset(
                    &serde_json::from_str(&txt).unwrap(),
                    &serde_json::from_str(ej).unwrap(),
                );
            }
        }
    }
}

pub fn http_get_plain(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    (
        raw.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0),
        raw,
    )
}

struct MockState {
    rpc_addr: String,
    role: ReplicaRole,
    node_state: NodeState,
    term: AuthorityTerm,
    last_order: u64,
    gc_runs: u64,
    promote_requests: Vec<PromoteTermRequest>,
}
pub struct MockAgentAdmin {
    pub replica: ReplicaId,
    pub group: ReplicaGroupId,
    pub node_id: String,
    st: Mutex<MockState>,
}
impl MockAgentAdmin {
    pub fn new(r: ReplicaId, node_id: &str, rpc: &str) -> Arc<Self> {
        Self::for_group(r, group_id(1), node_id, ReplicaRole::Primary, 1, 10, rpc)
    }
    pub fn for_group(
        replica: ReplicaId,
        group: ReplicaGroupId,
        node_id: &str,
        role: ReplicaRole,
        term: u64,
        last_order: u64,
        rpc: &str,
    ) -> Arc<Self> {
        Arc::new(Self {
            replica,
            group,
            node_id: node_id.into(),
            st: Mutex::new(MockState {
                rpc_addr: rpc.into(),
                role,
                node_state: NodeState::Active,
                term: AuthorityTerm(term),
                last_order,
                gc_runs: 0,
                promote_requests: vec![],
            }),
        })
    }
    pub fn set_rpc_addr(&self, a: SocketAddr) {
        self.st.lock().rpc_addr = a.to_string();
    }
    pub fn promote_requests(&self) -> Vec<PromoteTermRequest> {
        self.st.lock().promote_requests.clone()
    }
}

pub struct EnrolledMockAgent {
    pub mock: Arc<MockAgentAdmin>,
    pub server: Option<ServerHandle>,
    pub ctrl: ControllerClient,
}
impl EnrolledMockAgent {
    pub fn start_with_extensions(
        admin: &ControllerClient,
        seeds: &[String],
        mock: Arc<MockAgentAdmin>,
        extensions: &[&dyn RpcServiceExtension],
    ) -> Result<Self> {
        let (cert, kp, ctrl) = enroll_peer(admin, seeds, PeerRole::Agent, &mock.node_id)?;
        let mut services = MultiplexServices::default().with_agent_admin(mock.clone());
        for ext in extensions {
            services = services.with_extension(*ext)?;
        }
        let srv = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            services,
            cert.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            cert.ca_cert_pem.as_bytes(),
        )?;
        mock.set_rpc_addr(srv.address());
        Ok(Self {
            mock,
            server: Some(srv),
            ctrl,
        })
    }

    pub fn start(
        admin: &ControllerClient,
        seeds: &[String],
        mock: Arc<MockAgentAdmin>,
    ) -> Result<Self> {
        Self::start_with_extensions(admin, seeds, mock, &[])
    }

    pub fn heartbeat(&self) -> Result<()> {
        self.ctrl
            .heartbeat(&sample_heartbeat(self.mock.status()?))?;
        Ok(())
    }
    pub fn stop_server(&mut self) {
        if let Some(s) = self.server.take() {
            let _ = s.shutdown();
        }
    }
}

macro_rules! ok_adm {
    {$(fn $f:ident($($a:ty),*) -> $r:ty = $v:expr;)*} => { $(fn $f(&self, $(_: $a),*) -> Result<$r> { Ok($v) })* };
}
impl AgentAdmin for MockAgentAdmin {
    fn status(&self) -> Result<AgentStatus> {
        let g = self.st.lock();
        let mut st = sample_agent_status(
            self.replica,
            &self.node_id,
            g.rpc_addr.parse().unwrap(),
            g.role,
            g.node_state,
        );
        (
            st.group_id,
            st.last_term,
            st.last_order,
            st.committed_order,
            st.applied_order,
        ) = (
            Some(self.group),
            g.term,
            g.last_order,
            g.last_order,
            g.last_order,
        );
        Ok(st)
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        Ok(AgentTelemetry {
            io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
            status: self.status()?,
            io: IoTelemetryCounters::default(),
            devices: vec![],
            table: None,
        })
    }
    fn trigger_online_gc(&self, _: OnlineGcRequest) -> Result<OnlineGcReport> {
        let mut g = self.st.lock();
        g.gc_runs += 1;
        Ok(OnlineGcReport {
            ran: true,
            generation: 42 + g.gc_runs,
            free_segments: 2,
            retained_segments: 4,
            reclaimed_bytes: 16 << 20,
            detail: "ok".into(),
        })
    }
    fn set_node_state(&self, r: NodeStateRequest) -> Result<NodeState> {
        self.st.lock().node_state = r.state;
        Ok(r.state)
    }
    fn planned_step_down(&self, r: StepDownRequest) -> Result<StepDownReply> {
        let mut g = self.st.lock();
        (g.role, g.node_state) = (ReplicaRole::Follower, NodeState::Fenced);
        Ok(StepDownReply {
            fenced_term: r.expected_term,
            final_order: g.last_order,
        })
    }
    fn promote_term(&self, r: PromoteTermRequest) -> Result<PromoteTermReply> {
        let mut g = self.st.lock();
        g.promote_requests.push(r.clone());
        (g.term, g.role, g.node_state, g.last_order) = (
            r.new_term,
            ReplicaRole::Primary,
            NodeState::Active,
            g.last_order.max(r.min_required_order),
        );
        Ok(PromoteTermReply {
            term: r.new_term,
            leader: self.replica,
            durable_order: g.last_order,
        })
    }
    ok_adm! {
        fn replication_status() -> Option<ReplicationStatus> = None;
        fn trigger_reconcile() -> ReconcileReport = Default::default();
        fn seal_segment(SealSegmentRequest) -> SealSegmentReport = Default::default();
        fn analyze_capacity() -> CapacityAnalysisDto = Default::default();
        fn device_op(DeviceOpRequest) -> DeviceOpOutcome = DeviceOpOutcome { detail: "ok".into(), analysis: None, submitted: true };
    }
}

pub struct SingleNode {
    _dir: tempfile::TempDir,
    pub cfg: ControllerConfig,
    pub init: ClusterInitOutput,
    pub seeds: Vec<String>,
    pub node: Option<ControllerNode>,
    pub admin: ControllerClient,
}

impl SingleNode {
    pub fn start(cid: &str) -> Result<Self> {
        Self::start_with(cid, |_| {})
    }

    pub fn manual(cid: &str) -> Result<Self> {
        Self::start_with(cid, |c| c.failover_grace_ms = 0)
    }

    pub fn start_with(cid: &str, f: impl FnOnce(&mut ControllerConfig)) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (mut cfg, init) = build_single_node_cluster(dir.path(), cid)?;
        f(&mut cfg);
        let seeds = vec![cfg.advertise_addr.clone()];
        let node = ControllerNode::start(cfg.clone())?;
        let admin = mk_admin(seeds.clone(), &init)?;
        Ok(Self {
            _dir: dir,
            cfg,
            init,
            seeds,
            node: Some(node),
            admin,
        })
    }

    pub fn node(&self) -> &ControllerNode {
        self.node.as_ref().expect("controller node running")
    }

    pub fn api(&self) -> ApiCaller {
        ApiCaller::new(self.node())
    }

    pub fn admin_client(&self) -> Result<ControllerClient> {
        mk_admin(self.seeds.clone(), &self.init)
    }

    pub fn enroll(
        &self,
        role: PeerRole,
        node_id: &str,
    ) -> Result<(EnrollReply, GeneratedKeypair, ControllerClient)> {
        enroll_peer(&self.admin, &self.seeds, role, node_id)
    }

    pub fn propose_ok(&self, cmd: ControllerCommand) -> Result<()> {
        self.node()
            .consensus()
            .propose(cmd)
            .map_err(|e| Error::OutcomeUnknown(format!("propose: {e:?}").into()))?
            .into_result()?;
        Ok(())
    }

    pub fn restart(&mut self) -> Result<()> {
        if let Some(n) = self.node.take() {
            n.shutdown()?;
        }
        self.node = Some(ControllerNode::start(self.cfg.clone())?);
        self.admin = mk_admin(self.seeds.clone(), &self.init)?;
        Ok(())
    }

    pub fn spawn_table_agent(
        &self,
        name: &str,
        rep: ReplicaId,
    ) -> Result<(Arc<TestTableAgent>, ServerHandle)> {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
        let (cert, kp, cli) = self.enroll(PeerRole::Agent, name)?;
        let mut st =
            sample_agent_status(rep, name, addr, ReplicaRole::Standalone, NodeState::Active);
        st.group_id = None;
        cli.heartbeat(&sample_heartbeat(st))?;
        let agent = Arc::new(TestTableAgent(Mutex::new(TableAgentState::default()), cli));
        let mut scfg = ServerConfig::mtls(addr);
        (scfg.max_connections, scfg.max_workers) = (64, 4);
        let svcs = MultiplexServices::default().with_table(
            TableServices::new(agent.clone())
                .with_vector(agent.clone())
                .with_split(agent.clone()),
        );
        Ok((
            agent,
            start_multiplex_tls(
                scfg,
                svcs,
                cert.cert_pem.as_bytes(),
                kp.key_pem.as_bytes(),
                cert.ca_cert_pem.as_bytes(),
            )?,
        ))
    }

    pub fn shutdown(mut self) -> Result<()> {
        if let Some(n) = self.node.take() {
            n.shutdown()?;
        }
        Ok(())
    }
}

impl Drop for SingleNode {
    fn drop(&mut self) {
        if let Some(n) = self.node.take() {
            let _ = n.shutdown();
        }
    }
}

pub struct ThreeNode {
    _dir: tempfile::TempDir,
    pub configs: Vec<ControllerConfig>,
    pub init: ClusterInitOutput,
    pub nodes: Vec<Option<ControllerNode>>,
    pub leader: usize,
    pub seeds: Vec<String>,
    pub follower_first: Vec<String>,
    pub admin: ControllerClient,
}

impl ThreeNode {
    pub fn start(cid: &str) -> Result<Self> {
        Self::start_with(cid, |_| {})
    }

    pub fn start_with(cid: &str, mut f: impl FnMut(&mut ControllerConfig)) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let (mut configs, listeners, init) = build_three_node_cluster(dir.path(), cid)?;
        for c in &mut configs {
            f(c);
        }
        let (nodes, leader, seeds, follower_first) = start_three_nodes(&configs, listeners)?;
        let admin = mk_admin(seeds.clone(), &init)?;
        Ok(Self {
            _dir: dir,
            configs,
            init,
            nodes,
            leader,
            seeds,
            follower_first,
            admin,
        })
    }

    pub fn shutdown(mut self) -> Result<()> {
        for n in self.nodes.drain(..).flatten() {
            n.shutdown()?;
        }
        Ok(())
    }
}

impl Drop for ThreeNode {
    fn drop(&mut self) {
        for n in self.nodes.drain(..).flatten() {
            let _ = n.shutdown();
        }
    }
}

pub type SealedRange = (TableId, Vec<u8>, Option<Vec<u8>>);
pub type KeyRange = (Vec<u8>, Option<Vec<u8>>);
pub type TableFence = (u64, u64, Option<KeyRange>);

#[derive(Default)]
pub struct TableAgentState {
    pub pks: Vec<Vec<u8>>,
    pub synced: Vec<TableId>,
    pub schemas: BTreeMap<TableId, TableSchema>,
    pub cdc_emitted: Vec<(TableId, String)>,
    pub dropped: Vec<TableId>,
    pub imported: usize,
    pub sealed: Vec<SealedRange>,
    pub purged: Vec<SealedRange>,
    pub purge_pages_remaining: usize,
    pub compactions: Vec<CompactVectorsReq>,
    pub fail_seal_tables: BTreeSet<TableId>,
    pub fail_sync_schema_tables: BTreeSet<TableId>,
    pub on_find_median: Option<Box<dyn FnMut() + Send>>,
    pub on_export: Option<Box<dyn FnMut() + Send>>,
    pub on_sync_schema: Option<Box<dyn FnOnce() + Send>>,
    pub epoch: u64,
    pub table_fences: BTreeMap<TableId, TableFence>,
}

impl TableAgentState {
    pub fn fence(&self, tid: TableId) -> TableFence {
        self.table_fences.get(&tid).cloned().unwrap_or((0, 0, None))
    }
}

/// Shared observation and fault-injection table boundary replacing both `SyncTracker` and
/// `MockTableAgent`. Unused `TablePort` operations inherit `TestTablePort` defaults.
pub struct TestTableAgent(pub Mutex<TableAgentState>, pub ControllerClient);

impl TestTablePort for TestTableAgent {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let mut g = self.0.lock();
        if g.schemas
            .get(&req.table_id)
            .is_some_and(TableSchema::stream_enabled)
        {
            let pk = match req.item.get("pk") {
                Some(AttributeValue::S(s)) => s.clone(),
                _ => String::new(),
            };
            g.cdc_emitted.push((req.table_id, pk));
        }
        Ok(PutItemResp { attributes: None })
    }
}
contracts::impl_table_port!(TestTableAgent);

impl VectorSearchPort for TestTableAgent {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: vec![],
            probed_lists: 0,
        })
    }
    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.0.lock().compactions.push(req.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 12,
            segment_bytes: 4096,
        })
    }
}

impl TableSplitPort for TestTableAgent {
    fn find_median_split_key(
        &self,
        _: TableId,
        start: &[u8],
        end: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        let hook = self.0.lock().on_find_median.take();
        if let Some(mut cb) = hook {
            cb();
        }
        let g = self.0.lock();
        let sorted: Vec<_> = g
            .pks
            .iter()
            .filter(|k| k.as_slice() >= start && end.is_none_or(|e| k.as_slice() < e))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok((sorted.len() >= 2).then(|| sorted[sorted.len() / 2].clone()))
    }
    fn export_range_snapshot(
        &self,
        table_id: TableId,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        encode_table_schema(
            self.0
                .lock()
                .schemas
                .get(&table_id)
                .ok_or(Error::NotFound)?,
        )
    }
    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        after: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let hook = self.0.lock().on_export.take();
        if let Some(mut cb) = hook {
            cb();
        }
        let snapshot = encode_table_schema(
            self.0
                .lock()
                .schemas
                .get(&table_id)
                .ok_or(Error::NotFound)?,
        )?;
        Ok((snapshot, after.is_none().then(|| b"cursor-1".to_vec())))
    }
    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        let schema = decode_table_schema(bytes)?;
        let mut g = self.0.lock();
        if op_id > 0 {
            let (owner, retired, range) = g.fence(schema.id);
            if op_id <= retired {
                return Err(split_fence_token_mismatch_error(op_id, retired));
            }
            if owner > op_id {
                return Err(split_fence_token_mismatch_error(op_id, owner));
            }
            let next_retired = if owner != 0 && owner < op_id {
                retired.max(owner)
            } else {
                retired
            };
            g.table_fences
                .insert(schema.id, (op_id, next_retired, range));
        }
        g.schemas.insert(schema.id, schema);
        g.imported += 1;
        Ok(2)
    }
    fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64> {
        let mut g = self.0.lock();
        if g.fail_seal_tables.contains(&req.table_id) {
            return Err(Error::Conflict("simulated seal failure".into()));
        }
        let (owner, retired, range) = g
            .table_fences
            .get(&req.table_id)
            .cloned()
            .unwrap_or((0, 0, None));
        let same_range = |r: &Option<KeyRange>| {
            r.as_ref()
                .is_some_and(|(s, e)| s == &req.start_pk && e == &req.end_pk)
        };
        let new_fence = if req.op_id == 0 {
            if let Some(exp) = req.expected_owner_token
                && !(owner == req.owner_token && same_range(&range))
                && owner != exp
            {
                return Err(split_fence_token_mismatch_error(exp, owner));
            }
            (
                req.owner_token,
                retired,
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        } else if req.owner_token == 0 {
            if owner == 0 && retired == req.op_id && same_range(&range) {
                return Ok(g.epoch + 1);
            }
            if req.op_id <= retired {
                return Err(split_fence_token_mismatch_error(req.op_id, retired));
            }
            let exp = req.expected_owner_token.unwrap_or(0);
            let unsealed_same = req.role == SplitSealRole::SourceAbort
                && owner == 0
                && range
                    .as_ref()
                    .map_or(req.start_pk.is_empty() && req.end_pk.is_none(), |(s, e)| {
                        s == &req.start_pk && e == &req.end_pk
                    });
            if owner != exp && !unsealed_same {
                return Err(split_fence_token_mismatch_error(exp, owner));
            }
            (
                0,
                retired.max(req.op_id),
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        } else {
            if req.op_id <= retired {
                return Err(split_fence_token_mismatch_error(req.op_id, retired));
            }
            if owner == req.owner_token && same_range(&range) {
                return Ok(g.epoch + 1);
            }
            if let Some(exp) = req.expected_owner_token
                && owner != exp
            {
                return Err(split_fence_token_mismatch_error(exp, owner));
            }
            (
                req.owner_token,
                retired,
                Some((req.start_pk.clone(), req.end_pk.clone())),
            )
        };
        g.table_fences.insert(req.table_id, new_fence);
        g.sealed
            .push((req.table_id, req.start_pk.clone(), req.end_pk.clone()));
        g.epoch += 1;
        Ok(g.epoch + 1)
    }
    fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage> {
        let mut g = self.0.lock();
        if req.op_id > 0 {
            let (owner, retired, range) = g
                .table_fences
                .get(&req.table_id)
                .cloned()
                .unwrap_or((0, 0, None));
            if owner == 0
                && retired == req.op_id
                && range
                    .as_ref()
                    .is_some_and(|(s, e)| s == &req.keep_start_pk && e == &req.keep_end_pk)
            {
                return Ok(SplitPurgePage {
                    purged: 0,
                    next_cursor: None,
                    complete: true,
                });
            }
            if !(owner == req.op_id && req.op_id > retired) {
                return Err(split_fence_token_mismatch_error(
                    req.op_id,
                    if owner != 0 { owner } else { retired },
                ));
            }
        }
        g.purged.push((
            req.table_id,
            req.keep_start_pk.clone(),
            req.keep_end_pk.clone(),
        ));
        if g.purge_pages_remaining > 0 {
            g.purge_pages_remaining -= 1;
            return Ok(SplitPurgePage {
                purged: 1,
                next_cursor: Some(format!("purge-cursor-{}", g.purge_pages_remaining).into_bytes()),
                complete: false,
            });
        }
        Ok(SplitPurgePage {
            purged: 1,
            next_cursor: None,
            complete: true,
        })
    }
    fn sync_table_schema(&self, s: &TableSchema) -> Result<()> {
        let hook = self.0.lock().on_sync_schema.take();
        if let Some(cb) = hook {
            cb();
        }
        let mut g = self.0.lock();
        if g.fail_sync_schema_tables.contains(&s.id) {
            return Err(Error::Io(std::io::Error::other(
                "simulated primary schema sync failure",
            )));
        }
        if let Some(current) = g.schemas.get(&s.id) {
            current.validate_schema_revision(s)?;
        } else {
            self.1.authorize_schema_install(s)?;
        }
        g.synced.push(s.id);
        g.schemas.insert(s.id, s.clone());
        Ok(())
    }
    fn drop_table_schema(&self, id: TableId) -> Result<()> {
        let mut g = self.0.lock();
        g.dropped.push(id);
        g.schemas.remove(&id);
        g.cdc_emitted.retain(|(tid, _)| *tid != id);
        g.table_fences.remove(&id);
        Ok(())
    }
}
