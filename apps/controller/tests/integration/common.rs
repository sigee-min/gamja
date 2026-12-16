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
};
use gamja_controller::{
    ControllerNode, api,
    config::{ClusterInitOutput, ControllerConfig, ControllerPeerConfig, init_cluster},
};
use model::Result;
use parking_lot::Mutex;
use pki::{CaAuthority, GeneratedKeypair, JoinToken, LeafCertIdentity, now_ms};
use serde_json::Value;
use std::{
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
    start_multiplex_tls,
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

fn base_cfg(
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
