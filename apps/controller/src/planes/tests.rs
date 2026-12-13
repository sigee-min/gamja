use super::*;
use crate::{
    config::{
        ControllerConfig, ControllerPeerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        DEFAULT_FAILOVER_GRACE_MS, DEFAULT_STATE_CAPACITY_BYTES,
    },
    consensus::{ConsensusEngine, ConsensusRole},
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    },
    store::{ControllerCommand, ControllerStore},
    svc::hooks::ControllerHooks,
};
use contracts::{
    agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    },
    controller::{AgentRecord, ClusterMapEpoch, ControllerPeerStatus},
    ops::{ClusterTelemetrySummary, RollupWindow},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use model::Result;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tempfile::tempdir;
use zeroize::Zeroizing;

fn mk_rep(byte: u8) -> ReplicaId {
    ReplicaId([byte; 16])
}

fn mk_config(
    dir: &std::path::Path,
    gid: ReplicaGroupId,
    rid: ReplicaId,
    peers: Vec<ControllerPeerConfig>,
) -> ControllerConfig {
    ControllerConfig {
        cluster_id: "plane-split-test".into(),
        group_id: gid,
        replica_id: rid,
        node_id: "ctrl-1".into(),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: dir.to_path_buf(),
        peers,
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    }
}

fn mk_agent(rid: ReplicaId, node_id: &str) -> AgentRecord {
    AgentRecord {
        replica_id: rid,
        pool_id: "11".repeat(16),
        node_id: node_id.to_owned(),
        rack: "rack-a".into(),
        rpc_addr: "10.0.0.1:7000".into(),
        metrics_addr: None,
        role: ReplicaRole::Standalone,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    }
}

#[test]
fn peer_health_table_tracks_reachability_and_preserves_last_durable_order() {
    let p2 = ControllerPeerConfig {
        replica_id: mk_rep(2),
        node_id: "ctrl-2".into(),
        addr: "https://127.0.0.1:7444".into(),
    };
    let p3 = ControllerPeerConfig {
        replica_id: mk_rep(3),
        node_id: "ctrl-3".into(),
        addr: "https://127.0.0.1:7445".into(),
    };
    let table = PeerHealthTable::from_peers(&[p2.clone(), p3.clone()]);
    assert_eq!(table.get(p2.replica_id), PeerHealth::default());

    let round = table.begin_probe();
    table.record_reachable(p2.replica_id, round, 42);
    table.record_reachable(p3.replica_id, round, 40);
    assert_eq!(
        table.get(p2.replica_id),
        PeerHealth {
            reachable: true,
            durable_order: 42
        }
    );

    table.record_unreachable(p3.replica_id, table.begin_probe());
    assert_eq!(
        table.get(p3.replica_id),
        PeerHealth {
            reachable: false,
            durable_order: 40
        }
    );

    let peer_arcs = vec![Arc::new(p2), Arc::new(p3)];
    let statuses = table.build_statuses(
        SelfReplicaView {
            replica_id: mk_rep(1),
            node_id: "ctrl-1",
            addr: "https://127.0.0.1:7443",
            durable_order: 45,
            is_leader: true,
            leader_id: Some(mk_rep(1)),
        },
        &peer_arcs,
    );
    assert_eq!(statuses.len(), 3);
    assert_eq!(statuses[0].node_id, "ctrl-1");
    assert!(statuses[0].is_leader && statuses[0].reachable && statuses[0].durable_order == 45);
    assert_eq!(statuses[1].node_id, "ctrl-2");
    assert!(!statuses[1].is_leader && statuses[1].reachable && statuses[1].durable_order == 42);
    assert_eq!(statuses[2].node_id, "ctrl-3");
    assert!(!statuses[2].is_leader && !statuses[2].reachable && statuses[2].durable_order == 40);
}

#[test]
fn peer_health_out_of_order_successes_never_regress_durable_order() {
    let table = PeerHealthTable::default();
    let peer = mk_rep(2);
    let heartbeat = table.begin_probe();
    let replicate = table.begin_probe();
    assert!(heartbeat < replicate);

    // Replication ACK at 100 lands first; the older heartbeat round reports 90 late.
    table.record_reachable(peer, replicate, 100);
    table.record_reachable(peer, heartbeat, 90);
    assert_eq!(
        table.get(peer),
        PeerHealth {
            reachable: true,
            durable_order: 100
        }
    );

    // A newer round reporting a lower order (boundary: equal and below) still cannot regress.
    table.record_reachable(peer, table.begin_probe(), 100);
    table.record_reachable(peer, table.begin_probe(), 99);
    assert_eq!(table.get(peer).durable_order, 100);
    table.record_reachable(peer, table.begin_probe(), 101);
    assert_eq!(table.get(peer).durable_order, 101);
}

#[test]
fn peer_health_stale_results_never_override_newer_reachability() {
    let table = PeerHealthTable::default();
    let peer = mk_rep(3);
    let older = table.begin_probe();
    let newer = table.begin_probe();

    // Stale failure after a newer success: peer stays reachable.
    table.record_reachable(peer, newer, 50);
    table.record_unreachable(peer, older);
    assert_eq!(
        table.get(peer),
        PeerHealth {
            reachable: true,
            durable_order: 50
        }
    );

    // Stale success after a newer failure: peer stays unreachable but its ACKed
    // durable progress is still retained monotonically.
    let stale_ok = table.begin_probe();
    let fresh_fail = table.begin_probe();
    table.record_unreachable(peer, fresh_fail);
    table.record_reachable(peer, stale_ok, 60);
    assert_eq!(
        table.get(peer),
        PeerHealth {
            reachable: false,
            durable_order: 60
        }
    );

    // Same-round results apply in arrival order; a fresher round recovers the peer.
    table.record_reachable(peer, fresh_fail, 60);
    assert!(table.get(peer).reachable);
    table.record_unreachable(peer, table.begin_probe());
    assert!(!table.get(peer).reachable);
    table.record_reachable(peer, table.begin_probe(), 61);
    assert_eq!(
        table.get(peer),
        PeerHealth {
            reachable: true,
            durable_order: 61
        }
    );
}

#[test]
fn ephemeral_plane_absorbs_heartbeats_events_and_telemetry_with_zero_raft_wal_syncs() -> Result<()>
{
    let dir = tempdir()?;
    let (gid, rid) = (ReplicaGroupId([9; 16]), mk_rep(1));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
    let cfg = mk_config(dir.path(), gid, rid, vec![]);
    let ephemeral = Arc::new(EphemeralRuntime::new(5_000, &cfg.peers, &store)?);
    let engine = ConsensusEngine::with_ephemeral(
        cfg,
        store.clone(),
        ephemeral.clone(),
        vec![],
        vec![],
        Zeroizing::new(vec![]),
    )?;

    let durable: &dyn DurableControlPlane = engine.as_ref();
    let runtime: &dyn EphemeralControlPlane = ephemeral.as_ref();

    assert_eq!(durable.role(), ConsensusRole::Leader);
    assert!(durable.is_leader() && durable.has_active_quorum());
    assert!(runtime.in_leader_grace_window());

    let agent_rid = mk_rep(10);
    durable
        .propose(ControllerCommand::UpsertAgent {
            record: Box::new(mk_agent(agent_rid, "agent-10")),
        })
        .unwrap()
        .into_result()?;

    let wal_before = durable.store().wal_sync_count();
    let rev_before = durable.store().raft_meta().revision;

    // High-churn volatile heartbeats + alive pings + ephemeral CloudEvents: 0 WAL fsyncs!
    for i in 0..50u64 {
        let st = AgentStatus {
            replica_id: agent_rid,
            pool_id: "11".repeat(16),
            node_id: "agent-10".into(),
            rack: "rack-a".into(),
            node_state: NodeState::Active,
            role: ReplicaRole::Standalone,
            group_id: None,
            last_term: AuthorityTerm(1),
            last_order: i,
            committed_order: i,
            applied_order: i,
            generation: 1,
            uptime_secs: 60,
            version: "0.3.0".into(),
            disk: DiskGcStats {
                capacity_bytes: 1024 * 1024,
                committed_bytes: 4096 * (i + 1),
                ..Default::default()
            },
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: "10.0.0.1:7000".into(),
            metrics_addr: None,
            in_flight_maintenance: vec![MaintenanceKind::Scrub],
        };
        runtime.record_heartbeat(
            agent_rid,
            "agent-10",
            10_000 + i,
            vec![MaintenanceKind::Scrub],
            Some(st),
            false,
        );
        runtime.record_alive(agent_rid, "agent-10", 20_000 + i);
    }
    assert_eq!(durable.store().wal_sync_count(), wal_before);
    assert_eq!(durable.store().raft_meta().revision, rev_before);
    assert_eq!(runtime.lease_count(), 1);

    let epoch_map = runtime.cluster_map_epoch(durable)?;
    assert_eq!(epoch_map.agents.len(), 1);
    assert_eq!(epoch_map.agents[0].last_heartbeat_ms, 20_049);

    let telemetry = runtime.cluster_telemetry(durable, RollupWindow::OneMin)?;
    assert_eq!(telemetry.total_nodes, 1);
    assert_eq!(telemetry.healthy_nodes, 1);
    assert_eq!(telemetry.total_capacity_bytes, 1024 * 1024);

    let (rev, _epoch, delta, full, _) = runtime.watch_topology_delta(durable, 0, None)?;
    assert_eq!(rev, rev_before);
    assert!(delta.is_some() && full.is_some());
    assert_eq!(full.unwrap().agents[0].last_heartbeat_ms, 20_049);

    Ok(())
}

struct SpyEphemeralPlane {
    become_leader_calls: AtomicUsize,
    step_down_calls: AtomicUsize,
    last_elected_ms: AtomicU64,
    hooks: Arc<ControllerHooks>,
    peers: PeerHealthTable,
}

impl SpyEphemeralPlane {
    fn new() -> Self {
        Self {
            become_leader_calls: AtomicUsize::new(0),
            step_down_calls: AtomicUsize::new(0),
            last_elected_ms: AtomicU64::new(0),
            hooks: Arc::new(ControllerHooks::new().unwrap()),
            peers: PeerHealthTable::default(),
        }
    }
}

impl EphemeralControlPlane for SpyEphemeralPlane {
    fn on_become_leader(&self, now_ms: u64) {
        self.become_leader_calls.fetch_add(1, Ordering::SeqCst);
        self.last_elected_ms.store(now_ms, Ordering::SeqCst);
    }

    fn on_step_down(&self) {
        self.step_down_calls.fetch_add(1, Ordering::SeqCst);
    }

    fn leader_grace_window_ms(&self) -> u64 {
        0
    }

    fn leader_elected_at_ms(&self) -> u64 {
        self.last_elected_ms.load(Ordering::SeqCst)
    }

    fn in_leader_grace_window(&self) -> bool {
        false
    }

    fn in_leader_grace_window_at(&self, _now_ms: u64) -> bool {
        false
    }

    fn record_heartbeat(
        &self,
        _replica_id: ReplicaId,
        _node_id: &str,
        _now_ms: u64,
        _in_flight_maintenance: Vec<MaintenanceKind>,
        _last_status: Option<AgentStatus>,
        _reported_degraded: bool,
    ) {
    }

    fn record_alive(&self, _replica_id: ReplicaId, _node_id: &str, _now_ms: u64) {}

    fn lease_count(&self) -> usize {
        0
    }

    fn effective_heartbeat_ms(
        &self,
        _replica_id: ReplicaId,
        durable_last_heartbeat_ms: u64,
    ) -> u64 {
        durable_last_heartbeat_ms
    }

    fn merge_agents(&self, agents: &crate::store::AgentsSnapshot) -> Vec<Arc<AgentRecord>> {
        agents.to_vec()
    }

    fn merge_agent(&self, agent: AgentRecord) -> AgentRecord {
        agent
    }

    fn begin_peer_probe(&self) -> PeerProbeEpoch {
        self.peers.begin_probe()
    }

    fn record_peer_reachable(
        &self,
        replica_id: ReplicaId,
        epoch: PeerProbeEpoch,
        durable_order: u64,
    ) {
        self.peers
            .record_reachable(replica_id, epoch, durable_order);
    }

    fn record_peer_unreachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch) {
        self.peers.record_unreachable(replica_id, epoch);
    }

    fn peer_health(&self, replica_id: ReplicaId) -> PeerHealth {
        self.peers.get(replica_id)
    }

    fn controller_statuses(
        &self,
        local: SelfReplicaView<'_>,
        peers: &[Arc<ControllerPeerConfig>],
    ) -> Vec<ControllerPeerStatus> {
        self.peers.build_statuses(local, peers)
    }

    fn watch_topology_delta(
        &self,
        durable: &dyn DurableControlPlane,
        since_revision: u64,
        max_delta_entries: Option<usize>,
    ) -> Result<crate::store::TopologyWatch> {
        Ok(durable
            .store()
            .watch_topology_delta(since_revision, max_delta_entries, |agents| agents.to_vec()))
    }

    fn cluster_map_epoch(&self, durable: &dyn DurableControlPlane) -> Result<ClusterMapEpoch> {
        crate::tree::build_cluster_map_epoch_from_planes(durable, self)
    }

    fn cluster_telemetry(
        &self,
        durable: &dyn DurableControlPlane,
        window: RollupWindow,
    ) -> Result<ClusterTelemetrySummary> {
        crate::ops_telemetry::build_cluster_telemetry_from_planes(durable, self, window)
    }

    fn hooks(&self) -> &Arc<ControllerHooks> {
        &self.hooks
    }
}

#[test]
fn consensus_engine_delegates_lifecycle_and_peer_health_strictly_through_ephemeral_port()
-> Result<()> {
    let dir = tempdir()?;
    let (gid, rid) = (ReplicaGroupId([8; 16]), mk_rep(1));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
    let cfg = mk_config(dir.path(), gid, rid, vec![]);
    let spy = Arc::new(SpyEphemeralPlane::new());

    let engine = ConsensusEngine::with_ephemeral(
        cfg,
        store,
        spy.clone(),
        vec![],
        vec![],
        Zeroizing::new(vec![]),
    )?;
    assert_eq!(spy.become_leader_calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.step_down_calls.load(Ordering::SeqCst), 0);

    let peer = mk_rep(2);
    let probe = engine.ephemeral().begin_peer_probe();
    engine.ephemeral().record_peer_reachable(peer, probe, 77);
    assert_eq!(
        spy.peer_health(peer),
        PeerHealth {
            reachable: true,
            durable_order: 77
        }
    );

    let statuses = engine.controller_statuses();
    assert_eq!(statuses.len(), 1);
    assert!(statuses[0].is_leader);

    engine.step_down_to_term(5, Some(peer), None)?;
    assert_eq!(spy.step_down_calls.load(Ordering::SeqCst), 1);
    Ok(())
}

#[test]
fn merge_agents_shares_unchanged_arcs_and_overlays_ephemeral_changes() -> Result<()> {
    let dir = tempdir()?;
    let (gid, rid) = (ReplicaGroupId([12; 16]), mk_rep(1));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
    let runtime = EphemeralRuntime::new(5_000, &[], &store)?;
    let plane: &dyn EphemeralControlPlane = &runtime;

    let (r_none, r_same, r_hb, r_status) = (mk_rep(10), mk_rep(11), mk_rep(12), mk_rep(13));
    let a_none = Arc::new(mk_agent(r_none, "agent-none"));
    let mut same_rec = mk_agent(r_same, "agent-same");
    same_rec.last_heartbeat_ms = 5_000;
    same_rec.last_status = Some(status_for(r_same, "agent-same", 7, vec![]));
    let a_same = Arc::new(same_rec);
    let a_hb = Arc::new(mk_agent(r_hb, "agent-hb"));
    let mut fenced_rec = mk_agent(r_status, "agent-status");
    fenced_rec.node_state = NodeState::Fenced;
    fenced_rec.role = ReplicaRole::Follower;
    let a_status = Arc::new(fenced_rec);

    let snap = crate::store::AgentsSnapshot::from_agents([
        Arc::clone(&a_none),
        Arc::clone(&a_same),
        Arc::clone(&a_hb),
        Arc::clone(&a_status),
    ]);

    // 1. Empty ephemeral lease table: every Arc handle is shared untouched.
    let empty_merged = plane.merge_agents(&snap);
    for (orig, out) in snap.iter().zip(&empty_merged) {
        assert!(Arc::ptr_eq(orig, out));
    }

    // 2. Populate ephemeral entries:
    // - r_none: no ephemeral entry
    // - r_same: stale heartbeat + identical status -> must NOT clone
    // - r_hb: newer heartbeat timestamp only -> must clone & update timestamp
    // - r_status: newer status + maintenance while durable record is Fenced Follower ->
    //   must clone, overlay live status + maintenance, and keep durable node_state/role authoritative.
    plane.record_heartbeat(
        r_same,
        "agent-same",
        4_000,
        vec![],
        Some(status_for(r_same, "agent-same", 7, vec![])),
        false,
    );
    plane.record_alive(r_hb, "agent-hb", 9_999);
    let mut live_status = status_for(r_status, "agent-status", 42, vec![]);
    live_status.node_state = NodeState::Active;
    live_status.role = ReplicaRole::Primary;
    plane.record_heartbeat(
        r_status,
        "agent-status",
        12_345,
        vec![MaintenanceKind::Scrub],
        Some(live_status),
        false,
    );

    let merged = plane.merge_agents(&snap);
    assert_eq!(merged.len(), 4);
    let by_rid = |rid| merged.iter().find(|a| a.replica_id == rid).unwrap();
    assert!(
        Arc::ptr_eq(&a_none, by_rid(r_none)),
        "agent without ephemeral entry must preserve Arc::ptr_eq"
    );
    assert!(
        Arc::ptr_eq(&a_same, by_rid(r_same)),
        "agent whose ephemeral lease has no diff must preserve Arc::ptr_eq"
    );
    assert!(
        !Arc::ptr_eq(&a_hb, by_rid(r_hb)),
        "agent with newer heartbeat must clone and overlay"
    );
    assert_eq!(by_rid(r_hb).last_heartbeat_ms, 9_999);
    assert!(
        !Arc::ptr_eq(&a_status, by_rid(r_status)),
        "agent with updated status must clone and overlay"
    );
    assert_eq!(by_rid(r_status).last_heartbeat_ms, 12_345);
    let overlaid = by_rid(r_status)
        .last_status
        .as_ref()
        .expect("status overlaid");
    assert_eq!(overlaid.last_order, 42);
    assert_eq!(overlaid.node_state, NodeState::Fenced);
    assert_eq!(overlaid.role, ReplicaRole::Follower);
    assert_eq!(overlaid.in_flight_maintenance, vec![MaintenanceKind::Scrub]);

    Ok(())
}
fn status_for(rep: ReplicaId, node: &str, order: u64, maint: Vec<MaintenanceKind>) -> AgentStatus {
    AgentStatus {
        replica_id: rep,
        pool_id: "11".repeat(16),
        node_id: node.to_owned(),
        rack: "rack-a".into(),
        node_state: NodeState::Active,
        role: ReplicaRole::Standalone,
        group_id: None,
        last_term: AuthorityTerm(1),
        last_order: order,
        committed_order: order,
        applied_order: order,
        generation: 1,
        uptime_secs: 60,
        version: "0.5.0".into(),
        disk: DiskGcStats::default(),
        memory: ElasticMemoryStats::default(),
        replication: None,
        activity: StoreActivity::default(),
        rpc_addr: "10.0.0.1:7000".into(),
        metrics_addr: None,
        in_flight_maintenance: maint,
    }
}

#[test]
fn stale_compatible_lease_cannot_authorize_branch_frames() -> Result<()> {
    use crate::svc::ops::{build_upgrade_plan, verify_and_activate_upgrade};
    use contracts::controller::BRANCH_FRAME_V2;

    let (_dir, engine, peer) = upgrade_fixture()?;
    let store = engine.store();
    let mut agent = mk_agent(mk_rep(10), "agent-10");
    let mut status = status_for(agent.replica_id, &agent.node_id, 1, vec![]);
    status.version = "0.1.1".into();
    let commit = |record: AgentRecord| {
        engine
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(record),
            })
            .unwrap()
            .into_result()
    };
    agent.last_status = Some(status.clone());
    commit(agent.clone())?;
    engine.ephemeral().record_heartbeat(
        agent.replica_id,
        &agent.node_id,
        2000,
        vec![],
        Some(status),
        false,
    );
    let before = store.raft_meta().revision;
    let verify = || verify_and_activate_upgrade(&engine, &peer, "0.1.0").unwrap();
    assert!(verify().verified);
    let activation = store.raft_meta().revision;

    // Stop between the Raft commit and the matching lease refresh.
    agent.last_status.as_mut().unwrap().version.clear();
    commit(agent)?;
    let blocked = verify();
    assert!(!blocked.verified);
    assert_eq!(blocked.nodes_remaining, 1);
    let inactive = |gate: &contracts::ops::ClusterFeatureGate| {
        assert!(!gate.active_features.iter().any(|f| f == BRANCH_FRAME_V2));
    };
    inactive(&blocked.feature_gate);
    inactive(&build_upgrade_plan(&engine, "0.1.0")?.feature_gate);
    let watch = |since, cap| {
        store.watch_topology_delta(since, cap, |agents| engine.ephemeral().merge_agents(agents))
    };
    let (_, _, _, full, gate) = watch(0, None);
    assert_eq!(
        full.unwrap().agents[0]
            .last_status
            .as_ref()
            .unwrap()
            .version,
        "0.1.1"
    );
    inactive(&gate.unwrap());
    // Even a bounded watch ending at activation must respect the latest evidence.
    let (rev, _, _, full, gate) = watch(before, Some(1));
    assert_eq!(rev, activation);
    assert!(full.is_none());
    inactive(&gate.unwrap());
    Ok(())
}

fn upgrade_fixture() -> Result<(tempfile::TempDir, Arc<ConsensusEngine>, pki::PeerPrincipal)> {
    let dir = tempdir()?;
    let (gid, rid) = (ReplicaGroupId([14; 16]), mk_rep(1));
    let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
    let cfg = mk_config(dir.path(), gid, rid, vec![]);
    let engine = ConsensusEngine::new(cfg, store, vec![], vec![], Zeroizing::new(vec![]))?;
    let peer = pki::PeerPrincipal {
        role: contracts::controller::PeerRole::CliAdmin,
        node_id: "admin".into(),
        fingerprint: [1; 16],
    };
    Ok((dir, engine, peer))
}

fn upgrade_agent(id: u8, node: &str, role: ReplicaRole, version: &str) -> ControllerCommand {
    let mut agent = mk_agent(mk_rep(id), node);
    let mut status = status_for(agent.replica_id, node, 1, vec![]);
    agent.role = role;
    status.role = role;
    status.version = version.into();
    agent.last_status = Some(status);
    ControllerCommand::UpsertAgent {
        record: Box::new(agent),
    }
}

#[test]
fn upgrade_summary_preserves_order_minimum_and_first_blocker() -> Result<()> {
    use crate::svc::ops::{build_upgrade_plan, verify_and_activate_upgrade};
    use ReplicaRole::{Follower, Primary};
    let (_dir, engine, peer) = upgrade_fixture()?;
    let empty = build_upgrade_plan(&engine, "0.4.0")?;
    assert!(empty.node_order.is_empty());
    assert_eq!(
        empty.current_min_version,
        empty.feature_gate.min_node_version
    );
    assert!(
        !verify_and_activate_upgrade(&engine, &peer, "0.4.0")
            .unwrap()
            .verified
    );
    let commands = vec![
        upgrade_agent(5, "z", Follower, "0.1.0+second"),
        upgrade_agent(2, "a", Primary, "0.4.0"),
        upgrade_agent(4, "b", Primary, "0.1.0+first"),
        upgrade_agent(3, "b", Follower, "0.4.1"),
        upgrade_agent(6, "c", Follower, "0.3.0"),
    ];
    engine
        .propose(ControllerCommand::Batch { commands })
        .unwrap()
        .into_result()?;
    let plan = build_upgrade_plan(&engine, "0.4.0")?;
    assert_eq!(plan.node_order, ["b", "c", "z", "a", "b"]);
    assert_eq!(plan.current_min_version, "0.1.0+first");
    let report = verify_and_activate_upgrade(&engine, &peer, "0.4.0").unwrap();
    assert_eq!((report.nodes_at_target, report.nodes_remaining), (2, 3));
    assert!(report.issues[0].contains("agent b "));
    Ok(())
}

#[test]
fn upgrade_semver_rejects_invalid_evidence_and_ignores_build_metadata() -> Result<()> {
    use crate::svc::ops::{build_upgrade_plan, verify_and_activate_upgrade};
    let (_dir, engine, peer) = upgrade_fixture()?;
    let verify = |target| verify_and_activate_upgrade(&engine, &peer, target);
    for version in ["0.2.0-rc.1", "0.2.0.1", "unknown", "0.2.0+aaa"] {
        engine
            .propose(upgrade_agent(2, "a", ReplicaRole::Standalone, version))
            .unwrap()
            .into_result()?;
        if version != "0.2.0+aaa" {
            let report = verify("0.2.0").unwrap();
            assert!(!report.verified);
            assert_eq!(report.nodes_remaining, 1);
        }
    }
    for invalid in ["0.2", "v0.2.0", "0.2.0.1", "0.2.0-"] {
        assert!(verify(invalid).is_err());
        assert!(build_upgrade_plan(&engine, invalid).is_err());
    }
    assert_eq!(engine.store().raft_meta().outbox_head_seq, 0);
    assert!(!build_upgrade_plan(&engine, "0.2.0-rc.1")?.can_proceed);
    assert!(verify("0.2.0+zzz").unwrap().verified);
    Ok(())
}

#[test]
fn upgrade_apply_rechecks_staged_heartbeat_before_audit_and_event() -> Result<()> {
    use crate::{audit::AuditInput, svc::ops::verify_and_activate_upgrade};
    let (_dir, engine, peer) = upgrade_fixture()?;
    let store = engine.store();
    let heartbeat = |version: &str| upgrade_agent(2, "a", ReplicaRole::Standalone, version);
    engine.propose(heartbeat("0.2.0")).unwrap().into_result()?;
    let original = store.feature_gate();
    let mut gate = (*original).clone();
    gate.min_node_version = "0.2.0".into();
    gate.active_features = gate.supported_features.clone();
    let proposal = ControllerCommand::UpdateFeatureGate {
        gate: Box::new(gate),
        audit: Box::new(AuditInput {
            timestamp_ms: 1000,
            actor: peer.node_id.clone(),
            actor_role: peer.role,
            action: "upgrade_feature_gate_activate".into(),
            target: "0.2.0".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: "test activation".into(),
        }),
    };
    let before = store.raft_meta();
    let outcome = engine
        .propose(ControllerCommand::Batch {
            commands: vec![heartbeat("0.2.0-rc.1"), proposal.clone()],
        })
        .unwrap();
    assert!(matches!(
        outcome.into_result(),
        Err(model::Error::Conflict(_))
    ));
    assert_eq!(store.feature_gate(), original);
    assert_eq!(store.raft_meta().audit_head_seq, before.audit_head_seq);
    assert_eq!(store.raft_meta().outbox_head_seq, before.outbox_head_seq);
    assert!(
        !verify_and_activate_upgrade(&engine, &peer, "0.2.0")
            .unwrap()
            .verified
    );

    engine.propose(heartbeat("0.2.0")).unwrap().into_result()?;
    assert!(
        verify_and_activate_upgrade(&engine, &peer, "0.2.0")
            .unwrap()
            .verified
    );
    assert_eq!(
        store.raft_meta().outbox_head_seq,
        before.outbox_head_seq + 1
    );
    // An unrelated eligible enrollment does not invalidate the proposal.
    engine
        .propose(ControllerCommand::Batch {
            commands: vec![
                upgrade_agent(3, "b", ReplicaRole::Standalone, "0.3.0"),
                proposal,
                heartbeat("0.1.0"),
            ],
        })
        .unwrap()
        .into_result()?;
    // Both activations are audited. The subsequent downgrade also quarantines agent a.
    let after = store.raft_meta();
    assert_eq!(after.audit_head_seq, before.audit_head_seq + 2);
    assert_eq!(after.outbox_head_seq, before.outbox_head_seq + 3);
    let events = store.list_outbox_events(before.outbox_head_seq, 3)?;
    let [first, second, quarantine] = events.as_slice() else {
        panic!("expected two activations followed by a quarantine");
    };
    for activation in [first, second] {
        assert_eq!(
            activation.event.event_type,
            "io.gamja.upgrade.feature_gate_activated"
        );
    }
    assert_eq!(quarantine.event.event_type, "io.gamja.node.quarantined");
    assert_eq!(quarantine.event.subject, "a");
    assert_eq!(quarantine.event.data["from"], NodeState::Active.as_str());
    assert_eq!(quarantine.event.data["to"], NodeState::Fenced.as_str());
    assert_eq!(store.feature_gate().min_node_version, "0.2.0");
    assert!(
        !store
            .upgrade_snapshot()
            .1
            .active_features
            .iter()
            .any(|f| f == contracts::controller::BRANCH_FRAME_V2)
    );
    Ok(())
}
