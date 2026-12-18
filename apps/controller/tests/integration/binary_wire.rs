use super::common::{
    ApiCaller, build_single_node_cluster, enroll_peer, mk_admin, replica_id, sample_agent_status,
    sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{
        AggregatedLivenessReport, CTRL_BINARY_CONTENT_TYPE, HeartbeatBatchRequest, HeartbeatItem,
        NodeDescriptor, PeerRole, ReplicaGroupRecord, WatchTopologyDeltaRequest, binary_codec,
    },
    replication::{AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaRole},
};
use gamja_controller::{ControllerNode, store::ControllerCommand};
use model::Result;
use std::net::{Ipv4Addr, SocketAddr};

fn make_descriptor(idx: u8) -> NodeDescriptor {
    NodeDescriptor {
        group_id: None,
        node_id: format!("batch-node-{idx:02}"),
        pool_id: "pool-batch".into(),
        rack: format!("rack-{}", idx % 4),
        rpc_addr: format!("127.0.0.1:{}", 28_000 + u16::from(idx)),
        metrics_addr: Some(format!("127.0.0.1:{}", 29_000 + u16::from(idx))),
        zone: Some("zone-a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels: Default::default(),
        primary_affinity: Some(100),
        version: "0.2.0".into(),
    }
}

fn make_batch_item(idx: u8, attach_descriptor: bool) -> HeartbeatItem {
    let desc = make_descriptor(idx);
    let hash = desc.descriptor_hash().unwrap();
    HeartbeatItem {
        replica_id: replica_id(100 + idx),
        descriptor_hash: hash,
        descriptor: attach_descriptor.then_some(desc),
        node_state: NodeState::Active,
        role: ReplicaRole::Standalone,
        last_term: 1,
        durable_order: 42 + u64::from(idx),
        in_flight_maintenance: 0,
        capacity_bytes: 1_000_000_000,
        committed_bytes: 100_000,
        memory_used_bytes: 64 * 1024 * 1024,
        memory_budget_bytes: 512 * 1024 * 1024,
        activity_transactions: 10 + u32::from(idx),
        activity_read_views: 4,
        activity_write_waiters: 1,
        activity_journal_waiters: 0,
        s3_fifo_hits_total: 500 + u64::from(idx),
        quorum: None,
        reconcile_report: Some(ReconcileReport {
            stripes_healthy: 32,
            ..ReconcileReport::default()
        }),
    }
}

#[test]
fn binary_heartbeat_single_batch_and_missing_descriptor_recovery() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-hb-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-k1")?;

    // K = 1 single-node binary heartbeat via ControllerClient::heartbeat wrapper.
    let st = sample_agent_status(
        replica_id(1),
        "agent-k1",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_101)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    let single_reply = agent_cli.heartbeat(&sample_heartbeat(st))?;
    assert!(single_reply.revision > 0);
    assert!(single_reply.server_time_ms > 0);

    // Register 33 nodes under their own principals so `agent-k1` (index 0 in the sorted
    // k=32 overlay tree) is an explicit controller-authorized relay for its tree children.
    let api = ApiCaller::new(&node);
    for i in 0..33u8 {
        let mut child_st = sample_agent_status(
            replica_id(100 + i),
            &format!("batch-node-{i:02}"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 28_000 + u16::from(i))),
            ReplicaRole::Standalone,
            NodeState::Active,
        );
        child_st.pool_id = "pool-batch".into();
        child_st.rack = format!("rack-{}", i % 4);
        let p = api.peer(PeerRole::Agent, &child_st.node_id);
        let resp = api.post_heartbeat(&p, &sample_heartbeat(child_st));
        assert_eq!(resp.status, 200);
    }
    drop(api);

    // Discover `agent-k1`'s authorized tree children and send a permitted relay batch for them.
    let tree_pos = agent_cli.tree_position(None)?;
    let children = &tree_pos
        .position
        .as_ref()
        .expect("agent-k1 tree position")
        .children_node_ids;
    assert!(
        !children.is_empty(),
        "agent-k1 must have authorized tree children with 34 live nodes"
    );
    let child_indices: Vec<u8> = children
        .iter()
        .map(|name| {
            name.strip_prefix("batch-node-")
                .expect("child prefix")
                .parse::<u8>()
                .expect("child idx")
        })
        .collect();

    // Permitted relay batch with attached descriptors -> caches all child descriptors.
    let batch_with_desc = HeartbeatBatchRequest {
        entries: child_indices
            .iter()
            .map(|&i| make_batch_item(i, true))
            .collect(),
    };
    let batch_reply = agent_cli.heartbeat_batch(&batch_with_desc)?;
    assert!(batch_reply.missing_descriptors.is_empty());
    assert!(batch_reply.revision > single_reply.revision);

    // Steady-state hash-only relay batch omitting descriptors -> 0 missing_descriptors.
    let batch_hash_only = HeartbeatBatchRequest {
        entries: child_indices
            .iter()
            .map(|&i| make_batch_item(i, false))
            .collect(),
    };
    let steady_reply = agent_cli.heartbeat_batch(&batch_hash_only)?;
    assert!(steady_reply.missing_descriptors.is_empty());
    assert_eq!(steady_reply.revision, batch_reply.revision);

    // Restart controller (cold descriptor cache) -> hash-only batch returns all missing_descriptors.
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    let cold_reply = agent_cli.heartbeat_batch(&batch_hash_only)?;
    assert_eq!(cold_reply.missing_descriptors.len(), child_indices.len());
    for &i in &child_indices {
        assert!(
            cold_reply
                .missing_descriptors
                .contains(&replica_id(100 + i))
        );
    }

    // Re-send with descriptors -> recovers cleanly, subsequent hash-only tick has 0 missing.
    let recovered = agent_cli.heartbeat_batch(&batch_with_desc)?;
    assert!(recovered.missing_descriptors.is_empty());
    let post_recover_steady = agent_cli.heartbeat_batch(&batch_hash_only)?;
    assert!(post_recover_steady.missing_descriptors.is_empty());

    // External JSON snapshot endpoint remains functional.
    let snap = admin.cluster_snapshot()?;
    assert!(snap.agents.len() >= 34);

    restarted.shutdown()
}

#[test]
fn binary_watch_delta_snapshot_hash_noop_size_and_overflow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-watch-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "watch-n1")?;

    // Seed an agent and a replica group so full_snapshot carries replica_groups.
    let st = sample_agent_status(
        replica_id(11),
        "watch-n1",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_211)),
        ReplicaRole::Primary,
        NodeState::Active,
    );
    let _ = agent_cli.heartbeat(&sample_heartbeat(st))?;
    let grp_id = ReplicaGroupId([0xAB; 16]);
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: grp_id,
                leader_replica: replica_id(11),
                term: AuthorityTerm(1),
                members: vec![replica_id(11)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }),
        })
        .unwrap()
        .into_result()?;

    // 1. Initial sync (since_revision = 0) -> full_snapshot with replica_groups populated.
    let initial = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let full = initial
        .full_snapshot
        .as_ref()
        .expect("initial sync must return full_snapshot");
    assert!(
        full.replica_groups.iter().any(|g| g.group_id == grp_id),
        "ClusterMapEpoch.replica_groups must be populated on initial sync"
    );
    let rev1 = initial.revision;

    // 2. Unchanged long-poll timeout -> delta: None, full_snapshot: None, wire frame <= 80 bytes.
    let unchanged = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 30,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    assert!(unchanged.delta.is_none());
    assert!(unchanged.full_snapshot.is_none());
    assert_eq!(unchanged.revision, rev1);

    // Measure raw binary wire bytes returned by the handler on unchanged poll.
    let api = ApiCaller::new(&node);
    let raw_req = binary_codec::encode_watch_topology_delta_request(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let raw_resp = api.call_binary(
        &api.peer(PeerRole::Agent, "watch-n1"),
        "/v1/ctrl/watch-delta",
        raw_req,
    );
    assert_eq!(raw_resp.status, 200);
    assert_eq!(raw_resp.content_type, CTRL_BINARY_CONTENT_TYPE);
    assert!(
        raw_resp.body.len() <= 80,
        "unchanged watch-delta binary reply must be <= 80 bytes, got {}",
        raw_resp.body.len()
    );

    // 3. Incremental delta after topology mutation -> non-zero verified BLAKE3 delta_hash.
    let grp2 = ReplicaGroupId([0xCD; 16]);
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: grp2,
                leader_replica: replica_id(11),
                term: AuthorityTerm(2),
                members: vec![replica_id(11)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }),
        })
        .unwrap()
        .into_result()?;
    let inc = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    assert!(inc.full_snapshot.is_none());
    let delta = inc.delta.as_ref().expect("expected incremental delta");
    assert!(!delta.requires_full_resync);
    assert_ne!(delta.delta_hash, [0u8; 32]);
    delta.verify_delta_hash()?;
    assert!(delta.upserted_groups.iter().any(|g| g.group_id == grp2));

    // 4. Ring-overflow resync -> requires_full_resync = true + full_snapshot with replica_groups.
    node.store().set_max_delta_ring(1)?;
    let grp3 = ReplicaGroupId([0xEF; 16]);
    node.consensus()
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(ReplicaGroupRecord {
                group_id: grp3,
                leader_replica: replica_id(11),
                term: AuthorityTerm(3),
                members: vec![replica_id(11)],
                erasure: None,
                last_promotion_ms: 0,
                sub_quorum_fail_closed: false,
            }),
        })
        .unwrap()
        .into_result()?;
    let overflow = agent_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev1,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let ov_delta = overflow.delta.as_ref().expect("overflow delta");
    assert!(ov_delta.requires_full_resync);
    assert_ne!(ov_delta.delta_hash, [0u8; 32]);
    ov_delta.verify_delta_hash()?;
    let ov_full = overflow
        .full_snapshot
        .as_ref()
        .expect("overflow full_snapshot");
    assert!(ov_full.replica_groups.iter().any(|g| g.group_id == grp3));

    // 5. Liveness-delta binary roundtrip over mTLS (seed 33 nodes under their own principals).
    for i in 0..33u8 {
        let mut child_st = sample_agent_status(
            replica_id(100 + i),
            &format!("batch-node-{i:02}"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 28_000 + u16::from(i))),
            ReplicaRole::Standalone,
            NodeState::Active,
        );
        child_st.pool_id = "pool-batch".into();
        let resp = api.post_heartbeat(
            &api.peer(PeerRole::Agent, &child_st.node_id),
            &sample_heartbeat(child_st),
        );
        assert_eq!(resp.status, 200);
    }
    let (_, _, root_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "batch-node-00")?;
    let pos = root_cli.tree_position(None)?;
    let child = pos
        .position
        .as_ref()
        .expect("tree position")
        .children_node_ids
        .first()
        .expect("batch-node-00 must have at least one tree child with 34 nodes")
        .clone();
    let live_reply = root_cli.report_liveness_delta(&AggregatedLivenessReport {
        reported_at_ms: 10_000,
        dead_nodes: vec![],
        alive_nodes: vec![child],
        degraded_nodes: vec![],
    })?;
    assert_eq!(live_reply.accepted_alive, 1);

    node.shutdown()
}

#[test]
fn unauthorized_heartbeat_batch_rejects_with_zero_side_effects_and_preserves_telemetry()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-auth-zero-side-effects")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, agent_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-auth-1")?;
    let (_, _, victim_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-victim-2")?;

    // Register victim with telemetry fields so we also verify Finding 2 preservation.
    let mut victim_st = sample_agent_status(
        replica_id(202),
        "agent-victim-2",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_302)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    victim_st.version = "0.2.5".into();
    victim_st.activity.transactions = 19;
    victim_st.activity.read_views = 7;
    victim_st.activity.write_waiters = 2;
    victim_st.activity.journal_waiters = 3;
    victim_st.memory.s3_fifo_hits_total = 4_200;
    victim_st.replication = Some(contracts::replication::ReplicationStatus {
        role: ReplicaRole::Standalone,
        group: ReplicaGroupId(replica_id(202).0),
        replica: replica_id(202),
        term: AuthorityTerm(1),
        committed_order: 10,
        applied_order: 10,
        fenced: false,
        peers: Vec::new(),
        local_shards: 0,
        local_shard_bytes: 0,
        stripe_manifests: 0,
        last_reconcile: Some(contracts::replication::ReconcileReport {
            stripes_healthy: 48,
            stripes_degraded: 2,
            ..Default::default()
        }),
        auto_seal: Default::default(),
        orphan_gc: Default::default(),
    });
    victim_cli.heartbeat(&sample_heartbeat(victim_st))?;

    // Verify telemetry & version survived binary heartbeat into controller APIs.
    let telem = admin.cluster_telemetry(contracts::ops::RollupWindow::OneMin)?;
    assert_eq!(telem.healthy_nodes, 1);
    let snap = admin.cluster_snapshot()?;
    let victim_rec = snap
        .agents
        .iter()
        .find(|a| a.node_id == "agent-victim-2")
        .expect("victim registered");
    let st = victim_rec.last_status.as_ref().expect("victim last_status");
    assert_eq!(st.version, "0.2.5");
    assert_eq!(st.activity.transactions, 19);
    assert_eq!(st.activity.read_views, 7);
    assert_eq!(st.activity.write_waiters, 2);
    assert_eq!(st.activity.journal_waiters, 3);
    assert_eq!(st.memory.s3_fifo_hits_total, 4_200);
    let rec = st
        .replication
        .as_ref()
        .and_then(|r| r.last_reconcile.as_ref())
        .expect("reconcile telemetry preserved");
    assert_eq!((rec.stripes_healthy, rec.stripes_degraded), (48, 2));

    let rev_before = node.store().raft_meta().revision;

    // Now `agent-auth-1` sends a 2-entry batch: entry 0 is itself (with an attached descriptor),
    // entry 1 is unauthorized `agent-victim-2`. Must reject 403 with ZERO side effects!
    let self_desc = NodeDescriptor {
        group_id: None,
        node_id: "agent-auth-1".into(),
        pool_id: "pool-a".into(),
        rack: "rack-a".into(),
        rpc_addr: "127.0.0.1:27301".into(),
        metrics_addr: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
        version: "0.2.5".into(),
    };
    let self_hash = self_desc.descriptor_hash()?;
    let victim_desc = NodeDescriptor {
        node_id: "agent-victim-2".into(),
        rpc_addr: "127.0.0.1:27302".into(),
        ..self_desc.clone()
    };
    let victim_hash = victim_desc.descriptor_hash()?;
    let bad_batch = HeartbeatBatchRequest {
        entries: vec![
            HeartbeatItem {
                replica_id: replica_id(201),
                descriptor_hash: self_hash,
                descriptor: Some(self_desc.clone()),
                ..make_batch_item(0, false)
            },
            HeartbeatItem {
                replica_id: replica_id(202),
                descriptor_hash: victim_hash,
                descriptor: Some(victim_desc),
                ..make_batch_item(1, false)
            },
        ],
    };
    assert!(matches!(
        agent_cli.heartbeat_batch(&bad_batch),
        Err(model::Error::Unauthorized)
    ));
    // Zero Raft revision bump, zero registration of entry 0, zero descriptor caching of entry 0.
    assert_eq!(node.store().raft_meta().revision, rev_before);
    assert!(
        node.store()
            .find_agent_by_node_id("agent-auth-1")?
            .is_none()
    );
    let probe_cache = agent_cli.heartbeat_batch(&HeartbeatBatchRequest {
        entries: vec![HeartbeatItem {
            replica_id: replica_id(201),
            descriptor_hash: self_hash,
            descriptor: None,
            ..make_batch_item(0, false)
        }],
    })?;
    assert_eq!(probe_cache.missing_descriptors, vec![replica_id(201)]);

    // Replica ID hijack: `agent-auth-1` claims its own node_id with `victim`'s replica_id(202).
    let hijack = HeartbeatBatchRequest {
        entries: vec![HeartbeatItem {
            replica_id: replica_id(202),
            descriptor_hash: self_hash,
            descriptor: Some(self_desc),
            ..make_batch_item(0, false)
        }],
    };
    assert!(matches!(
        agent_cli.heartbeat_batch(&hijack),
        Err(model::Error::Unauthorized)
    ));
    assert_eq!(node.store().raft_meta().revision, rev_before);

    node.shutdown()
}
