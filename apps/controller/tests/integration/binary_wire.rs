use super::common::{
    ApiCaller, build_single_node_cluster, enroll_peer, mk_admin, replica_id, sample_agent_status,
    sample_heartbeat, watch_req,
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
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, TlsMode};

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
fn hot_path_routes_reject_json_fail_closed_while_json_routes_work() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-reject-json")?;
    let origin = cfg.advertise_addr.clone();
    let seeds = vec![origin.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (agent_cert, agent_kp, _) = enroll_peer(&admin, &seeds, PeerRole::Agent, "reject-agent")?;

    // Build a raw mTLS HTTP client to send application/json to the 3 hard-cut binary routes.
    let tls = pki::tls::client(
        init.ca_cert_pem.as_bytes(),
        agent_cert.cert_pem.as_bytes(),
        agent_kp.key_pem.as_bytes(),
    )?;
    let http = HttpClient::new(HttpClientConfig {
        tls: TlsMode::Custom(tls.http_config),
        https_only: true,
        ..HttpClientConfig::default()
    })
    .expect("http client");

    for path in [
        "/v1/ctrl/heartbeat",
        "/v1/ctrl/watch-delta",
        "/v1/ctrl/liveness-delta",
    ] {
        let req = HttpRequest::post(format!("{origin}{path}"))
            .header("content-type", "application/json")
            .expect("header")
            .body(b"{}".as_slice());
        let resp = http.send_blocking(req).expect("http request");
        assert!(
            matches!(resp.status.as_u16(), 400 | 415),
            "route {path} must reject application/json fail-closed with 400/415, got {}",
            resp.status.as_u16()
        );
    }

    // Defense-in-depth: direct handler invocation with application/json also fails closed (415).
    let api = ApiCaller::new(&node);
    let agent_peer = api.peer(PeerRole::Agent, "reject-agent");
    for path in [
        "/v1/ctrl/heartbeat",
        "/v1/ctrl/watch-delta",
        "/v1/ctrl/liveness-delta",
    ] {
        let resp = api.post(&agent_peer, path, "{}");
        assert_eq!(
            resp.status, 415,
            "direct handler for {path} must return 415"
        );
    }

    // External/admin JSON endpoints remain 100% functional.
    let disc = admin.watch_topology_delta(&watch_req(0))?;
    assert!(!disc.leader_addr.is_empty() && disc.full_snapshot.is_some());
    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.cluster_id, "bin-reject-json");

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

#[test]
fn same_group_batch_registers_both_followers_and_enforces_collective_gray_failure_budget()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-group-and-brake")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, relay_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "agent-00-relay")?;
    let api = ApiCaller::new(&node);

    // Register relay + 64 other nodes so `agent-00-relay` (index 0 in k=32 tree) has >= 2
    // authorized tree children (indices 32 and 64).
    let gid = ReplicaGroupId([0x77; 16]);
    let mut relay_st = sample_agent_status(
        replica_id(1),
        "agent-00-relay",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_400)),
        ReplicaRole::Primary,
        NodeState::Active,
    );
    relay_st.group_id = Some(gid);
    relay_cli.heartbeat(&sample_heartbeat(relay_st))?;

    for i in 0..64u8 {
        let mut st = sample_agent_status(
            replica_id(50 + i),
            &format!("node-{i:02}"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 27_500 + u16::from(i))),
            ReplicaRole::Standalone,
            NodeState::Active,
        );
        st.pool_id = "pool-a".into();
        let resp = api.post_heartbeat(
            &api.peer(PeerRole::Agent, &st.node_id),
            &sample_heartbeat(st),
        );
        assert_eq!(resp.status, 200);
    }

    let pos = relay_cli.tree_position(None)?;
    let children = &pos.position.as_ref().expect("pos").children_node_ids;
    assert!(
        children.len() >= 2,
        "need at least 2 authorized children for same-group batch test, got {}",
        children.len()
    );
    let parse_idx = |name: &str| -> u8 { name.strip_prefix("node-").unwrap().parse().unwrap() };
    let idx_a = parse_idx(&children[0]);
    let idx_b = parse_idx(&children[1]);

    // Build a single batch containing BOTH followers for group `gid`.
    let mk_follower_item = |idx: u8, state: NodeState| -> HeartbeatItem {
        let desc = NodeDescriptor {
            group_id: Some(gid),
            node_id: format!("node-{idx:02}"),
            pool_id: "pool-a".into(),
            rack: "rack-a".into(),
            rpc_addr: format!("127.0.0.1:{}", 27_500 + u16::from(idx)),
            metrics_addr: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
            version: "0.2.0".into(),
        };
        let hash = desc.descriptor_hash().unwrap();
        HeartbeatItem {
            replica_id: replica_id(50 + idx),
            descriptor_hash: hash,
            descriptor: Some(desc),
            node_state: state,
            role: ReplicaRole::Follower,
            last_term: 1,
            durable_order: 10,
            ..make_batch_item(idx, false)
        }
    };

    // Finding 3: Both followers in one batch tick must BOTH remain registered in `gid.members`.
    let join_reply = relay_cli.heartbeat_batch(&HeartbeatBatchRequest {
        entries: vec![
            mk_follower_item(idx_a, NodeState::Active),
            mk_follower_item(idx_b, NodeState::Active),
        ],
    })?;
    assert!(join_reply.missing_descriptors.is_empty());
    let grp = node.store().find_replica_group(gid)?.expect("group exists");
    assert_eq!(
        grp.members.len(),
        3,
        "primary + both followers must be registered"
    );
    assert!(grp.members.contains(&replica_id(1)));
    assert!(grp.members.contains(&replica_id(50 + idx_a)));
    assert!(grp.members.contains(&replica_id(50 + idx_b)));

    // Finding 4: Each of the 2 followers could degrade safely alone (leaving 2/3 >= quorum 2),
    // but both degrading together in one batch would drop the 3-node group below quorum (1/3 < 2).
    let degrade_reply = relay_cli.heartbeat_batch(&HeartbeatBatchRequest {
        entries: vec![
            mk_follower_item(idx_a, NodeState::Degraded),
            mk_follower_item(idx_b, NodeState::Degraded),
        ],
    })?;
    let degraded_count = degrade_reply
        .desired_states
        .iter()
        .filter(|d| d.desired_state == NodeState::Degraded)
        .count();
    assert_eq!(
        degraded_count, 1,
        "collective gray-failure brake must allow at most 1 member to degrade so 3-node quorum is preserved"
    );

    node.shutdown()
}

#[test]
fn oversized_covered_delta_falls_back_to_paged_resync_and_client_assembles_all_pages() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "bin-oversized-paged")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_, _, watch_cli) = enroll_peer(&admin, &seeds, PeerRole::Agent, "watch-paged-1")?;

    let st = sample_agent_status(
        replica_id(1),
        "watch-paged-1",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 27_601)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    let rev_before = watch_cli.heartbeat(&sample_heartbeat(st))?.revision;

    // Seed 360 agents with max-size labels (~24 KiB each => ~8.6 MiB > 8 MiB MAX_CTRL_FRAME_BYTES)
    // in a single Raft batch so `rev_before` IS covered by the delta ring, yet the covered delta
    // cannot fit in a single 8 MiB binary frame.
    let mut big_labels = std::collections::BTreeMap::new();
    let val_pad = "v".repeat(250);
    for l in 0..64u8 {
        big_labels.insert(format!("k-{l:02}-{}", "x".repeat(120)), val_pad.clone());
    }
    let total_heavy = 360u16;
    for chunk_start in (0..total_heavy).step_by(10) {
        let chunk_end = (chunk_start + 10).min(total_heavy);
        let mut cmds = Vec::with_capacity(usize::from(chunk_end - chunk_start));
        for i in chunk_start..chunk_end {
            let mut rid_bytes = [0u8; 16];
            rid_bytes[..2].copy_from_slice(&(i + 10).to_le_bytes());
            rid_bytes[15] = 0xAA;
            let rid = contracts::replication::ReplicaId(rid_bytes);
            cmds.push(ControllerCommand::UpsertAgent {
                record: Box::new(contracts::controller::AgentRecord {
                    replica_id: rid,
                    pool_id: "pool-big".into(),
                    node_id: format!("heavy-node-{i:04}"),
                    rack: "rack-0".into(),
                    rpc_addr: format!("127.0.0.1:{}", 30_000 + i),
                    metrics_addr: None,
                    role: ReplicaRole::Standalone,
                    node_state: NodeState::Active,
                    last_heartbeat_ms: 1_000,
                    last_status: None,
                    zone: Some("zone-a".into()),
                    media_class: Some("nvme".into()),
                    tier_role: Some("hot".into()),
                    labels: big_labels.clone(),
                    primary_affinity: Some(100),
                }),
            });
        }
        node.consensus()
            .propose(ControllerCommand::Batch { commands: cmds })
            .unwrap()
            .into_result()?;
    }

    // Verify raw page 0 from controller actually falls back to paged full resync (multi-frame).
    let api = ApiCaller::new(&node);
    let raw_req = binary_codec::encode_watch_topology_delta_request(&WatchTopologyDeltaRequest {
        since_revision: rev_before,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    let raw_resp = api.call_binary(
        &api.peer(PeerRole::Agent, "watch-paged-1"),
        "/v1/ctrl/watch-delta",
        raw_req,
    );
    assert_eq!(raw_resp.status, 200);
    let page0 = binary_codec::decode_watch_topology_delta_reply(&raw_resp.body)?;
    assert!(
        page0.next_snapshot_cursor.is_some(),
        "oversized covered delta must fall back to multi-page full resync"
    );
    assert!(
        page0.full_snapshot.as_ref().unwrap().agents.len() < usize::from(total_heavy) + 1,
        "page 0 must be a strict subset of the full cluster"
    );

    // Production ControllerClient::watch_topology_delta must consume continuation cursors across
    // all pages from a single revision and expose the complete assembled ClusterMapEpoch.
    let assembled = watch_cli.watch_topology_delta(&WatchTopologyDeltaRequest {
        since_revision: rev_before,
        wait_timeout_ms: 0,
        max_delta_entries: None,
        snapshot_cursor: None,
    })?;
    assert!(assembled.next_snapshot_cursor.is_none());
    let full = assembled
        .full_snapshot
        .as_ref()
        .expect("complete assembled snapshot");
    assert_eq!(full.agents.len(), usize::from(total_heavy) + 1);
    assert_eq!(full.revision, assembled.revision);

    node.shutdown()
}
