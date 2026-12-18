use super::*;
use crate::{
    agent::{MaintenanceKind, NodeState},
    controller::{
        AgentRecord, ClusterMapEpoch, ControlDomainRevisions, DesiredNodeState,
        HeartbeatBatchReply, HeartbeatBatchRequest, HeartbeatItem, MAX_CTRL_AGENTS_PER_FRAME,
        MAX_HEARTBEAT_BATCH, MAX_LIVENESS_NODES, NodeDescriptor, ReplicaGroupRecord,
        SnapshotResyncCursor, TopologyDelta, WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
        maintenance_kinds_to_mask, maintenance_mask_to_kinds,
    },
    replication::{
        AuthorityTerm, ErasureScheme, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole,
    },
};
use model::{
    Error,
    binary::{
        BinaryWriter, Magic, assert_rejects_legacy_json, assert_sealed_codec_contract,
        seal_versioned_frame,
    },
};
use std::collections::BTreeMap;

fn replica_id(n: u8) -> ReplicaId {
    let mut bytes = [0u8; 16];
    bytes[15] = n.max(1);
    ReplicaId(bytes)
}

fn group_id(n: u8) -> ReplicaGroupId {
    let mut bytes = [0u8; 16];
    bytes[0] = 0xAA;
    bytes[15] = n.max(1);
    ReplicaGroupId(bytes)
}

fn sample_descriptor(n: u8) -> NodeDescriptor {
    let mut labels = BTreeMap::new();
    labels.insert("env".into(), "prod".into());
    labels.insert("rack-slot".into(), format!("u{n}"));
    NodeDescriptor {
        group_id: Some(ReplicaGroupId([n.saturating_add(1); 16])),
        node_id: format!("agent-{n}"),
        pool_id: format!("pool-{n}"),
        rack: format!("rack-{}", n % 4),
        rpc_addr: format!("10.0.0.{n}:7000"),
        metrics_addr: Some(format!("10.0.0.{n}:9100")),
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels,
        primary_affinity: Some(100),
        version: "0.2.0".into(),
    }
}

fn sample_heartbeat_item(n: u8, include_descriptor: bool) -> HeartbeatItem {
    let desc = sample_descriptor(n);
    let descriptor_hash = desc.descriptor_hash().expect("descriptor hash");
    HeartbeatItem {
        replica_id: replica_id(n),
        descriptor_hash,
        descriptor: include_descriptor.then_some(desc),
        node_state: if n.is_multiple_of(3) {
            NodeState::Degraded
        } else {
            NodeState::Active
        },
        role: if n.is_multiple_of(2) {
            ReplicaRole::Primary
        } else {
            ReplicaRole::Follower
        },
        last_term: 10 + u64::from(n),
        durable_order: 5_000 + u64::from(n),
        in_flight_maintenance: maintenance_kinds_to_mask(&[
            MaintenanceKind::Scrub,
            MaintenanceKind::AutoSealer,
        ]),
        capacity_bytes: 16 * 1024 * 1024 * 1024,
        committed_bytes: 4 * 1024 * 1024 * 1024,
        memory_used_bytes: 512 * 1024 * 1024,
        memory_budget_bytes: 2 * 1024 * 1024 * 1024,
        activity_transactions: 12 + u32::from(n),
        activity_read_views: 5 + u32::from(n),
        activity_write_waiters: 1,
        activity_journal_waiters: 2,
        s3_fifo_hits_total: 100 + u64::from(n),
        quorum: n
            .is_multiple_of(2)
            .then(|| crate::controller::HeartbeatQuorum {
                fenced: false,
                draining: false,
                peers: vec![crate::replication::PeerStatus {
                    replica: replica_id(n + 1),
                    node: "peer".into(),
                    reachable: true,
                    durable_order: 5,
                }],
            }),
        reconcile_report: match n % 3 {
            0 => None,
            1 => Some(ReconcileReport::default()),
            _ => Some(ReconcileReport {
                stripes_scanned: 65,
                stripes_healthy: 64,
                stripes_degraded: u64::from(n % 2),
                ..ReconcileReport::default()
            }),
        },
    }
}

fn sample_group_record(n: u8, erasure: Option<ErasureScheme>) -> ReplicaGroupRecord {
    ReplicaGroupRecord {
        group_id: group_id(n),
        leader_replica: replica_id(1),
        term: AuthorityTerm(5),
        members: vec![replica_id(1), replica_id(2), replica_id(3)],
        erasure,
        last_promotion_ms: 1_700_000_000_123,
        sub_quorum_fail_closed: true,
    }
}

#[test]
fn maintenance_bitmask_roundtrip_and_fail_closed() {
    let kinds = [
        MaintenanceKind::AutoSealer,
        MaintenanceKind::Scrub,
        MaintenanceKind::VectorCompact,
    ];
    let mask = maintenance_kinds_to_mask(&kinds);
    assert_eq!(maintenance_mask_to_kinds(mask).unwrap(), kinds);
    assert!(matches!(
        maintenance_mask_to_kinds(0b1000_0000),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn watch_topology_delta_request_and_reply_contracts() {
    let hb_req = HeartbeatBatchRequest {
        entries: vec![
            sample_heartbeat_item(1, true),
            sample_heartbeat_item(2, false),
        ],
    };
    assert_sealed_codec_contract(
        &hb_req,
        Magic::CtrlHeartbeatBatchReq,
        encode_heartbeat_batch_request,
        decode_heartbeat_batch_request,
    );
    assert_rejects_legacy_json(decode_heartbeat_batch_request);

    let hb_rep = HeartbeatBatchReply {
        revision: 420,
        epoch: 12,
        server_time_ms: 1_700_000_001_000,
        domain_revisions: ControlDomainRevisions {
            topology: 420,
            limits: 11,
            policy: 22,
            quota: 33,
            shield: 44,
            hooks: 55,
        },
        desired_states: vec![DesiredNodeState {
            replica_id: replica_id(2),
            desired_state: NodeState::Draining,
        }],
        missing_descriptors: vec![replica_id(3), replica_id(4)],
    };
    assert_sealed_codec_contract(
        &hb_rep,
        Magic::CtrlHeartbeatBatchRep,
        encode_heartbeat_batch_reply,
        decode_heartbeat_batch_reply,
    );
    assert_rejects_legacy_json(decode_heartbeat_batch_reply);

    let paged_req = WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 1_000,
        max_delta_entries: Some(256),
        snapshot_cursor: Some(SnapshotResyncCursor {
            snapshot_revision: 100,
            agent_offset: 65_536,
            group_offset: 0,
            unavailable_offset: 0,
        }),
    };
    assert_sealed_codec_contract(
        &paged_req,
        Magic::CtrlWatchDeltaReq,
        encode_watch_topology_delta_request,
        decode_watch_topology_delta_request,
    );
    assert_rejects_legacy_json(decode_watch_topology_delta_request);

    let unchanged_reply = WatchTopologyDeltaReply {
        revision: 99,
        epoch: 4,
        leader_id: replica_id(1),
        leader_addr: "https://gamja-controller-0.gamja-system.svc.cluster.local:7443".into(),
        delta: None,
        full_snapshot: None,
        active_features: None,
        next_snapshot_cursor: None,
    };
    let unchanged_bytes = encode_watch_topology_delta_reply(&unchanged_reply).unwrap();
    assert!(
        unchanged_bytes.len() <= 80,
        "unchanged WatchTopologyDeltaReply must be <= 80 bytes, got {}",
        unchanged_bytes.len()
    );
    assert_rejects_legacy_json(decode_watch_topology_delta_reply);

    let delta = TopologyDelta {
        from_revision: 99,
        to_revision: 100,
        epoch: 4,
        upserted_agents: vec![minimal_agent_record(
            replica_id(1),
            "agent-1".into(),
            "10.0.0.1:7000".into(),
        )],
        removed_agents: vec![replica_id(9)],
        upserted_groups: vec![
            sample_group_record(1, Some(ErasureScheme::RS_2_1)),
            sample_group_record(2, Some(ErasureScheme::LRC_12_2_2)),
        ],
        removed_groups: vec![group_id(9)],
        unavailable_replicas: vec![replica_id(8)],
        requires_full_resync: false,
        delta_hash: [0u8; 32],
    }
    .with_computed_hash()
    .unwrap();
    let delta_reply = WatchTopologyDeltaReply {
        revision: 100,
        epoch: 4,
        leader_id: replica_id(1),
        leader_addr: "https://ctrl-1:7443".into(),
        delta: Some(delta),
        full_snapshot: None,
        active_features: Some(vec!["cluster_map_epoch_v1".into()]),
        next_snapshot_cursor: None,
    };
    assert_sealed_codec_contract(
        &delta_reply,
        Magic::CtrlWatchDeltaRep,
        encode_watch_topology_delta_reply,
        decode_watch_topology_delta_reply,
    );

    let full_reply = WatchTopologyDeltaReply {
        revision: 100,
        epoch: 4,
        leader_id: replica_id(1),
        leader_addr: "https://ctrl-1:7443".into(),
        delta: Some(
            TopologyDelta {
                from_revision: 0,
                to_revision: 100,
                epoch: 4,
                requires_full_resync: true,
                ..TopologyDelta::default()
            }
            .with_computed_hash()
            .unwrap(),
        ),
        full_snapshot: Some(ClusterMapEpoch {
            epoch: 4,
            revision: 100,
            min_term: 4,
            decision_group: Some(group_id(1)),
            agents: vec![minimal_agent_record(
                replica_id(1),
                "agent-1".into(),
                "10.0.0.1:7000".into(),
            )],
            replica_groups: vec![sample_group_record(1, None)],
            unavailable_replicas: vec![replica_id(5)],
        }),
        active_features: Some(vec!["cluster_map_epoch_v1".into()]),
        next_snapshot_cursor: None,
    };
    assert_sealed_codec_contract(
        &full_reply,
        Magic::CtrlWatchDeltaRep,
        encode_watch_topology_delta_reply,
        decode_watch_topology_delta_reply,
    );
}

#[test]
fn wrong_magic_and_oversized_counts_fail_closed() {
    let hb_bytes = encode_heartbeat_batch_request(&HeartbeatBatchRequest {
        entries: vec![sample_heartbeat_item(1, false)],
    })
    .unwrap();
    assert!(matches!(
        decode_heartbeat_batch_reply(&hb_bytes),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_watch_topology_delta_request(&hb_bytes),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_liveness_delta_request(&hb_bytes),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed frame claiming MAX_HEARTBEAT_BATCH + 1 entries.
    let oversized_hb = seal_versioned_frame(
        Magic::CtrlHeartbeatBatchReq.as_bytes(),
        super::HEARTBEAT_REQUEST_VERSION,
        WIRE_ENDIAN,
        16,
        |w: &mut BinaryWriter| {
            w.write_u32((MAX_HEARTBEAT_BATCH + 1) as u32, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_heartbeat_batch_request(&oversized_hb),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed frame claiming 0 heartbeat entries.
    let empty_hb = seal_versioned_frame(
        Magic::CtrlHeartbeatBatchReq.as_bytes(),
        super::HEARTBEAT_REQUEST_VERSION,
        WIRE_ENDIAN,
        16,
        |w: &mut BinaryWriter| {
            w.write_u32(0, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_heartbeat_batch_request(&empty_hb),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed liveness request exceeding MAX_LIVENESS_NODES.
    let oversized_liveness = seal_versioned_frame(
        Magic::CtrlLivenessDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        32,
        |w: &mut BinaryWriter| {
            w.write_u64(1_700_000_000_000, WIRE_ENDIAN);
            w.write_u32((MAX_LIVENESS_NODES + 1) as u32, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_liveness_delta_request(&oversized_liveness),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed watch delta request exceeding MAX_CTRL_AGENTS_PER_FRAME.
    let oversized_watch_req = seal_versioned_frame(
        Magic::CtrlWatchDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        32,
        |w: &mut BinaryWriter| {
            w.write_u64(1, WIRE_ENDIAN);
            w.write_u64(1_000, WIRE_ENDIAN);
            w.write_u8(1);
            w.write_u32((MAX_CTRL_AGENTS_PER_FRAME + 1) as u32, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_watch_topology_delta_request(&oversized_watch_req),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn descriptor_hash_mismatch_rejected() {
    let mut item = sample_heartbeat_item(1, true);
    item.descriptor_hash ^= 1;
    assert!(matches!(item.validate(), Err(Error::InvalidArgument(_))));
}

fn minimal_agent_record(rid: ReplicaId, node_id: String, rpc_addr: String) -> AgentRecord {
    AgentRecord {
        replica_id: rid,
        pool_id: "p1".into(),
        node_id,
        rack: "r1".into(),
        rpc_addr,
        metrics_addr: None,
        role: ReplicaRole::Follower,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_700_000_000_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    }
}

fn minimal_group_record(group_id: ReplicaGroupId, leader: ReplicaId) -> ReplicaGroupRecord {
    ReplicaGroupRecord {
        group_id,
        leader_replica: leader,
        term: AuthorityTerm(2),
        members: vec![leader],
        erasure: None,
        last_promotion_ms: 1_700_000_000_000,
        sub_quorum_fail_closed: false,
    }
}

#[test]
fn paginated_full_resync_100k_agents_and_groups_within_frame_bound() {
    const SCALE_NODES: usize = 100_000;
    const SCALE_GROUPS: usize = 100_000;
    const SCALE_UNAVAIL: usize = 1_024;

    let mut agents = Vec::with_capacity(SCALE_NODES);
    for i in 0..SCALE_NODES {
        let mut rid = [0u8; 16];
        rid[12..16].copy_from_slice(&((i as u32) + 1).to_be_bytes());
        agents.push(minimal_agent_record(
            ReplicaId(rid),
            format!("n-{i}"),
            "10.0.0.1:8080".into(),
        ));
    }
    let mut replica_groups = Vec::with_capacity(SCALE_GROUPS);
    for (i, agent) in agents.iter().enumerate().take(SCALE_GROUPS) {
        let mut gid = [0u8; 16];
        gid[12..16].copy_from_slice(&((i as u32) + 1).to_be_bytes());
        replica_groups.push(minimal_group_record(ReplicaGroupId(gid), agent.replica_id));
    }
    let unavailable_replicas: Vec<ReplicaId> = agents
        .iter()
        .take(SCALE_UNAVAIL)
        .map(|a| a.replica_id)
        .collect();

    let full_reply = WatchTopologyDeltaReply {
        revision: 500_000,
        epoch: 42,
        leader_id: replica_id(1),
        leader_addr: "https://127.0.0.1:7443".into(),
        delta: Some(TopologyDelta {
            from_revision: 0,
            to_revision: 500_000,
            epoch: 42,
            requires_full_resync: true,
            ..TopologyDelta::default()
        }),
        full_snapshot: Some(ClusterMapEpoch {
            epoch: 42,
            revision: 500_000,
            min_term: 42,
            decision_group: None,
            agents,
            replica_groups,
            unavailable_replicas,
        }),
        active_features: Some(vec!["cluster_map_epoch_v1".into()]),
        next_snapshot_cursor: None,
    };

    let mut cursor = None;
    let mut page_count = 0usize;
    let mut assembler = FullResyncAssembler::new();
    let reassembled = loop {
        let (frame, next_cursor) = encode_full_resync_page(&full_reply, cursor).unwrap();
        assert!(
            frame.len() <= MAX_CTRL_FRAME_BYTES,
            "page {page_count} exceeded MAX_CTRL_FRAME_BYTES: {}",
            frame.len()
        );
        page_count += 1;
        let decoded = decode_watch_topology_delta_reply(&frame).unwrap();
        assert_eq!(decoded.next_snapshot_cursor, next_cursor);
        assert_eq!(decoded.active_features, full_reply.active_features);
        if let Some(done) = assembler.push_reply(decoded).unwrap() {
            assert!(next_cursor.is_none());
            break done;
        }
        assert!(next_cursor.is_some());
        cursor = next_cursor;
    };

    assert!(
        page_count >= 2,
        "100k agents + 100k groups must span multiple bounded frames, got {page_count}"
    );
    let expected = full_reply.full_snapshot.unwrap();
    assert_eq!(reassembled.revision, expected.revision);
    assert_eq!(reassembled.epoch, expected.epoch);
    assert_eq!(reassembled.min_term, expected.min_term);
    assert_eq!(reassembled.agents.len(), SCALE_NODES);
    assert_eq!(reassembled.replica_groups.len(), SCALE_GROUPS);
    assert_eq!(reassembled.unavailable_replicas.len(), SCALE_UNAVAIL);
    assert_eq!(reassembled.agents[0], expected.agents[0]);
    assert_eq!(
        reassembled.agents[SCALE_NODES - 1],
        expected.agents[SCALE_NODES - 1]
    );
    assert_eq!(
        reassembled.replica_groups[SCALE_GROUPS - 1],
        expected.replica_groups[SCALE_GROUPS - 1]
    );
}
