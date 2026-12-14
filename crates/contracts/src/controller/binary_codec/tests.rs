use super::*;
use crate::{
    agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    },
    controller::{
        AgentRecord, AggregatedLivenessReport, CTRL_BINARY_CONTENT_TYPE, ClusterMapEpoch,
        ControlDomainRevisions, DesiredNodeState, HeartbeatBatchReply, HeartbeatBatchRequest,
        HeartbeatItem, LivenessDeltaReply, MAX_CTRL_AGENTS_PER_FRAME, MAX_HEARTBEAT_BATCH,
        MAX_LIVENESS_NODES, NodeDescriptor, ReplicaGroupRecord, SnapshotResyncCursor,
        TopologyDelta, WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
        maintenance_kinds_to_mask, maintenance_mask_to_kinds,
    },
    replication::{
        AuthorityTerm, AutoSealStats, BrakeReason, ErasureScheme, OrphanShardGcStats, PeerStatus,
        ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus,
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

fn sample_agent_record(n: u8, with_status: bool) -> AgentRecord {
    let mut labels = BTreeMap::new();
    labels.insert("tier".into(), "nvme".into());
    let last_status = with_status.then(|| AgentStatus {
        replica_id: replica_id(n),
        pool_id: format!("pool-{n}"),
        node_id: format!("agent-{n}"),
        rack: "rack-a".into(),
        node_state: NodeState::Active,
        role: ReplicaRole::Primary,
        group_id: Some(group_id(1)),
        last_term: AuthorityTerm(7),
        last_order: 100,
        committed_order: 99,
        applied_order: 98,
        generation: 3,
        uptime_secs: 86_400,
        version: "0.6.0".into(),
        disk: DiskGcStats {
            capacity_bytes: 1_000_000,
            committed_bytes: 500_000,
            reusable_bytes: 100_000,
            unallocated_bytes: 400_000,
            append_only: false,
            oldest_pinned_snapshot_age_secs: 60,
            pending_free_segments: 2,
            gc_runs_total: 10,
            gc_reclaimed_bytes_total: 250_000,
            gc_adaptive_threshold_percent: 75,
        },
        memory: ElasticMemoryStats {
            budget_bytes: 1_048_576,
            used_bytes: 524_288,
            peak_bytes: 600_000,
            cache_bytes: 262_144,
            rss_bytes: Some(700_000),
            s3_fifo_small_entries: 10,
            s3_fifo_main_entries: 50,
            s3_fifo_ghost_entries: 20,
            s3_fifo_hits_total: 900,
            s3_fifo_misses_total: 100,
            s3_fifo_promotions_total: 40,
            elastic_reclaims_total: 2,
            elastic_reclaimed_bytes_total: 65_536,
            memory_denials_total: 0,
        },
        replication: Some(ReplicationStatus {
            role: ReplicaRole::Primary,
            group: group_id(1),
            replica: replica_id(n),
            term: AuthorityTerm(7),
            committed_order: 99,
            applied_order: 98,
            fenced: false,
            peers: vec![PeerStatus {
                replica: replica_id(n + 1),
                node: format!("agent-{}", n + 1),
                reachable: true,
                durable_order: 99,
            }],
            local_shards: 12,
            local_shard_bytes: 4_096,
            stripe_manifests: 4,
            last_reconcile: Some(ReconcileReport {
                stripes_scanned: 4,
                stripes_healthy: 4,
                stripes_degraded: 0,
                stripes_unrecoverable: 0,
                stripes_repaired: 0,
                shards_repaired: 0,
                corrupt_shards_healed: 0,
                bytes_repaired: 0,
                brake_triggered: Some(BrakeReason::ClusterUnhealthyRatioExceeded {
                    unhealthy_nodes: 2,
                    total_nodes: 3,
                    limit_bps: 3334,
                }),
            }),
            auto_seal: AutoSealStats {
                sealed_segments_total: 5,
                sealed_bytes_total: 320_000,
                skipped_insufficient_domains_total: 0,
                errors_total: 0,
                last_seal_unix_ms: 1_700_000_000_000,
            },
            orphan_gc: OrphanShardGcStats {
                pending_deletes: 1,
                deleted_remote_shards_total: 3,
                deleted_local_orphans_total: 2,
                reclaimed_shard_bytes_total: 16_384,
                reverse_scrub_runs_total: 4,
            },
        }),
        activity: StoreActivity {
            transactions: 4,
            journal_appends: 2,
            journal_waiters: 1,
            read_views: 8,
            write_waiters: 0,
            draining: false,
        },
        rpc_addr: format!("10.0.0.{n}:7000"),
        metrics_addr: Some(format!("10.0.0.{n}:9100")),
        in_flight_maintenance: vec![MaintenanceKind::Scrub],
    });
    AgentRecord {
        replica_id: replica_id(n),
        pool_id: format!("pool-{n}"),
        node_id: format!("agent-{n}"),
        rack: "rack-a".into(),
        rpc_addr: format!("10.0.0.{n}:7000"),
        metrics_addr: Some(format!("10.0.0.{n}:9100")),
        role: ReplicaRole::Primary,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_700_000_000_000,
        last_status,
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels,
        primary_affinity: Some(100),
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
fn ctrl_binary_content_type_matches_contract() {
    assert_eq!(CTRL_BINARY_CONTENT_TYPE, "application/vnd.gamja.ctrl+bin");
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
fn heartbeat_batch_request_contract_k1_and_k64() {
    let single_with_desc = HeartbeatBatchRequest {
        entries: vec![sample_heartbeat_item(1, true)],
    };
    assert_sealed_codec_contract(
        &single_with_desc,
        Magic::CtrlHeartbeatBatchReq,
        encode_heartbeat_batch_request,
        decode_heartbeat_batch_request,
    );
    assert_rejects_legacy_json(decode_heartbeat_batch_request);

    let single_steady = HeartbeatBatchRequest {
        entries: vec![sample_heartbeat_item(1, false)],
    };
    assert_sealed_codec_contract(
        &single_steady,
        Magic::CtrlHeartbeatBatchReq,
        encode_heartbeat_batch_request,
        decode_heartbeat_batch_request,
    );

    let batch_64 = HeartbeatBatchRequest {
        entries: (1..=64u8)
            .map(|i| sample_heartbeat_item(i, i.is_multiple_of(8)))
            .collect(),
    };
    assert_sealed_codec_contract(
        &batch_64,
        Magic::CtrlHeartbeatBatchReq,
        encode_heartbeat_batch_request,
        decode_heartbeat_batch_request,
    );
}

#[test]
fn heartbeat_reconcile_report_presence_roundtrip_and_distinct_wire_encoding() {
    let mut absent = sample_heartbeat_item(2, false);
    absent.reconcile_report = None;
    let mut zero = absent.clone();
    zero.reconcile_report = Some(ReconcileReport::default());
    let mut nonzero = absent.clone();
    nonzero.reconcile_report = Some(ReconcileReport {
        stripes_scanned: 50,
        stripes_healthy: 48,
        stripes_degraded: 2,
        ..ReconcileReport::default()
    });

    let absent_bytes = encode_heartbeat_batch_request(&HeartbeatBatchRequest {
        entries: vec![absent.clone()],
    })
    .expect("encode absent");
    let zero_bytes = encode_heartbeat_batch_request(&HeartbeatBatchRequest {
        entries: vec![zero.clone()],
    })
    .expect("encode zero");
    let nonzero_bytes = encode_heartbeat_batch_request(&HeartbeatBatchRequest {
        entries: vec![nonzero.clone()],
    })
    .expect("encode nonzero");

    assert_ne!(
        absent_bytes, zero_bytes,
        "absent and explicit zero-count reconcile reports must have distinct wire encodings"
    );
    assert_eq!(
        decode_heartbeat_batch_request(&absent_bytes)
            .expect("decode absent")
            .entries[0]
            .reconcile_report,
        None
    );
    assert_eq!(
        decode_heartbeat_batch_request(&zero_bytes)
            .expect("decode zero")
            .entries[0]
            .reconcile_report,
        Some(ReconcileReport::default())
    );
    assert_eq!(
        decode_heartbeat_batch_request(&nonzero_bytes)
            .expect("decode nonzero")
            .entries[0]
            .reconcile_report,
        nonzero.reconcile_report
    );
}

#[test]
fn heartbeat_batch_reply_contract() {
    let reply = HeartbeatBatchReply {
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
        &reply,
        Magic::CtrlHeartbeatBatchRep,
        encode_heartbeat_batch_reply,
        decode_heartbeat_batch_reply,
    );
    assert_rejects_legacy_json(decode_heartbeat_batch_reply);
}

#[test]
fn watch_topology_delta_request_and_reply_contracts() {
    let req = WatchTopologyDeltaRequest {
        since_revision: 99,
        wait_timeout_ms: 5_000,
        max_delta_entries: Some(256),
        snapshot_cursor: None,
    };
    assert_sealed_codec_contract(
        &req,
        Magic::CtrlWatchDeltaReq,
        encode_watch_topology_delta_request,
        decode_watch_topology_delta_request,
    );
    let paged_req = WatchTopologyDeltaRequest {
        since_revision: 0,
        wait_timeout_ms: 1_000,
        max_delta_entries: None,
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
        leader_addr: String::new(),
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
    assert_sealed_codec_contract(
        &unchanged_reply,
        Magic::CtrlWatchDeltaRep,
        encode_watch_topology_delta_reply,
        decode_watch_topology_delta_reply,
    );
    assert_rejects_legacy_json(decode_watch_topology_delta_reply);

    // Realistic controller metadata with nonzero leader_id and advertised URL must still fit <= 80B.
    for addr in [
        "https://127.0.0.1:7443",
        "https://gamja-controller-0.gamja-system.svc.cluster.local:7443",
    ] {
        let ctrl_unchanged = WatchTopologyDeltaReply {
            revision: 99,
            epoch: 4,
            leader_id: replica_id(1),
            leader_addr: addr.into(),
            delta: None,
            full_snapshot: None,
            active_features: None,
            next_snapshot_cursor: None,
        };
        let bytes = encode_watch_topology_delta_reply(&ctrl_unchanged).unwrap();
        assert!(
            bytes.len() <= 80,
            "unchanged reply with leader_addr={addr} must be <= 80 bytes, got {}",
            bytes.len()
        );
        let decoded = decode_watch_topology_delta_reply(&bytes).unwrap();
        assert_eq!(decoded.revision, 99);
        assert_eq!(decoded.epoch, 4);
        assert_eq!(decoded.leader_id, replica_id(1));
        assert!(decoded.delta.is_none());
        assert!(decoded.full_snapshot.is_none());

        // Controller's unchanged watch path emits an empty no-op TopologyDelta at (rev, epoch).
        let ctrl_noop_delta = WatchTopologyDeltaReply {
            revision: 99,
            epoch: 4,
            leader_id: replica_id(1),
            leader_addr: addr.into(),
            delta: Some(TopologyDelta {
                from_revision: 99,
                to_revision: 99,
                epoch: 4,
                ..TopologyDelta::default()
            }),
            full_snapshot: None,
            active_features: None,
            next_snapshot_cursor: None,
        };
        let noop_bytes = encode_watch_topology_delta_reply(&ctrl_noop_delta).unwrap();
        assert!(
            noop_bytes.len() <= 80,
            "noop-delta reply with leader_addr={addr} must be <= 80 bytes, got {}",
            noop_bytes.len()
        );
        assert_eq!(noop_bytes, bytes);
    }

    let delta = TopologyDelta {
        from_revision: 99,
        to_revision: 100,
        epoch: 4,
        upserted_agents: vec![sample_agent_record(1, true)],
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
        active_features: Some(vec![crate::controller::BRANCH_FRAME_V2.into()]),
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
            agents: vec![sample_agent_record(1, false)],
            replica_groups: vec![sample_group_record(1, None)],
            unavailable_replicas: vec![replica_id(5)],
        }),
        active_features: Some(vec![crate::controller::BRANCH_FRAME_V2.into()]),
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
fn liveness_delta_request_and_reply_contracts() {
    let report = AggregatedLivenessReport {
        reported_at_ms: 1_700_000_002_000,
        dead_nodes: vec!["agent-dead-1".into()],
        alive_nodes: vec!["agent-1".into(), "agent-2".into()],
        degraded_nodes: vec!["agent-3".into()],
    };
    assert_sealed_codec_contract(
        &report,
        Magic::CtrlLivenessDeltaReq,
        encode_liveness_delta_request,
        decode_liveness_delta_request,
    );
    assert_rejects_legacy_json(decode_liveness_delta_request);

    let reply = LivenessDeltaReply {
        revision: 101,
        epoch: 5,
        accepted_alive: 2,
        transitions_committed: 1,
    };
    assert_sealed_codec_contract(
        &reply,
        Magic::CtrlLivenessDeltaRep,
        encode_liveness_delta_reply,
        decode_liveness_delta_reply,
    );
    assert_rejects_legacy_json(decode_liveness_delta_reply);
}

#[test]
fn topology_delta_hash_determinism_and_tamper_rejection() {
    let delta_a = TopologyDelta {
        from_revision: 10,
        to_revision: 11,
        epoch: 2,
        upserted_agents: vec![sample_agent_record(1, false)],
        ..TopologyDelta::default()
    }
    .with_computed_hash()
    .unwrap();
    let delta_b = delta_a.clone().with_computed_hash().unwrap();
    assert_eq!(delta_a.delta_hash, delta_b.delta_hash);
    assert_ne!(delta_a.delta_hash, [0u8; 32]);
    delta_a.verify_delta_hash().unwrap();

    let mut tampered = delta_a.clone();
    tampered.epoch = 3;
    assert!(matches!(
        tampered.verify_delta_hash(),
        Err(Error::Corruption(_))
    ));
    let bad_reply = WatchTopologyDeltaReply {
        revision: 11,
        epoch: 3,
        leader_id: replica_id(1),
        leader_addr: String::new(),
        delta: Some(tampered),
        full_snapshot: None,
        active_features: None,
        next_snapshot_cursor: None,
    };
    assert!(matches!(
        encode_watch_topology_delta_reply(&bad_reply),
        Err(Error::InvalidArgument(_))
    ));

    // Encoding a controller-built delta with default all-zero hash must populate a verified digest.
    let unhashed = TopologyDelta {
        from_revision: 10,
        to_revision: 11,
        epoch: 2,
        upserted_agents: vec![sample_agent_record(1, false)],
        ..TopologyDelta::default()
    };
    assert_eq!(unhashed.delta_hash, [0u8; 32]);
    let reply_with_default_hash = WatchTopologyDeltaReply {
        revision: 11,
        epoch: 2,
        leader_id: replica_id(1),
        leader_addr: "https://127.0.0.1:7443".into(),
        delta: Some(unhashed.clone()),
        full_snapshot: None,
        active_features: None,
        next_snapshot_cursor: None,
    };
    let encoded = encode_watch_topology_delta_reply(&reply_with_default_hash).unwrap();
    let decoded = decode_watch_topology_delta_reply(&encoded).unwrap();
    let decoded_delta = decoded.delta.unwrap();
    assert_ne!(decoded_delta.delta_hash, [0u8; 32]);
    assert_eq!(
        decoded_delta.delta_hash,
        unhashed.compute_delta_hash().unwrap()
    );
    decoded_delta.verify_delta_hash().unwrap();

    // Forged valid frames with all-zero or wrong delta_hash must fail closed on decode.
    for forged_hash in [[0u8; 32], [0xAAu8; 32]] {
        let forged_frame = seal_versioned_frame(
            Magic::CtrlWatchDeltaRep.as_bytes(),
            super::WATCH_REPLY_VERSION,
            WIRE_ENDIAN,
            128,
            |w: &mut BinaryWriter| {
                w.write_u8(1 << 0); // WATCH_REPLY_FLAG_HAS_DELTA
                w.write_u64(11, WIRE_ENDIAN);
                w.write_u64(2, WIRE_ENDIAN);
                w.write_bytes(&forged_hash);
                w.write_u64(10, WIRE_ENDIAN); // from_revision
                w.write_u64(11, WIRE_ENDIAN); // to_revision
                w.write_u64(2, WIRE_ENDIAN); // epoch
                w.write_bool(false); // requires_full_resync
                w.write_u32(0, WIRE_ENDIAN); // upserted_agents
                w.write_u32(0, WIRE_ENDIAN); // removed_agents
                w.write_u32(0, WIRE_ENDIAN); // upserted_groups
                w.write_u32(0, WIRE_ENDIAN); // removed_groups
                w.write_u32(0, WIRE_ENDIAN); // unavailable_replicas
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(
            decode_watch_topology_delta_reply(&forged_frame),
            Err(Error::Corruption(_))
        ));
    }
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
        super::heartbeat::HEARTBEAT_REQUEST_VERSION,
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
        super::heartbeat::HEARTBEAT_REQUEST_VERSION,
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

#[test]
fn paginated_full_resync_100k_agents_and_groups_within_frame_bound() {
    const SCALE_NODES: usize = 100_000;
    const SCALE_GROUPS: usize = 100_000;
    const SCALE_UNAVAIL: usize = 1_024;

    let mut agents = Vec::with_capacity(SCALE_NODES);
    for i in 0..SCALE_NODES {
        let mut rid = [0u8; 16];
        rid[12..16].copy_from_slice(&((i as u32) + 1).to_be_bytes());
        agents.push(AgentRecord {
            replica_id: ReplicaId(rid),
            pool_id: "p1".into(),
            node_id: format!("n-{i}"),
            rack: "r1".into(),
            rpc_addr: "10.0.0.1:8080".into(),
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
        });
    }
    let mut replica_groups = Vec::with_capacity(SCALE_GROUPS);
    for (i, agent) in agents.iter().enumerate().take(SCALE_GROUPS) {
        let mut gid = [0u8; 16];
        gid[12..16].copy_from_slice(&((i as u32) + 1).to_be_bytes());
        let leader = agent.replica_id;
        replica_groups.push(ReplicaGroupRecord {
            group_id: ReplicaGroupId(gid),
            leader_replica: leader,
            term: AuthorityTerm(2),
            members: vec![leader],
            erasure: None,
            last_promotion_ms: 1_700_000_000_000,
            sub_quorum_fail_closed: false,
        });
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
        active_features: Some(vec![crate::controller::BRANCH_FRAME_V2.into()]),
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

#[test]
fn full_resync_assembler_leaves_state_unchanged_on_rejected_continuation() {
    let make_agent = |id: u8| AgentRecord {
        replica_id: replica_id(id),
        pool_id: "p1".into(),
        node_id: format!("n-{id}"),
        rack: "r1".into(),
        rpc_addr: format!("10.0.0.{id}:8080"),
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
    };
    let make_group = |id: u8, leader: ReplicaId| ReplicaGroupRecord {
        group_id: ReplicaGroupId([id; 16]),
        leader_replica: leader,
        term: AuthorityTerm(2),
        members: vec![leader],
        erasure: None,
        last_promotion_ms: 1_700_000_000_000,
        sub_quorum_fail_closed: false,
    };
    let make_reply = |revision: u64,
                      epoch: u64,
                      agents: Vec<AgentRecord>,
                      replica_groups: Vec<ReplicaGroupRecord>,
                      unavailable_replicas: Vec<ReplicaId>,
                      next_snapshot_cursor: Option<SnapshotResyncCursor>| {
        WatchTopologyDeltaReply {
            revision,
            epoch,
            leader_id: replica_id(1),
            leader_addr: "https://127.0.0.1:7443".into(),
            delta: None,
            full_snapshot: Some(ClusterMapEpoch {
                epoch,
                revision,
                min_term: epoch,
                decision_group: None,
                agents,
                replica_groups,
                unavailable_replicas,
            }),
            active_features: None,
            next_snapshot_cursor,
        }
    };

    let source = ClusterMapEpoch {
        epoch: 7,
        revision: 120,
        min_term: 7,
        decision_group: None,
        agents: vec![make_agent(1), make_agent(2), make_agent(3)],
        replica_groups: vec![make_group(10, replica_id(1)), make_group(11, replica_id(2))],
        unavailable_replicas: vec![replica_id(2), replica_id(3)],
    };

    let mut assembler = FullResyncAssembler::new();

    // Rejecting the first page on invalid continuation cursor must not initialize assembly state.
    let bad_first_page = make_reply(
        999,
        99,
        vec![make_agent(9)],
        Vec::new(),
        Vec::new(),
        Some(SnapshotResyncCursor {
            snapshot_revision: 999,
            agent_offset: 2,
            group_offset: 0,
            unavailable_offset: 0,
        }),
    );
    assert!(matches!(
        assembler.push_reply(bad_first_page),
        Err(Error::Corruption(_))
    ));

    // Page 1 succeeds with a different revision/epoch, proving the failed first page left no state.
    let page1_cursor = SnapshotResyncCursor {
        snapshot_revision: source.revision,
        agent_offset: 2,
        group_offset: 0,
        unavailable_offset: 0,
    };
    let page1 = make_reply(
        source.revision,
        source.epoch,
        source.agents[0..2].to_vec(),
        Vec::new(),
        Vec::new(),
        Some(page1_cursor),
    );
    assert_eq!(assembler.push_reply(page1).unwrap(), None);

    // Rejected Page 2 variants must leave the accumulator untouched:
    // (a) continuation cursor count mismatch
    let bad_count_page2 = make_reply(
        source.revision,
        source.epoch,
        source.agents[2..3].to_vec(),
        source.replica_groups[0..1].to_vec(),
        Vec::new(),
        Some(SnapshotResyncCursor {
            snapshot_revision: source.revision,
            agent_offset: 3,
            group_offset: 99,
            unavailable_offset: 0,
        }),
    );
    assert!(matches!(
        assembler.push_reply(bad_count_page2),
        Err(Error::Corruption(_))
    ));

    // (b) continuation cursor revision mismatch
    let bad_rev_page2 = make_reply(
        source.revision,
        source.epoch,
        source.agents[2..3].to_vec(),
        source.replica_groups[0..1].to_vec(),
        Vec::new(),
        Some(SnapshotResyncCursor {
            snapshot_revision: source.revision + 1,
            agent_offset: 3,
            group_offset: 1,
            unavailable_offset: 0,
        }),
    );
    assert!(matches!(
        assembler.push_reply(bad_rev_page2),
        Err(Error::Corruption(_))
    ));

    // (c) zero forward progress
    let no_progress_page2 = make_reply(
        source.revision,
        source.epoch,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Some(page1_cursor),
    );
    assert!(matches!(
        assembler.push_reply(no_progress_page2),
        Err(Error::Corruption(_))
    ));

    // (d) overflowing MAX_FULL_RESYNC_RECORDS
    let overflow_page2 = make_reply(
        source.revision,
        source.epoch,
        Vec::new(),
        Vec::new(),
        vec![replica_id(9); crate::controller::MAX_FULL_RESYNC_RECORDS + 1],
        None,
    );
    assert!(matches!(
        assembler.push_reply(overflow_page2),
        Err(Error::Corruption(_))
    ));

    // Retry Page 2 with the valid continuation cursor; this fails if any rejected page mutated state.
    let valid_page2 = make_reply(
        source.revision,
        source.epoch,
        source.agents[2..3].to_vec(),
        source.replica_groups[0..1].to_vec(),
        Vec::new(),
        Some(SnapshotResyncCursor {
            snapshot_revision: source.revision,
            agent_offset: 3,
            group_offset: 1,
            unavailable_offset: 0,
        }),
    );
    assert_eq!(assembler.push_reply(valid_page2).unwrap(), None);

    // Final Page 3 completes the snapshot and matches the source exactly.
    let final_page3 = make_reply(
        source.revision,
        source.epoch,
        Vec::new(),
        source.replica_groups[1..2].to_vec(),
        source.unavailable_replicas.clone(),
        None,
    );
    let reassembled = assembler
        .push_reply(final_page3)
        .unwrap()
        .expect("final page completes full resync");
    assert_eq!(reassembled, source);
}
