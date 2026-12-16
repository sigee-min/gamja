use super::*;
use crate::agent::{
    AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
};
use crate::replication::{
    AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaGroupId, ReplicaId, ReplicaRole,
};
use std::collections::BTreeMap;

fn json_roundtrip<
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
>(
    val: &T,
) {
    let raw = serde_json::to_string(val).unwrap();
    assert_eq!(&serde_json::from_str::<T>(&raw).unwrap(), val);
}

#[test]
fn audit_hash_chain_detects_tampering_and_gaps() -> Result<()> {
    let mk = |seq, prev_hash, action: &str, detail: &str| {
        let mut e = AuditEntry {
            seq,
            timestamp_ms: 1_700_000_000_000 + seq * 1000,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: action.into(),
            target: "agent-1".into(),
            confirmation_digest: Some("abc".into()),
            outcome: "ok".into(),
            detail: detail.into(),
            prev_hash,
            entry_hash: [0; 32],
        };
        e.entry_hash = e.compute_hash();
        e
    };
    let e1 = mk(1, [0; 32], "join_token_issue", "issued");
    crate::test_support::assert_required_keys(&e1, &["detail"], &[]);
    let e2 = mk(2, e1.entry_hash, "gc_trigger", "reclaimed 64MiB");
    verify_audit_chain(&[e1.clone(), e2.clone()], Some([0; 32]))?;

    let mut tampered = e2.clone();
    tampered.detail = "reclaimed 0MiB".into();
    assert!(matches!(
        verify_audit_chain(&[e1.clone(), tampered], Some([0; 32])),
        Err(Error::Corruption(_))
    ));

    let mut gap = e2;
    gap.seq = 3;
    gap.entry_hash = gap.compute_hash();
    assert!(matches!(
        verify_audit_chain(&[e1, gap], Some([0; 32])),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn controller_and_scale_dtos_validate_and_roundtrip() -> Result<()> {
    JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    }
    .validate()?;
    assert!(
        JoinTokenSpec {
            role: PeerRole::Agent,
            node_hint: None,
            ttl_secs: 0,
            max_uses: 1
        }
        .validate()
        .is_err()
    );

    let mut pubkey = vec![0x04; P256_UNCOMPRESSED_PUBKEY_LEN];
    let mut enroll = EnrollRequest {
        token_id: [1; 16],
        secret: [2; 16],
        node_id: "gw-s3-1".into(),
        dns_names: vec!["gw-s3-1.local".into()],
        ip_addrs: vec!["127.0.0.1".into()],
        pubkey_sec1: pubkey.clone(),
        pop_signature: vec![0x30; 70],
    };
    enroll.validate()?;
    pubkey[0] = 0x02;
    enroll.pubkey_sec1 = pubkey;
    assert!(enroll.validate().is_err());

    validate_request_id("req-abc_123:01.test")?;
    assert!(validate_request_id("").is_err());
    assert!(validate_request_id("bad space").is_err());
    assert!(validate_request_id(&"x".repeat(MAX_REQUEST_ID_BYTES + 1)).is_err());
    let tid1 = derive_join_token_id("req-join-1")?;
    let tid2 = derive_join_token_id("req-join-1")?;
    let tid3 = derive_join_token_id("req-join-2")?;
    assert_ne!(tid1, [0u8; 16]);
    assert_eq!(tid1, tid2);
    assert_ne!(tid1, tid3);

    let (group_id, target_replica) = (ReplicaGroupId([0xaa; 16]), ReplicaId([0xbb; 16]));
    let mut fr = ForceRecoverRequest {
        group_id,
        target_replica,
        confirm_subquorum_recovery: false,
        actor: "ops".into(),
        reason: "break glass".into(),
    };
    assert!(fr.validate().is_err());
    fr.confirm_subquorum_recovery = true;
    fr.validate()?;

    let rec = ReplicaGroupRecord {
        group_id,
        leader_replica: target_replica,
        term: AuthorityTerm(2),
        members: vec![target_replica],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    assert!(!rec.sub_quorum_fail_closed);
    crate::test_support::assert_required_keys(&rec, &["sub_quorum_fail_closed"], &[]);
    rec.validate()?;

    let labels = BTreeMap::from([("rack".into(), "rack-a1".into())]);
    let replica_id = ReplicaId([1u8; 16]);
    let status = AgentStatus {
        replica_id,
        pool_id: "pool-1".into(),
        node_id: "node-1".into(),
        rack: "rack-a1".into(),
        node_state: NodeState::Degraded,
        role: ReplicaRole::Primary,
        group_id: Some(ReplicaGroupId([2u8; 16])),
        last_term: AuthorityTerm(1),
        last_order: 10,
        committed_order: 10,
        applied_order: 10,
        generation: 1,
        uptime_secs: 60,
        version: "0.1.0".into(),
        disk: DiskGcStats::default(),
        memory: ElasticMemoryStats::default(),
        replication: None,
        activity: StoreActivity::default(),
        rpc_addr: "10.0.0.1:7000".into(),
        metrics_addr: None,
        in_flight_maintenance: vec![MaintenanceKind::AutoSealer, MaintenanceKind::Scrub],
    };
    HeartbeatRequest {
        status,
        in_flight_maintenance: vec![MaintenanceKind::AutoSealer],
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels: labels.clone(),
        primary_affinity: Some(100),
    }
    .validate()?;

    let agent = AgentRecord {
        replica_id,
        pool_id: "pool-1".into(),
        node_id: "node-1".into(),
        rack: "rack-a1".into(),
        rpc_addr: "10.0.0.1:7000".into(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: NodeState::Degraded,
        last_heartbeat_ms: 1_700_000_000_000,
        last_status: None,
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels,
        primary_affinity: Some(100),
    };
    crate::test_support::assert_required_keys(&agent, &["rack", "labels"], &[]);
    agent.validate()?;
    ClusterMapEpoch {
        epoch: 4,
        revision: 99,
        min_term: 2,
        decision_group: None,
        agents: vec![agent.clone()],
        replica_groups: vec![],
        unavailable_replicas: vec![ReplicaId([3; 16])],
    }
    .validate()?;

    let delta = TopologyDelta {
        from_revision: 98,
        to_revision: 99,
        epoch: 4,
        upserted_agents: vec![agent],
        removed_agents: vec![],
        upserted_groups: vec![],
        removed_groups: vec![],
        unavailable_replicas: vec![],
        requires_full_resync: false,
        delta_hash: [0u8; 32],
    }
    .with_computed_hash()?;
    delta.validate()?;
    delta.verify_delta_hash()?;
    WatchTopologyDeltaRequest {
        since_revision: 98,
        wait_timeout_ms: 5_000,
        max_delta_entries: Some(128),
        snapshot_cursor: None,
    }
    .validate()?;
    assert!(
        WatchTopologyDeltaRequest {
            since_revision: 98,
            wait_timeout_ms: MAX_DISCOVER_WAIT_MS + 1,
            max_delta_entries: None,
            snapshot_cursor: None,
        }
        .validate()
        .is_err()
    );
    json_roundtrip(&WatchTopologyDeltaReply {
        revision: 99,
        epoch: 4,
        leader_id: replica_id,
        leader_addr: "10.0.0.1:7443".into(),
        delta: Some(delta),
        full_snapshot: None,
        active_features: None,
        next_snapshot_cursor: None,
    });

    AggregatedLivenessReport {
        reported_at_ms: 1_700_000_000_000,
        dead_nodes: vec!["node-99".into()],
        alive_nodes: vec!["node-2".into()],
        degraded_nodes: vec!["node-3".into()],
    }
    .validate()?;
    let mut admin_req = AdminOpRequest {
        on_behalf_of: "sre-alice".into(),
        confirmation_digest: "sha256:test".into(),
        op: AdminOpKind::TriggerReconcile {
            target_node_id: "node-1".into(),
        },
    };
    admin_req.validate()?;
    json_roundtrip(&admin_req);
    admin_req.on_behalf_of = "bad\nactor".into();
    assert!(admin_req.validate().is_err());
    assert!(
        serde_json::from_str::<AdminOpRequest>(
            r#"{"actor":"spoof","confirmation_digest":"d","op":{"kind":"trigger_reconcile","target_node_id":"node-1"}}"#
        )
        .is_err()
    );
    let removed_field = ["reporter", "node", "id"].join("_");
    let removed_payload = format!(
        r#"{{"{removed_field}":"node-1","reported_at_ms":1,"dead_nodes":[],"alive_nodes":[],"degraded_nodes":[]}}"#
    );
    assert!(serde_json::from_str::<AggregatedLivenessReport>(&removed_payload).is_err());
    PlacementPolicyRecord {
        policy_id: "default".into(),
        erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        tier1_replicas: Some(3),
        failure_domain: Some("zone".into()),
        required_zone: Some("us-east-1a".into()),
        preferred_media_class: Some("nvme".into()),
        single_node_disk_ec: false,
        updated_at_ms: 1_700_000_000_000,
    }
    .validate()?;
    DrainNodeRequest {
        target_node_id: "node-1".into(),
        timeout_ms: 30_000,
        reason: "kernel upgrade".into(),
        force: false,
    }
    .validate()?;
    json_roundtrip(&DrainNodeReply {
        target_node_id: "node-1".into(),
        accepted: true,
        node_state: NodeState::Draining,
        evacuated_groups: 4,
        remaining_groups: 0,
        detail: "evacuation complete".into(),
    });
    Ok(())
}

#[test]
fn admin_op_kind_decision_ai_control_variants_validate_and_roundtrip() -> Result<()> {
    for (op, action, label) in [
        (
            AdminOpKind::AdjustScrubIops {
                target_node_id: "node-03".into(),
                iops_limit: 5_000,
            },
            "scrub_iops_set",
            "node-03",
        ),
        (
            AdminOpKind::SetRebalanceThrottle {
                target: "az-a".into(),
                mbps: 120,
            },
            "rebalance_throttle_set",
            "az-a",
        ),
        (
            AdminOpKind::DrainRack {
                rack_id: "rack-a1".into(),
                reason: "switch replacement".into(),
            },
            "rack_drain",
            "rack-a1",
        ),
    ] {
        assert_eq!(op.action_name(), action);
        assert_eq!(op.target_label(), label);
        op.validate()?;
        json_roundtrip(&op);
    }

    for invalid in [
        AdminOpKind::AdjustScrubIops {
            target_node_id: "".into(),
            iops_limit: 5_000,
        },
        AdminOpKind::AdjustScrubIops {
            target_node_id: "node-03".into(),
            iops_limit: MIN_SCRUB_IOPS - 1,
        },
        AdminOpKind::AdjustScrubIops {
            target_node_id: "node-03".into(),
            iops_limit: MAX_SCRUB_IOPS + 1,
        },
        AdminOpKind::SetRebalanceThrottle {
            target: "".into(),
            mbps: 120,
        },
        AdminOpKind::SetRebalanceThrottle {
            target: "az-a".into(),
            mbps: MIN_REBALANCE_MBPS - 1,
        },
        AdminOpKind::SetRebalanceThrottle {
            target: "az-a".into(),
            mbps: MAX_REBALANCE_MBPS + 1,
        },
        AdminOpKind::DrainRack {
            rack_id: "".into(),
            reason: "bad".into(),
        },
        AdminOpKind::DrainRack {
            rack_id: "rack-a1".into(),
            reason: "x".repeat(crate::agent::MAX_AGENT_REASON_BYTES + 1),
        },
    ] {
        assert!(invalid.validate().is_err());
    }
    Ok(())
}

#[test]
fn heartbeat_reply_domain_revisions_roundtrip_default_and_deny_unknown() {
    let reply = HeartbeatReply {
        revision: 42,
        server_time_ms: 1_700_000_000_000,
        desired_state: Some(NodeState::Active),
        domain_revisions: ControlDomainRevisions {
            topology: 5,
            limits: 2,
            policy: 1,
            quota: 3,
            shield: 4,
            hooks: 6,
        },
    };
    json_roundtrip(&reply);

    // Missing domain_revisions defaults cleanly to all zeros.
    let legacy: HeartbeatReply =
        serde_json::from_str(r#"{"revision":7,"server_time_ms":123}"#).unwrap();
    assert_eq!(legacy.domain_revisions, ControlDomainRevisions::default());

    // Every revision counter is required and unknown fields fail closed.
    crate::test_support::assert_required_keys(
        &reply.domain_revisions,
        &["topology", "limits", "policy", "quota", "shield", "hooks"],
        &[],
    );
    let mut with_unknown = serde_json::to_value(reply.domain_revisions).unwrap();
    with_unknown["unknown"] = serde_json::json!(9);
    assert!(serde_json::from_value::<ControlDomainRevisions>(with_unknown).is_err());
}

#[test]
fn peer_role_covers_stage2_roles() {
    for (role, expected, needs_server_auth) in [
        (PeerRole::IdVault, "id-vault", true),
        (PeerRole::Autopilot, "autopilot", true),
        (PeerRole::GatewaySqs, "gateway-sqs", true),
        (PeerRole::GatewayRdb, "gateway-rdb", true),
        (PeerRole::GatewayFunction, "gateway-function", true),
        (PeerRole::GatewayKvstore, "gateway-kvstore", true),
        (PeerRole::Agent, "agent", true),
        (PeerRole::Controller, "controller", true),
        (PeerRole::Console, "console", true),
        (PeerRole::GatewayS3, "gateway-s3", true),
        (PeerRole::GatewayNfs, "gateway-nfs", false),
        (PeerRole::GatewayTable, "gateway-table", true),
        (PeerRole::GatewayRegistry, "gateway-registry", true),
        (PeerRole::GatewayWebdav, "gateway-webdav", true),
        (PeerRole::CsiNode, "csi-node", false),
        (PeerRole::CsiController, "csi-controller", false),
        (PeerRole::CliAdmin, "cli-admin", false),
        (PeerRole::Edge, "edge", false),
    ] {
        assert_eq!(role.as_str(), expected);
        assert_eq!(PeerRole::parse(expected), Some(role));
        assert_eq!(expected.parse::<PeerRole>().unwrap(), role);
        assert_eq!(role.needs_server_auth(), needs_server_auth);
        assert_eq!(
            role.spiffe_uri("node-01").unwrap(),
            format!("spiffe://gamja.local/role/{expected}/id/node-01")
        );
        json_roundtrip(&role);
    }
    assert_eq!(PeerRole::parse("unknown"), None);
}

#[test]
fn base_version_json_dto_compatibility() {
    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BaseClusterMapEpoch {
        epoch: u64,
        revision: u64,
        min_term: u64,
        #[serde(default)]
        agents: Vec<AgentRecord>,
        #[serde(default)]
        unavailable_replicas: Vec<ReplicaId>,
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BaseTopologyDelta {
        from_revision: u64,
        to_revision: u64,
        epoch: u64,
        #[serde(default)]
        upserted_agents: Vec<AgentRecord>,
        #[serde(default)]
        removed_agents: Vec<ReplicaId>,
        #[serde(default)]
        upserted_groups: Vec<ReplicaGroupRecord>,
        #[serde(default)]
        removed_groups: Vec<ReplicaGroupId>,
        #[serde(default)]
        unavailable_replicas: Vec<ReplicaId>,
        #[serde(default)]
        requires_full_resync: bool,
    }

    #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BaseWatchTopologyDeltaReply {
        revision: u64,
        epoch: u64,
        leader_id: ReplicaId,
        leader_addr: String,
        #[serde(default)]
        delta: Option<BaseTopologyDelta>,
        #[serde(default)]
        full_snapshot: Option<BaseClusterMapEpoch>,
    }

    let rid = ReplicaId([7u8; 16]);
    let gid = ReplicaGroupId([8u8; 16]);
    let agent = AgentRecord {
        replica_id: rid,
        pool_id: "pool-1".into(),
        node_id: "node-1".into(),
        rack: "rack-a".into(),
        rpc_addr: "10.0.0.1:8080".into(),
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_700_000_000_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    };
    let group = ReplicaGroupRecord {
        group_id: gid,
        leader_replica: rid,
        term: AuthorityTerm(2),
        members: vec![rid],
        erasure: None,
        last_promotion_ms: 1_700_000_000_000,
        sub_quorum_fail_closed: false,
    };
    let snapshot = ClusterMapEpoch {
        epoch: 3,
        revision: 42,
        min_term: 3,
        decision_group: None,
        agents: vec![agent.clone()],
        replica_groups: vec![group],
        unavailable_replicas: vec![],
    };
    let delta = TopologyDelta {
        from_revision: 41,
        to_revision: 42,
        epoch: 3,
        upserted_agents: vec![agent],
        ..TopologyDelta::default()
    }
    .with_computed_hash()
    .unwrap();
    assert_ne!(delta.delta_hash, [0u8; 32]);

    let reply = WatchTopologyDeltaReply {
        revision: 42,
        epoch: 3,
        leader_id: rid,
        leader_addr: "https://127.0.0.1:7443".into(),
        delta: Some(delta),
        full_snapshot: Some(snapshot.clone()),
        active_features: None,
        next_snapshot_cursor: Some(SnapshotResyncCursor {
            snapshot_revision: 42,
            agent_offset: 1,
            group_offset: 0,
            unavailable_offset: 0,
        }),
    };

    let snapshot_json = serde_json::to_string(&snapshot).unwrap();
    assert!(!snapshot_json.contains("replica_groups"));
    let base_snap: BaseClusterMapEpoch = serde_json::from_str(&snapshot_json).unwrap();
    assert_eq!(base_snap.revision, 42);
    assert_eq!(base_snap.agents.len(), 1);

    let reply_json = serde_json::to_string(&reply).unwrap();
    assert!(!reply_json.contains("replica_groups"));
    assert!(reply_json.contains("\"delta_hash\""));
    assert!(!reply_json.contains("next_snapshot_cursor"));
    // Legacy TopologyDelta JSON decoders without `delta_hash` are retired.
    assert!(serde_json::from_str::<BaseWatchTopologyDeltaReply>(&reply_json).is_err());

    let delta_ref = reply.delta.as_ref().unwrap();
    let delta_json = serde_json::to_string(delta_ref).unwrap();
    let decoded_delta: TopologyDelta = serde_json::from_str(&delta_json).unwrap();
    assert_eq!(&decoded_delta, delta_ref);
    decoded_delta.verify_delta_hash().unwrap();

    // Binary wire round-trip preserves delta_hash and validates integrity.
    let bin = binary_codec::encode_watch_topology_delta_reply(&reply).unwrap();
    let decoded_reply = binary_codec::decode_watch_topology_delta_reply(&bin).unwrap();
    assert_eq!(decoded_reply.delta.as_ref(), Some(delta_ref));

    // Omission, explicit null, malformed hex hashes and omitted collection fields must fail.
    let delta_val: serde_json::Value = serde_json::from_str(&delta_json).unwrap();
    for missing in [
        "delta_hash",
        "upserted_agents",
        "removed_agents",
        "upserted_groups",
        "removed_groups",
        "unavailable_replicas",
        "requires_full_resync",
    ] {
        let mut omitted = delta_val.clone();
        omitted.as_object_mut().unwrap().remove(missing);
        assert!(
            serde_json::from_value::<TopologyDelta>(omitted).is_err(),
            "omitted {missing} must fail decode"
        );
    }
    for bad_hash in [
        serde_json::Value::Null,
        serde_json::json!(""),
        serde_json::json!("abcd"),
        serde_json::json!("A".repeat(64)),
        serde_json::json!("z".repeat(64)),
    ] {
        let mut malformed = delta_val.clone();
        malformed["delta_hash"] = bad_hash.clone();
        assert!(
            serde_json::from_value::<TopologyDelta>(malformed).is_err(),
            "malformed delta_hash {bad_hash:?} must fail decode"
        );
    }
}
