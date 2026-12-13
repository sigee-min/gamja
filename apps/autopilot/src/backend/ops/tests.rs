//! Unit tests for Tier-1/Tier-2 OCP command handlers, maintenance guards, and promote resolution.

use super::{
    ActionCommand, CommandContext, ControllerOpsPort, dispatch_command,
    promote::{find_maintenance_conflict, resolve_promote_term_request},
    tier1_commands::dispatch_tier1_action,
    tier2_commands::dispatch_tier2_action,
};
use autopilot::{
    ActionDescriptor, ActionId, ExecutionContext, Tier1Action, Tier2Action, descriptor,
};
use contracts::{
    agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    },
    controller::{
        AdminOpKind, AdminOpReply, AdminOpRequest, AgentRecord, ClusterSnapshot,
        ErasurePolicyUpdate, PlacementPolicyRecord, ReplicaGroupRecord,
    },
    replication::{
        AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaGroupId, ReplicaId, ReplicaRole,
    },
};
use parking_lot::Mutex;
use std::collections::BTreeMap;

struct FakeControllerOps {
    snapshot: Result<ClusterSnapshot, String>,
    admin_reply: Result<AdminOpReply, String>,
    policy_error: Option<String>,
    recorded_ops: Mutex<Vec<AdminOpRequest>>,
    recorded_policies: Mutex<Vec<ErasurePolicyUpdate>>,
    shield_calls: Mutex<Vec<String>>,
}

impl FakeControllerOps {
    fn ok(snapshot: ClusterSnapshot) -> Self {
        Self {
            snapshot: Ok(snapshot),
            admin_reply: Ok(AdminOpReply {
                ok: true,
                audit_seq: 42,
                audit_hash: [0xAB; 32],
                outcome: "applied".to_owned(),
                detail: "ok".to_owned(),
                payload_json: None,
            }),
            policy_error: None,
            recorded_ops: Mutex::new(Vec::new()),
            recorded_policies: Mutex::new(Vec::new()),
            shield_calls: Mutex::new(Vec::new()),
        }
    }

    fn ops(&self) -> Vec<AdminOpRequest> {
        self.recorded_ops.lock().clone()
    }

    fn policies(&self) -> Vec<ErasurePolicyUpdate> {
        self.recorded_policies.lock().clone()
    }

    fn shield_calls(&self) -> Vec<String> {
        self.shield_calls.lock().clone()
    }
}

impl ControllerOpsPort for FakeControllerOps {
    fn cluster_snapshot(&self) -> Result<ClusterSnapshot, String> {
        self.snapshot.clone()
    }

    fn admin_execute(&self, req: &AdminOpRequest) -> Result<AdminOpReply, String> {
        self.recorded_ops.lock().push(req.clone());
        self.admin_reply.clone()
    }

    fn update_erasure_policy(
        &self,
        record: &ErasurePolicyUpdate,
    ) -> Result<PlacementPolicyRecord, String> {
        if let Some(err) = &self.policy_error {
            return Err(err.clone());
        }
        self.recorded_policies.lock().push(record.clone());
        Ok(PlacementPolicyRecord {
            policy_id: record.policy_id.clone(),
            erasure_policy: record.erasure_policy,
            required_zone: Some("zone-b".into()),
            ..Default::default()
        })
    }

    fn seal_worm_snapshot(
        &self,
        action: &Tier1Action,
        _exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String> {
        self.shield_calls.lock().push(action.name().to_owned());
        Ok(serde_json::json!({ "sealed": true, "via": "port" }))
    }

    fn quarantine_principal(
        &self,
        action: &Tier1Action,
        _exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String> {
        self.shield_calls.lock().push(action.name().to_owned());
        Ok(serde_json::json!({ "quarantined": true, "via": "port" }))
    }

    fn restore_worm_snapshot(
        &self,
        action: &Tier2Action,
        _exec_ctx: &ExecutionContext,
    ) -> Result<serde_json::Value, String> {
        self.shield_calls.lock().push(action.name().to_owned());
        Ok(serde_json::json!({ "restored": true, "via": "port" }))
    }
}

fn sample_agent(
    node_id: &str,
    replica_byte: u8,
    group_id: ReplicaGroupId,
    role: ReplicaRole,
    node_state: NodeState,
    in_flight_maintenance: Vec<MaintenanceKind>,
) -> AgentRecord {
    let replica_id = ReplicaId::from_hex(&format!("{replica_byte:02x}").repeat(16)).unwrap();
    AgentRecord {
        replica_id,
        pool_id: "pool-0".to_owned(),
        node_id: node_id.to_owned(),
        rack: "rack-a".to_owned(),
        rpc_addr: format!("10.0.0.{replica_byte}:7000"),
        metrics_addr: None,
        role,
        node_state,
        last_heartbeat_ms: 1_000,
        last_status: Some(AgentStatus {
            replica_id,
            pool_id: "pool-0".to_owned(),
            node_id: node_id.to_owned(),
            rack: "rack-a".to_owned(),
            node_state,
            role,
            group_id: Some(group_id),
            last_term: AuthorityTerm(3),
            last_order: 100,
            committed_order: 99,
            applied_order: 98,
            generation: 1,
            uptime_secs: 60,
            version: "0.1.0".to_owned(),
            disk: DiskGcStats::default(),
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: format!("10.0.0.{replica_byte}:7000"),
            metrics_addr: None,
            in_flight_maintenance,
        }),
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    }
}

pub(in crate::backend) fn sample_snapshot(
    maint_on_node1: Vec<MaintenanceKind>,
) -> (ClusterSnapshot, ReplicaGroupId) {
    let gid = ReplicaGroupId::from_hex(&"11".repeat(16)).unwrap();
    let a1 = sample_agent(
        "node-1",
        1,
        gid,
        ReplicaRole::Primary,
        NodeState::Active,
        maint_on_node1,
    );
    let a2 = sample_agent(
        "node-2",
        2,
        gid,
        ReplicaRole::Follower,
        NodeState::Active,
        Vec::new(),
    );
    let group = ReplicaGroupRecord {
        group_id: gid,
        leader_replica: a1.replica_id,
        term: AuthorityTerm(3),
        members: vec![a1.replica_id, a2.replica_id],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    let snap = ClusterSnapshot {
        cluster_id: "cluster-test".to_owned(),
        revision: 7,
        term: AuthorityTerm(3),
        committed_order: 100,
        applied_order: 98,
        leader_id: a1.replica_id,
        leader_addr: "10.0.0.1:7000".to_owned(),
        quorum_size: 2,
        controllers: Vec::new(),
        agents: vec![a1, a2],
        replica_groups: vec![group],
        ca_sha256_pin: [0; 32],
        active_join_tokens: 0,
        issued_certs_count: 2,
        audit_head_seq: 1,
        audit_head_hash: [0; 32],
        captured_at_ms: 1_000,
    };
    (snap, gid)
}

fn system_native() -> ExecutionContext {
    ExecutionContext::new(
        "decision-ai:native",
        "decision-ai:native",
        "autonomous tier-1 remediation",
    )
}

#[test]
fn tier1_adjust_scrub_and_rebalance_connected() {
    let (snap, _) = sample_snapshot(Vec::new());
    let ctrl = FakeControllerOps::ok(snap);
    let native_exec = system_native();
    let ctx = CommandContext::new(&ctrl, &native_exec);

    let scrub_action = Tier1Action::AdjustScrubIops {
        node_id: "node-1".to_owned(),
        iops_limit: 500,
    };
    let out = dispatch_tier1_action(&scrub_action, &ctx).unwrap();
    assert_eq!(out["applied"], true);
    assert_eq!(out["action"], "AdjustScrubIops");
    assert_eq!(out["node_id"], "node-1");
    assert_eq!(out["iops_limit"], 500);
    assert_eq!(out["audit_seq"], 42);
    assert_eq!(out["audit_hash"], model::hex::encode(&[0xAB; 32]));

    let throttle_action = Tier1Action::SetRebalanceThrottle {
        target: "node-2".to_owned(),
        mbps: 120,
    };
    let out2 = dispatch_tier1_action(&throttle_action, &ctx).unwrap();
    assert_eq!(out2["applied"], true);
    assert_eq!(out2["action"], "SetRebalanceThrottle");
    assert_eq!(out2["target"], "node-2");
    assert_eq!(out2["mbps"], 120);

    let ops = ctrl.ops();
    assert_eq!(ops.len(), 2);
    assert_eq!(ops[0].on_behalf_of, native_exec.on_behalf_of);
    assert_eq!(
        ops[0].confirmation_digest,
        "tier1:adjust_scrub_iops:node-1:500"
    );
    assert_eq!(
        ops[1].confirmation_digest,
        "tier1:set_rebalance_throttle:node-2:120"
    );
}

#[test]
fn tier1_maintenance_suppression_is_scoped_and_bypassed_for_ack() {
    let (snap, gid) = sample_snapshot(Vec::new());
    let mut snap = snap;
    if let Some(ls) = snap.agents[0].last_status.as_mut() {
        ls.in_flight_maintenance = vec![MaintenanceKind::Scrub];
    }
    let ctrl = FakeControllerOps::ok(snap);
    let native_exec = system_native();
    let ctx = CommandContext::new(&ctrl, &native_exec);

    // Scoped to node-1 -> suppressed.
    let err = dispatch_tier1_action(
        &Tier1Action::AdjustScrubIops {
            node_id: "node-1".to_owned(),
            iops_limit: 400,
        },
        &ctx,
    )
    .unwrap_err();
    assert!(err.contains("suppressed by controller in_flight_maintenance"));
    assert!(err.contains("node=node-1"));

    // Scoped to node-2 (clean) -> allowed.
    let ok = dispatch_tier1_action(
        &Tier1Action::AdjustScrubIops {
            node_id: "node-2".to_owned(),
            iops_limit: 400,
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(ok["applied"], true);

    // Cluster-wide mutating op -> suppressed because node-1 is in maintenance.
    let cluster_err = dispatch_tier1_action(
        &Tier1Action::PromoteHealthyStandby {
            group_id: gid.to_hex(),
            standby_replica_id: "healthy-replica".to_owned(),
        },
        &ctx,
    )
    .unwrap_err();
    assert!(cluster_err.contains("suppressed by controller in_flight_maintenance"));

    // Non-mutating alert acknowledgement -> allowed even during maintenance.
    let ack = dispatch_tier1_action(
        &Tier1Action::AcknowledgeResolvedAlert {
            incident_id: "inc-7".to_owned(),
            reason: "recovered".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(ack["acknowledged"], true);
    assert_eq!(ack["incident_id"], "inc-7");
}

#[test]
fn tier1_controller_rejection_and_rpc_error_propagate() {
    let (snap, _) = sample_snapshot(Vec::new());
    let mut ctrl = FakeControllerOps::ok(snap.clone());
    ctrl.admin_reply = Ok(AdminOpReply {
        ok: false,
        audit_seq: 9,
        audit_hash: [0; 32],
        outcome: "denied".to_owned(),
        detail: "quorum busy".to_owned(),
        payload_json: None,
    });
    let native_exec = system_native();
    let ctx = CommandContext::new(&ctrl, &native_exec);
    let err = dispatch_tier1_action(
        &Tier1Action::SetRebalanceThrottle {
            target: "node-1".to_owned(),
            mbps: 100,
        },
        &ctx,
    )
    .unwrap_err();
    assert_eq!(err, "controller SetRebalanceThrottle failed: quorum busy");

    let mut rpc_err_ctrl = FakeControllerOps::ok(snap);
    rpc_err_ctrl.admin_reply = Err("connection refused".to_owned());
    let rpc_ctx = CommandContext::new(&rpc_err_ctrl, &native_exec);
    let err = dispatch_tier1_action(
        &Tier1Action::SetRebalanceThrottle {
            target: "node-1".to_owned(),
            mbps: 100,
        },
        &rpc_ctx,
    )
    .unwrap_err();
    assert_eq!(err, "connection refused");
}

#[test]
fn tier1_promote_and_shield_commands_route_through_port() {
    let (snap, gid) = sample_snapshot(Vec::new());
    let ctrl = FakeControllerOps::ok(snap);
    let native_exec = system_native();
    let ctx = CommandContext::new(&ctrl, &native_exec);

    let promo = dispatch_tier1_action(
        &Tier1Action::PromoteHealthyStandby {
            group_id: gid.to_hex(),
            standby_replica_id: "standby-auto".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(promo["applied"], true);
    assert_eq!(promo["target_node_id"], "node-2");
    assert!(matches!(
        &ctrl.ops()[0].op,
        AdminOpKind::PromoteTerm { target_node_id, request }
            if target_node_id == "node-2" && !request.force_subquorum && request.new_term == AuthorityTerm(4)
    ));

    let seal = dispatch_tier1_action(
        &Tier1Action::SealWormSnapshot {
            scope: "bucket/prod".to_owned(),
            snapshot_id: "snap-1".to_owned(),
            base_generation: 5,
            retain_secs: 3600,
            principal_id: "user-x".to_owned(),
            reason: "ransomware".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(seal["sealed"], true);

    let quar = dispatch_tier1_action(
        &Tier1Action::QuarantinePrincipal {
            principal_id: "user-x".to_owned(),
            incident_id: "inc-99".to_owned(),
            worm_lock_id: Some("lock-1".to_owned()),
            reason: "ransomware".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(quar["quarantined"], true);
    assert_eq!(
        ctrl.shield_calls(),
        vec!["SealWormSnapshot", "QuarantinePrincipal"]
    );
}

#[test]
fn tier2_commands_connected_failure_and_standalone_paths() {
    let (snap, gid) = sample_snapshot(Vec::new());
    let ctrl = FakeControllerOps::ok(snap);
    let alice_exec = ExecutionContext::new("human:alice", "human:alice", "approved");
    let ctx = CommandContext::new(&ctrl, &alice_exec);

    let decomm = dispatch_tier2_action(
        &Tier2Action::DecommissionNode {
            node_id: "node-2".to_owned(),
            reason: "bad nvme".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(decomm["executed"], true);
    assert_eq!(decomm["action"], "DecommissionNode");
    assert_eq!(decomm["actor"], "human:alice");
    assert_eq!(decomm["audit_seq"], 42);

    let failover = dispatch_tier2_action(
        &Tier2Action::ForceFailover {
            group_id: "cluster".to_owned(),
            target_replica_id: "node-2".to_owned(),
            reason: "quorum loss".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(failover["executed"], true);
    assert_eq!(failover["target_node_id"], "node-2");
    assert!(matches!(
        &ctrl.ops()[1].op,
        AdminOpKind::PromoteTerm { request, .. } if request.force_subquorum && request.group == gid
    ));

    let drain = dispatch_tier2_action(
        &Tier2Action::DrainRack {
            rack_id: "rack-a".to_owned(),
            reason: "pdu maintenance".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(drain["executed"], true);
    assert_eq!(drain["rack_id"], "rack-a");

    let ec = dispatch_tier2_action(
        &Tier2Action::ChangeErasurePolicy {
            target: "bucket/archive".to_owned(),
            policy: "rs(4,2)".to_owned(),
            reason: "cost optimization".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(ec["executed"], true);
    assert_eq!(ec["action"], "ChangeErasurePolicy");
    assert_eq!(
        ctrl.policies()[0].erasure_policy,
        ErasurePolicy::Manual(ErasureScheme::RS_4_2)
    );

    let restore = dispatch_tier2_action(
        &Tier2Action::RestoreWormSnapshot {
            lock_id: "lock-7".to_owned(),
            target_scope: "bucket/prod".to_owned(),
            target_generation: 3,
            reason: "recovery".to_owned(),
        },
        &ctx,
    )
    .unwrap();
    assert_eq!(restore["restored"], true);
    assert_eq!(ctrl.shield_calls(), vec!["RestoreWormSnapshot"]);

    // Unsupported Tier-2 actions must fail closed even when a controller is connected.
    for unsupported in [
        Tier2Action::DeleteBucketOrVolume {
            target: "bucket/prod".to_owned(),
            reason: "cleanup".to_owned(),
        },
        Tier2Action::UpgradeCommit {
            target_version: "2.0.0".to_owned(),
            reason: "rollout".to_owned(),
        },
        Tier2Action::UnrecognizedAction {
            raw_name: "CustomDangerousOp".to_owned(),
            raw_args: serde_json::json!({ "force": true }),
        },
    ] {
        let err = dispatch_tier2_action(&unsupported, &ctx).unwrap_err();
        assert_eq!(
            err,
            format!(
                "Tier2Action::{} is not supported for automated controller execution",
                unsupported.name()
            )
        );
    }
}

#[test]
fn promote_resolution_failure_paths() {
    let (snap, gid) = sample_snapshot(Vec::new());

    let err_group =
        resolve_promote_term_request(&snap, "missing-group", "node-2", false).unwrap_err();
    assert!(err_group.contains("replica group 'missing-group' not found"));

    let err_target =
        resolve_promote_term_request(&snap, &gid.to_hex(), "missing-node", false).unwrap_err();
    assert!(err_target.contains("target replica 'missing-node' not found"));

    // Group lookup via node_id works and excludes target from peers.
    let (node_id, req) =
        resolve_promote_term_request(&snap, "node-1", "healthy-replica", false).unwrap();
    assert_eq!(node_id, "node-2");
    assert_eq!(req.peers.len(), 1);
    assert_eq!(req.peers[0].node, "node-1");
}

#[test]
fn malformed_erasure_policy_never_reaches_controller() {
    let (snap, _) = sample_snapshot(Vec::new());
    let mut ctrl = FakeControllerOps::ok(snap);
    let exec = system_native();
    ctrl.snapshot = Err("unexpected snapshot read".into());
    for policy in ["unknown", "unspecified", "", "  ", "rs(4,3)", "auto!"] {
        let action = Tier2Action::ChangeErasurePolicy {
            target: "default".into(),
            policy: policy.into(),
            reason: "test".into(),
        };
        let err = dispatch_tier2_action(&action, &CommandContext::new(&ctrl, &exec)).unwrap_err();
        assert!(err.contains("erasure policy"), "{err}");
        assert!(ctrl.policies().is_empty());
    }
}

#[test]
fn supported_erasure_spellings_dispatch_typed_policies() {
    let (snap, _) = sample_snapshot(Vec::new());
    let ctrl = FakeControllerOps::ok(snap);
    let exec = system_native();
    let ctx = CommandContext::new(&ctrl, &exec);
    for (spellings, expected) in [
        (["auto", " AUTO "], ErasurePolicy::Auto),
        (
            ["RS_2_1", "rs(2,1)"],
            ErasurePolicy::Manual(ErasureScheme::RS_2_1),
        ),
        (
            ["rs_4_2", "rs(4,2)"],
            ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        ),
        (
            ["rs_8_2", "rs(8,2)"],
            ErasurePolicy::Manual(ErasureScheme::RS_8_2),
        ),
        (
            ["lrc_12_2_2", "lrc(12,2,2)"],
            ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2),
        ),
    ] {
        for policy in spellings {
            dispatch_tier2_action(
                &Tier2Action::ChangeErasurePolicy {
                    target: "default".into(),
                    policy: policy.into(),
                    reason: "test".into(),
                },
                &ctx,
            )
            .unwrap();
            assert_eq!(ctrl.policies().last().unwrap().erasure_policy, expected);
        }
    }
    assert_eq!(ctrl.policies().len(), 10);
}

fn assert_no_promotion(snap: ClusterSnapshot, target: &str) {
    let ctrl = FakeControllerOps::ok(snap);
    let exec = system_native();
    let ctx = CommandContext::new(&ctrl, &exec);
    let tier1 = dispatch_tier1_action(
        &Tier1Action::PromoteHealthyStandby {
            group_id: "cluster".into(),
            standby_replica_id: target.into(),
        },
        &ctx,
    );
    let tier2 = dispatch_tier2_action(
        &Tier2Action::ForceFailover {
            group_id: "cluster".into(),
            target_replica_id: target.into(),
            reason: "test".into(),
        },
        &ctx,
    );
    assert!(ctrl.ops().is_empty(), "dispatched promotion for {target}");
    assert!(tier1.is_err() && tier2.is_err());
}

#[test]
fn both_tiers_reject_ineligible_promotion_targets() {
    let (mut snap, gid) = sample_snapshot(Vec::new());
    let foreign = sample_agent(
        "foreign",
        3,
        gid,
        ReplicaRole::Follower,
        NodeState::Active,
        vec![],
    );
    let foreign_id = foreign.replica_id.to_hex();
    snap.agents.push(foreign);
    for hint in ["foreign", &foreign_id, "node-1", "missing"] {
        assert_no_promotion(snap.clone(), hint);
    }
    for state in [NodeState::Cordoned, NodeState::Degraded, NodeState::Fenced] {
        snap.agents[1].node_state = state;
        for hint in ["node-2", "standby-auto"] {
            assert_no_promotion(snap.clone(), hint);
        }
    }
    snap.agents[1].node_state = NodeState::Active;
    snap.agents[1].role = ReplicaRole::Standalone;
    assert_no_promotion(snap.clone(), "healthy-replica");
    // The group leader remains ineligible even with stale follower telemetry.
    snap.agents[0].role = ReplicaRole::Follower;
    snap.replica_groups[0].members.truncate(1);
    assert_no_promotion(snap.clone(), "node-1");
    assert_no_promotion(snap, "standby-auto");
}

#[test]
fn promotion_index_visits_each_agent_once_and_preserves_group_order() {
    let (mut snap, gid) = sample_snapshot(Vec::new());
    for id in 3..=100 {
        snap.agents.push(sample_agent(
            &format!("node-{id}"),
            id,
            gid,
            ReplicaRole::Follower,
            NodeState::Active,
            vec![],
        ));
    }
    let group = &mut snap.replica_groups[0];
    group.members.insert(1, snap.agents[99].replica_id);
    let mut visits = 0;
    let members = super::promote::group_agents(group, snap.agents.iter().inspect(|_| visits += 1));
    assert_eq!(visits, snap.agents.len());
    assert_eq!(members.len(), 3);
    let (node, req) =
        resolve_promote_term_request(&snap, "cluster", "standby-auto", false).unwrap();
    assert_eq!(node, "node-100");
    assert_eq!(req.peers.len(), 2);
}

#[test]
fn both_tiers_resolve_active_follower_by_replica_id() {
    let (snap, _) = sample_snapshot(Vec::new());
    let target = snap.agents[1].replica_id.to_hex();
    for force in [true, false] {
        let (node, req) = resolve_promote_term_request(&snap, "cluster", &target, force).unwrap();
        assert_eq!(node, "node-2");
        assert_eq!(req.force_subquorum, force);
    }
}

#[test]
fn maintenance_conflict_detects_draining_and_ocp_custom_command_dispatches() {
    let (mut snap, _) = sample_snapshot(Vec::new());
    snap.agents[1].node_state = NodeState::Draining;
    let conflict = find_maintenance_conflict(&snap, Some("node-2")).unwrap();
    assert!(conflict.contains("node=node-2"));
    assert!(conflict.contains("state="));
    assert!(find_maintenance_conflict(&snap, Some("node-1")).is_none());

    // Verify OCP extensibility: a brand-new ActionCommand executes through dispatch_command
    // without modifying any existing dispatcher match arm, driven by ActionDescriptor.
    struct CustomDiagnosticCommand;
    impl ActionCommand for CustomDiagnosticCommand {
        fn descriptor(&self) -> &'static ActionDescriptor {
            descriptor(ActionId::AdjustScrubIops)
        }

        fn action_name(&self) -> &str {
            "CustomDiagnostic"
        }

        fn target_node(&self) -> Option<&str> {
            Some("node-2")
        }

        fn execute(&self, _ctx: &CommandContext<'_>) -> Result<serde_json::Value, String> {
            Ok(serde_json::json!({ "custom": true }))
        }
    }

    let ctrl = FakeControllerOps::ok(snap);
    let native_exec = system_native();
    let ctx = CommandContext::new(&ctrl, &native_exec);
    let blocked = dispatch_command(&CustomDiagnosticCommand, &ctx).unwrap_err();
    assert!(blocked.contains("suppressed by controller in_flight_maintenance"));

    let (clean_snap, _) = sample_snapshot(Vec::new());
    let clean_ctrl = FakeControllerOps::ok(clean_snap);
    let clean_ctx = CommandContext::new(&clean_ctrl, &native_exec);
    let ok = dispatch_command(&CustomDiagnosticCommand, &clean_ctx).unwrap();
    assert_eq!(ok["custom"], true);
}

#[test]
fn a25_change_erasure_policy_requires_and_records_audited_actor_and_reason() {
    let (snap, _) = sample_snapshot(Vec::new());
    let ctrl = FakeControllerOps::ok(snap);
    let action = Tier2Action::ChangeErasurePolicy {
        target: "bucket/archive".to_owned(),
        policy: "rs(4,2)".to_owned(),
        reason: "compliance policy".to_owned(),
    };

    let empty_exec = ExecutionContext::new("   ", "   ", "compliance policy");
    let empty_ctx = CommandContext::new(&ctrl, &empty_exec);
    let err = dispatch_tier2_action(&action, &empty_ctx).unwrap_err();
    assert!(err.contains("non-empty audited actor"));
    assert!(ctrl.policies().is_empty());

    let alice_exec = ExecutionContext::new("human:alice", "human:alice", "compliance policy");
    let ctx = CommandContext::new(&ctrl, &alice_exec);
    let out = dispatch_tier2_action(&action, &ctx).unwrap();
    assert_eq!(out["executed"], true);
    assert_eq!(out["actor"], "human:alice");
    assert_eq!(out["on_behalf_of"], "human:alice");
    assert_eq!(out["reason"], "compliance policy");
    assert_eq!(out["policy"]["required_zone"], "zone-b");
    assert_eq!(
        ctrl.policies(),
        vec![ErasurePolicyUpdate {
            policy_id: "bucket/archive".into(),
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_4_2),
        }]
    );
}

#[test]
fn a102_controller_execution_enforces_descriptor_maintenance_guard_and_fails_closed() {
    let (mut snap, gid) = sample_snapshot(vec![MaintenanceKind::Scrub]);
    let ctrl = FakeControllerOps::ok(snap.clone());
    let exec = ExecutionContext::new("human:alice", "human:alice", "op");
    let ctx = CommandContext::new(&ctrl, &exec);

    // Guarded Tier-1 and Tier-2 actions are blocked by active maintenance on their scope.
    let guarded_t1 = [
        Tier1Action::AdjustScrubIops {
            node_id: "node-1".to_owned(),
            iops_limit: 500,
        },
        Tier1Action::SetRebalanceThrottle {
            target: "node-1".to_owned(),
            mbps: 100,
        },
        Tier1Action::PromoteHealthyStandby {
            group_id: gid.to_hex(),
            standby_replica_id: "node-2".to_owned(),
        },
    ];
    for act in &guarded_t1 {
        assert!(act.requires_maintenance_guard());
        let err = dispatch_tier1_action(act, &ctx).unwrap_err();
        assert!(
            err.contains("suppressed by controller in_flight_maintenance"),
            "expected maintenance block for {}, got {err}",
            act.name()
        );
    }

    let guarded_t2 = [
        Tier2Action::DecommissionNode {
            node_id: "node-1".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::ForceFailover {
            group_id: gid.to_hex(),
            target_replica_id: "node-2".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::DrainRack {
            rack_id: "rack-a".to_owned(),
            reason: "r".to_owned(),
        },
        Tier2Action::ChangeErasurePolicy {
            target: "bucket/a".to_owned(),
            policy: "rs(4,2)".to_owned(),
            reason: "r".to_owned(),
        },
    ];
    for act in &guarded_t2 {
        assert!(act.requires_maintenance_guard());
        let err = dispatch_tier2_action(act, &ctx).unwrap_err();
        assert!(
            err.contains("suppressed by controller in_flight_maintenance"),
            "expected maintenance block for {}, got {err}",
            act.name()
        );
    }

    // Exempt actions execute cleanly even while maintenance is active on node-1.
    for act in [
        Tier1Action::AcknowledgeResolvedAlert {
            incident_id: "inc-1".to_owned(),
            reason: "ok".to_owned(),
        },
        Tier1Action::SealWormSnapshot {
            scope: "bucket/prod".to_owned(),
            snapshot_id: "snap-1".to_owned(),
            base_generation: 5,
            retain_secs: 600,
            principal_id: "user-x".to_owned(),
            reason: "rw".to_owned(),
        },
        Tier1Action::QuarantinePrincipal {
            principal_id: "user-x".to_owned(),
            incident_id: "inc-1".to_owned(),
            worm_lock_id: None,
            reason: "rw".to_owned(),
        },
    ] {
        assert!(!act.requires_maintenance_guard());
        assert!(
            dispatch_tier1_action(&act, &ctx).is_ok(),
            "exempt Tier-1 action {} must bypass maintenance",
            act.name()
        );
    }
    let restore = Tier2Action::RestoreWormSnapshot {
        lock_id: "lock-1".to_owned(),
        target_scope: "bucket/prod".to_owned(),
        target_generation: 2,
        reason: "recover".to_owned(),
    };
    assert!(!restore.requires_maintenance_guard());
    assert!(dispatch_tier2_action(&restore, &ctx).is_ok());

    // Guarded actions fail closed if cluster_snapshot() RPC errors (never fail-open).
    let mut err_ctrl = FakeControllerOps::ok(snap.split_off_unused());
    err_ctrl.snapshot = Err("controller timeout".to_owned());
    let err_ctx = CommandContext::new(&err_ctrl, &exec);
    let snap_err = dispatch_tier2_action(&guarded_t2[0], &err_ctx).unwrap_err();
    assert!(
        snap_err.contains("maintenance conflict check failed (fail-closed)"),
        "expected fail-closed snapshot error, got {snap_err}"
    );
}

trait SnapTestExt {
    fn split_off_unused(&mut self) -> ClusterSnapshot;
}

impl SnapTestExt for ClusterSnapshot {
    fn split_off_unused(&mut self) -> ClusterSnapshot {
        self.clone()
    }
}
