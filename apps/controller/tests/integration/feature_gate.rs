use super::common::{
    ApiCaller, build_single_node_cluster, build_three_node_cluster, enroll_peer, free_port,
    group_id, mk_admin, peer, replica_id, sample_agent_status, sample_heartbeat, start_three_nodes,
    wait_for_leader,
};
use contracts::{
    agent::NodeState,
    controller::{BRANCH_FRAME_V2, ErasurePolicyUpdate, PeerRole, PlacementPolicyRecord},
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaRole},
};
use gamja_controller::{
    ControllerNode,
    audit::AuditInput,
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use model::Result;
use std::net::{Ipv4Addr, SocketAddr};
use transport::{
    AgentPool, AgentPoolConfig,
    bootstrap::{SharedClusterMap, agents_to_endpoints},
};

fn assert_routes(map: &SharedClusterMap, unavailable: &[u8]) {
    let snapshot = map.snapshot().unwrap();
    assert_eq!(
        snapshot.unavailable_replicas,
        unavailable
            .iter()
            .copied()
            .map(replica_id)
            .collect::<Vec<_>>()
    );
    let endpoints = agents_to_endpoints(&snapshot.agents);
    assert!(
        endpoints
            .iter()
            .any(|ep| ep.node_id == "current" && ep.ready)
    );
    for endpoint in endpoints {
        assert_eq!(
            endpoint.ready,
            !snapshot
                .unavailable_replicas
                .contains(&endpoint.replica_id.unwrap())
        );
    }
}

#[test]
fn mixed_fleet_blocks_branch_frames_even_when_every_agent_meets_target() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "branch-gate")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let enroll = |id, name: &str, version: &str| {
        let (_, _, client) = enroll_peer(&admin, &seeds, PeerRole::Agent, name)?;
        let mut status = sample_agent_status(
            replica_id(id),
            name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            ReplicaRole::Standalone,
            NodeState::Active,
        );
        status.group_id = None;
        status.version = version.into();
        client.heartbeat(&sample_heartbeat(status.clone()))?;
        Ok::<_, model::Error>((client, status))
    };
    let _current = enroll(2, "current", "0.1.1")?;
    let (client, mut status) = enroll(3, "legacy", "0.1.0")?;
    let active =
        |map: &SharedClusterMap| map.active_features().iter().any(|f| f == BRANCH_FRAME_V2);
    let blocked = admin.upgrade_verify("0.1.0")?;
    assert_eq!(blocked.nodes_at_target, 2);
    assert!(!blocked.verified);
    assert!(
        blocked
            .issues
            .iter()
            .any(|issue| issue.contains("legacy") && issue.contains(BRANCH_FRAME_V2))
    );
    let observer = SharedClusterMap::default();
    observer.sync(&admin, 0)?;
    assert!(!active(&observer));

    for version in ["0.1.1-rc.1", "unknown"] {
        status.version = version.into();
        client.heartbeat(&sample_heartbeat(status.clone()))?;
        assert!(!admin.upgrade_verify("0.1.0")?.verified);
    }
    status.version = "0.1.1".into();
    client.heartbeat(&sample_heartbeat(status.clone()))?;
    observer.sync(&admin, 0)?;
    assert!(!active(&observer));
    let lagging = SharedClusterMap::default();
    assert!(lagging.sync(&admin, 0)?);
    let verified = admin.upgrade_verify("0.1.0")?;
    assert!(verified.verified, "{:?}", verified.issues);
    assert_eq!(verified.feature_gate.min_node_version, "0.1.1");
    observer.sync(&admin, 0)?;
    assert!(active(&observer));

    let writer = contracts::BranchFrameFormatSource::new_gjbr01();
    writer.observe_features(&observer.active_features());
    assert!(writer.is_gjbr02());
    assert!(!writer.qualified_owners());
    let (late, mut joining) = enroll(4, "late", "0.1.0")?;
    assert!(observer.sync(&admin, 0)?);
    assert_routes(&observer, &[4]);
    writer.observe_features(&observer.active_features());
    assert!(writer.is_gjbr02());
    assert!(!writer.qualified_owners());

    // Suppression for the late join must not let a second downgraded reader through.
    status.version.clear();
    assert_eq!(
        client
            .heartbeat(&sample_heartbeat(status.clone()))?
            .desired_state,
        Some(NodeState::Fenced)
    );
    assert!(lagging.sync(&admin, 0)?);
    assert!(!active(&lagging));
    assert!(observer.sync(&admin, 0)?);
    assert!(!active(&observer));

    assert_routes(&observer, &[3, 4]);
    let fenced = observer
        .snapshot()
        .unwrap()
        .agents
        .into_iter()
        .filter(|a| a.node_state == NodeState::Fenced)
        .collect::<Vec<_>>();
    let pool = AgentPool::new(
        agents_to_endpoints(&fenced),
        AgentPoolConfig::mtls(
            init.ca_cert_pem.as_bytes(),
            init.admin_cert_pem.as_bytes(),
            init.admin_key_pem.as_bytes(),
        )?,
    )?;
    assert!(pool.primary_endpoint().is_err());
    joining.version = "0.1.1".into();
    late.heartbeat(&sample_heartbeat(joining))?;

    // Both incremental observers consumed the suppressed gate. Restoring the
    // reader alone must publish the same feature list as a fresh full sync.
    status.version = "0.1.1".into();
    client.heartbeat(&sample_heartbeat(status.clone()))?;
    assert!(lagging.sync(&admin, 0)?);
    assert!(observer.sync(&admin, 0)?);
    let fresh = SharedClusterMap::default();
    assert!(fresh.sync(&admin, 0)?);
    assert!(active(&fresh));
    assert_routes(&fresh, &[]);
    for map in [&lagging, &observer] {
        assert_eq!(map.read(|s| s.revision()), fresh.read(|s| s.revision()));
        assert_eq!(map.active_features(), fresh.active_features());
    }

    status.version.clear();
    client.heartbeat(&sample_heartbeat(status))?;
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds, &init)?;
    let resync = SharedClusterMap::default();
    assert!(resync.sync(&admin, 0)?);
    assert!(!active(&resync));
    assert_routes(&resync, &[3]);
    let blocked = admin.upgrade_verify("0.1.0")?;
    assert!(!blocked.verified);
    assert!(
        !blocked
            .feature_gate
            .active_features
            .iter()
            .any(|f| f == BRANCH_FRAME_V2)
    );
    restarted.shutdown()
}

#[test]
fn bootstrap_skips_legacy_followers_and_upgrades_preserve_operator_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "reader-admission")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let mut node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let enroll = |id, name: &str, role, version: &str| {
        let (_, _, client) = enroll_peer(&admin, &seeds, PeerRole::Agent, name)?;
        let mut status = sample_agent_status(
            replica_id(id),
            name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            role,
            NodeState::Active,
        );
        status.group_id = (role != ReplicaRole::Standalone).then_some(group_id(9));
        status.version = version.into();
        let reply = client.heartbeat(&sample_heartbeat(status.clone()))?;
        Ok::<_, model::Error>((client, status, reply.desired_state))
    };
    let _seed = enroll(2, "seed", ReplicaRole::Standalone, "0.1.2")?;
    let verified = admin.upgrade_verify("0.1.2")?;
    assert!(verified.verified);
    let qualified = |features: &[String]| {
        features
            .iter()
            .any(|name| name == contracts::controller::BRANCH_QUALIFIED_OWNER_V1)
    };
    assert!(qualified(&verified.feature_gate.active_features));
    // This follower supports the frame format but falls below the raised floor.
    let (client, mut follower, desired) = enroll(3, "early", ReplicaRole::Follower, "0.1.1")?;
    assert_eq!(desired, Some(NodeState::Fenced));
    let watch = SharedClusterMap::default();
    watch.sync(&admin, 0)?;
    assert!(!qualified(&watch.active_features()));
    assert!(node.store().find_replica_group(group_id(9))?.is_none());
    let _primary = enroll(4, "primary", ReplicaRole::Primary, "0.1.2")?;
    let group = || {
        node.store()
            .find_replica_group(group_id(9))
            .unwrap()
            .unwrap()
    };
    assert_eq!(group().members, vec![replica_id(4)]);
    follower.version = "0.1.2".into();
    assert_eq!(
        client
            .heartbeat(&sample_heartbeat(follower.clone()))?
            .desired_state,
        Some(NodeState::Active)
    );
    assert_eq!(group().members, vec![replica_id(3), replica_id(4)]);
    watch.sync(&admin, 0)?;
    assert!(qualified(&watch.active_features()));

    for restriction in [NodeState::Maintenance, NodeState::Cordoned] {
        node.consensus()
            .propose(ControllerCommand::SetAgentsState {
                updates: vec![(follower.replica_id, restriction)],
                audit: None,
            })
            .unwrap()
            .into_result()?;
        follower.version = "0.1.1".into();
        assert_eq!(
            client
                .heartbeat(&sample_heartbeat(follower.clone()))?
                .desired_state,
            Some(NodeState::Fenced)
        );
        assert_eq!(
            node.store()
                .find_agent_by_replica_id(follower.replica_id)?
                .unwrap()
                .node_state,
            NodeState::Fenced
        );
        node.shutdown()?;
        node = ControllerNode::start(cfg.clone())?;
        assert_eq!(
            node.store()
                .find_agent_by_replica_id(follower.replica_id)?
                .unwrap()
                .node_state,
            NodeState::Fenced
        );
        follower.version = "0.1.2".into();
        assert_eq!(
            client
                .heartbeat(&sample_heartbeat(follower.clone()))?
                .desired_state,
            Some(restriction)
        );
        assert_eq!(
            node.store()
                .find_agent_by_replica_id(follower.replica_id)?
                .unwrap()
                .node_state,
            restriction
        );
    }
    node.shutdown()
}

#[test]
fn placement_receipts_survive_a_later_same_id_commit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let open = || ControllerStore::open(dir.path(), group_id(7), replica_id(1));
    let store = open()?;
    let audit = || {
        Box::new(AuditInput {
            timestamp_ms: 42,
            actor: "admin".into(),
            actor_role: PeerRole::CliAdmin,
            action: "placement".into(),
            target: "archive".into(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: String::new(),
        })
    };
    let original = PlacementPolicyRecord {
        policy_id: "archive".into(),
        required_zone: Some("zone-b".into()),
        ..Default::default()
    };
    let change = |policy_id: &str, erasure_policy| ControllerCommand::UpdateErasurePolicy {
        update: Box::new(ErasurePolicyUpdate {
            policy_id: policy_id.into(),
            erasure_policy,
        }),
        audit: audit(),
    };
    let manual = ErasurePolicy::Manual(ErasureScheme::RS_4_2);
    // One Raft batch deterministically commits B before A's receipt can be consumed.
    let batch = store.stage_leader_batch(
        AuthorityTerm(1),
        &ControllerCommand::Batch {
            commands: vec![
                ControllerCommand::UpsertPlacementPolicy {
                    policy: Box::new(original.clone()),
                    audit: audit(),
                },
                change("archive", manual),
                change("archive", ErasurePolicy::Auto),
                change("", manual),
            ],
        },
    )?;
    let ApplyOutcome::Batch(items) = store
        .apply_committed_up_to(batch.last_order())?
        .pop()
        .unwrap()
        .1
    else {
        panic!("expected batch")
    };
    let mut expected = original;
    expected.updated_at_ms = 42;
    assert_eq!(
        store.get_placement_policy("archive")?.as_deref(),
        Some(&expected)
    );
    for (index, erasure) in [(1, manual), (2, ErasurePolicy::Auto)] {
        let ApplyOutcome::Placement {
            revision, policy, ..
        } = &items[index]
        else {
            panic!("missing receipt")
        };
        assert_eq!(*revision, index as u64 + 1);
        expected.erasure_policy = erasure;
        assert_eq!(**policy, expected);
    }
    assert!(matches!(items[3], ApplyOutcome::Rejected { .. }));
    drop(store);
    let reopened = open()?;
    assert_eq!(
        reopened.get_placement_policy("archive")?.as_deref(),
        Some(&expected)
    );
    assert_eq!(
        reopened.default_placement_policy().erasure_policy,
        ErasurePolicy::Auto
    );
    Ok(())
}

#[test]
fn promoted_controller_preserves_reader_floor_and_default_identity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, listeners, init) = build_three_node_cluster(dir.path(), "placement-gate")?;
    let (mut nodes, leader, seeds, _) = start_three_nodes(&cfg, listeners)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (cert, key, client) = enroll_peer(&admin, &seeds, PeerRole::Agent, "current")?;
    let mut status = sample_agent_status(
        replica_id(8),
        "current",
        SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    status.group_id = None;
    status.version = "0.1.2".into();
    client.heartbeat(&sample_heartbeat(status.clone()))?;
    assert!(admin.upgrade_verify("0.1.2")?.verified);

    let synthetic = admin.get_placement_policy(None)?;
    assert_eq!(synthetic.policy_id, "default");
    assert_eq!(synthetic.erasure_policy, ErasurePolicy::Auto);
    let recommendations = admin.topology_plan()?.recommendations;
    let manual = ErasurePolicy::Manual(ErasureScheme::RS_4_2);
    for id in ["archive", "backup"] {
        admin.upsert_placement_policy(&PlacementPolicyRecord {
            policy_id: id.into(),
            erasure_policy: manual,
            ..Default::default()
        })?;
        assert_eq!(admin.get_placement_policy(None)?, synthetic);
        assert_eq!(admin.get_erasure_status()?.policy, ErasurePolicy::Auto);
        let plan = admin.topology_plan()?;
        assert_eq!(plan.policies[0].policy_id, "default");
        assert_eq!(plan.recommendations, recommendations);
    }
    let update = ErasurePolicyUpdate {
        policy_id: "default".into(),
        erasure_policy: manual,
    };
    let caller = peer(PeerRole::CliAdmin, "admin");
    let path = "/v1/ctrl/placement-policy/erasure";
    let follower = ApiCaller::new(nodes[(leader + 1) % 3].as_ref().unwrap());
    assert!(matches!(
        follower.post_json(&caller, path, &update).status,
        421 | 503
    ));
    assert_eq!(
        follower
            .post_json(
                &caller,
                path,
                &ErasurePolicyUpdate {
                    policy_id: String::new(),
                    ..update.clone()
                }
            )
            .status,
        400
    );
    drop(follower);
    admin.upsert_placement_policy(&PlacementPolicyRecord {
        required_zone: Some("zone-a".into()),
        ..synthetic
    })?;
    let saved = admin.update_erasure_policy(&update)?;
    assert_eq!(saved.required_zone.as_deref(), Some("zone-a"));
    assert_eq!(saved.erasure_policy, manual);

    nodes[leader].take().unwrap().shutdown()?;
    let promoted = wait_for_leader(
        &nodes,
        gamja_controller::election_timing::worst_case_failover(&cfg[leader]),
    )
    .unwrap();
    let admin = mk_admin(vec![seeds[promoted].clone()], &init)?;
    let client = transport::ControllerClient::connect_mtls(
        vec![seeds[promoted].clone()],
        cert.ca_cert_pem.as_bytes(),
        cert.cert_pem.as_bytes(),
        key.key_pem.as_bytes(),
    )?;
    assert_eq!(admin.get_placement_policy(None)?, saved);
    status.version = "0.1.1".into();
    assert_eq!(
        client
            .heartbeat(&sample_heartbeat(status.clone()))?
            .desired_state,
        Some(NodeState::Fenced)
    );
    let map = SharedClusterMap::default();
    map.sync(&admin, 0)?;
    assert_eq!(
        map.snapshot().unwrap().unavailable_replicas,
        vec![status.replica_id]
    );
    status.version = "0.1.2".into();
    client.heartbeat(&sample_heartbeat(status))?;
    map.sync(&admin, 0)?;
    assert_routes(&map, &[]);
    for node in nodes.into_iter().flatten() {
        node.shutdown()?;
    }
    Ok(())
}
