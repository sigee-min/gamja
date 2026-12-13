use super::delta_state::ClusterMapState;
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, ClusterMapEpoch, ReplicaGroupRecord, SnapshotResyncCursor, TopologyDelta,
        WatchTopologyDeltaReply,
    },
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};

fn rid(n: u16) -> ReplicaId {
    ReplicaId(u128::from(n + 1).to_be_bytes())
}

fn agent(n: u16, node_state: NodeState) -> AgentRecord {
    AgentRecord {
        replica_id: rid(n),
        node_id: format!("agent-{n:04}"),
        pool_id: "01".repeat(16),
        rack: "rack-1".into(),
        rpc_addr: format!("127.0.0.1:{}", 7000 + n),
        metrics_addr: None,
        role: ReplicaRole::Follower,
        node_state,
        last_heartbeat_ms: 1_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

fn group(n: u16, members: &[u16], term: u64) -> ReplicaGroupRecord {
    let members: Vec<ReplicaId> = members.iter().map(|m| rid(*m)).collect();
    ReplicaGroupRecord {
        group_id: ReplicaGroupId(u128::from(n + 1).to_be_bytes()),
        leader_replica: members[0],
        term: AuthorityTerm(term),
        members,
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    }
}

fn snapshot(
    revision: u64,
    epoch: u64,
    agents: Vec<AgentRecord>,
    groups: Vec<ReplicaGroupRecord>,
) -> ClusterMapEpoch {
    let unavailable_replicas = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Fenced | NodeState::Maintenance))
        .map(|a| a.replica_id)
        .collect();
    ClusterMapEpoch {
        epoch,
        revision,
        min_term: epoch,
        decision_group: None,
        agents,
        replica_groups: groups,
        unavailable_replicas,
    }
}

fn reply(revision: u64, epoch: u64) -> WatchTopologyDeltaReply {
    WatchTopologyDeltaReply {
        revision,
        epoch,
        leader_id: ReplicaId([1; 16]),
        leader_addr: "https://127.0.0.1:7443".into(),
        delta: None,
        full_snapshot: None,
        active_features: None,
        next_snapshot_cursor: None,
    }
}

fn full(snap: ClusterMapEpoch) -> WatchTopologyDeltaReply {
    WatchTopologyDeltaReply {
        full_snapshot: Some(snap.clone()),
        ..reply(snap.revision, snap.epoch)
    }
}

fn delta(d: TopologyDelta) -> WatchTopologyDeltaReply {
    WatchTopologyDeltaReply {
        delta: Some(d.clone()),
        ..reply(d.to_revision, d.epoch)
    }
}

fn loaded(snap: ClusterMapEpoch) -> ClusterMapState {
    let mut state = ClusterMapState::default();
    assert!(state.apply_watch_reply(full(snap)).unwrap());
    state
}

#[test]
fn incremental_deltas_match_full_snapshot_across_four_nodes() {
    let base_agents: Vec<_> = (0..4).map(|n| agent(n, NodeState::Active)).collect();
    let mut state = loaded(snapshot(
        10,
        1,
        base_agents.clone(),
        vec![group(0, &[0, 1, 2], 1), group(1, &[1, 2, 3], 1)],
    ));
    assert_eq!(state.watch_request(1_000).since_revision, 10);

    // Fence node 2, add node 4, remove node 3 & group 1, re-term group 0, open group 2.
    let changed = state
        .apply_watch_reply(delta(TopologyDelta {
            from_revision: 10,
            to_revision: 14,
            epoch: 2,
            upserted_agents: vec![agent(2, NodeState::Fenced), agent(4, NodeState::Active)],
            removed_agents: vec![rid(3)],
            upserted_groups: vec![group(0, &[0, 1, 4], 2), group(2, &[0, 2, 4], 2)],
            removed_groups: vec![ReplicaGroupId(2u128.to_be_bytes())],
            unavailable_replicas: vec![rid(2)],
            ..TopologyDelta::default()
        }))
        .unwrap();
    assert!(changed);

    let expected = loaded(snapshot(
        14,
        2,
        vec![
            agent(0, NodeState::Active),
            agent(1, NodeState::Active),
            agent(2, NodeState::Fenced),
            agent(4, NodeState::Active),
        ],
        vec![group(0, &[0, 1, 4], 2), group(2, &[0, 2, 4], 2)],
    ));
    assert_eq!(state, expected);
    assert_eq!(
        state.to_cluster_map_epoch(),
        expected.to_cluster_map_epoch()
    );
    assert_eq!(state.to_cluster_map_epoch().min_term, 2);

    // Unfencing node 2 clears it from unavailable_replicas.
    state
        .apply_watch_reply(delta(TopologyDelta {
            from_revision: 14,
            to_revision: 15,
            epoch: 2,
            upserted_agents: vec![agent(2, NodeState::Active)],
            ..TopologyDelta::default()
        }))
        .unwrap();
    assert_eq!(state.unavailable_replicas().len(), 0);
}

#[test]
fn unchanged_noop_replies_return_false_without_mutation() {
    let mut state = loaded(snapshot(5, 3, vec![agent(0, NodeState::Active)], vec![]));
    let before = state.clone();
    assert!(!state.apply_watch_reply(reply(5, 3)).unwrap());
    let noop = TopologyDelta {
        from_revision: 5,
        to_revision: 5,
        epoch: 3,
        ..TopologyDelta::default()
    };
    assert!(!state.apply_watch_reply(delta(noop)).unwrap());
    assert_eq!(state, before);
}

#[test]
fn gaps_resync_flags_and_partial_pages_fail_closed() {
    let snap = snapshot(5, 3, vec![agent(0, NodeState::Active)], vec![]);

    let mut gap = loaded(snap.clone());
    let err = gap.apply_watch_reply(delta(TopologyDelta {
        from_revision: 6,
        to_revision: 7,
        epoch: 3,
        upserted_agents: vec![agent(1, NodeState::Active)],
        ..TopologyDelta::default()
    }));
    assert!(err.is_err());
    assert!(!gap.is_loaded());
    assert_eq!(gap.watch_request(1_000).since_revision, 0);

    let mut overflow = loaded(snap.clone());
    let resync = TopologyDelta {
        from_revision: 5,
        to_revision: 9,
        epoch: 3,
        requires_full_resync: true,
        ..TopologyDelta::default()
    };
    assert!(overflow.apply_watch_reply(delta(resync)).is_err());
    assert_eq!(overflow.watch_request(1_000).since_revision, 0);

    let mut regress = loaded(snap.clone());
    let older = TopologyDelta {
        from_revision: 5,
        to_revision: 6,
        epoch: 2,
        upserted_agents: vec![agent(1, NodeState::Active)],
        ..TopologyDelta::default()
    };
    assert!(regress.apply_watch_reply(delta(older)).is_err());
    assert!(!regress.is_loaded());

    let mut stale_noop = loaded(snap.clone());
    assert!(stale_noop.apply_watch_reply(reply(8, 3)).is_err());
    assert!(!stale_noop.is_loaded());

    let mut fresh = ClusterMapState::default();
    assert!(fresh.apply_watch_reply(reply(0, 0)).is_err());

    let mut paged = loaded(snap.clone());
    let before = paged.clone();
    let partial = WatchTopologyDeltaReply {
        active_features: None,
        next_snapshot_cursor: Some(SnapshotResyncCursor {
            snapshot_revision: 12,
            agent_offset: 1,
            group_offset: 0,
            unavailable_offset: 0,
        }),
        ..full(snapshot(12, 4, vec![agent(9, NodeState::Active)], vec![]))
    };
    assert!(paged.apply_watch_reply(partial).is_err());
    assert_eq!(paged, before);

    // A subsequent full snapshot recovers cleanly after reset.
    assert!(gap.apply_watch_reply(full(snap.clone())).unwrap());
    assert_eq!(gap, loaded(snap));
}

#[test]
fn coalesced_fail_then_recover_delta_matches_full_snapshot() {
    let base_agents: Vec<_> = (0..4).map(|n| agent(n, NodeState::Active)).collect();
    let groups = vec![group(0, &[0, 1, 2], 1), group(1, &[1, 2, 3], 1)];
    let mut state = loaded(snapshot(20, 1, base_agents.clone(), groups.clone()));

    // A stale coalesced window: node 1 failed then recovered, node 3 failed then was removed,
    // yet both still appear in `unavailable_replicas`. Node 2 stays in maintenance.
    assert!(
        state
            .apply_watch_reply(delta(TopologyDelta {
                from_revision: 20,
                to_revision: 23,
                epoch: 1,
                upserted_agents: vec![
                    agent(1, NodeState::Active),
                    agent(2, NodeState::Maintenance),
                ],
                removed_agents: vec![rid(3)],
                unavailable_replicas: vec![rid(1), rid(2), rid(3)],
                ..TopologyDelta::default()
            }))
            .unwrap()
    );

    let expected = loaded(snapshot(
        23,
        1,
        vec![
            agent(0, NodeState::Active),
            agent(1, NodeState::Active),
            agent(2, NodeState::Maintenance),
        ],
        groups,
    ));
    assert_eq!(state, expected);
    assert_eq!(
        state.to_cluster_map_epoch(),
        expected.to_cluster_map_epoch()
    );
    assert_eq!(
        state.unavailable_replicas().copied().collect::<Vec<_>>(),
        vec![rid(2)]
    );

    // A full snapshot carrying a stale unavailable list is normalized from node_state too.
    let mut stale = snapshot(23, 1, base_agents, vec![]);
    stale.unavailable_replicas = vec![rid(0)];
    assert_eq!(loaded(stale).unavailable_replicas().len(), 0);
}
