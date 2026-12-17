use super::common::{
    SingleNode, ThreeNode, de, enroll_peer, group_id, mk_agent_record, mk_group, rep_u16,
    replica_id, sample_agent_status, sample_heartbeat, topology, wait_for_leader, watch_req,
};
use contracts::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    controller::{AggregatedLivenessReport, PeerRole, compute_tree_position},
    replication::{AuthorityTerm, ErasurePolicy, ErasureScheme, ReplicaId, ReplicaRole},
};
use gamja_controller::{
    ControllerNode,
    config::DEFAULT_STATE_CAPACITY_BYTES,
    failover::{ReconcileOutcome, reconcile_once, reconcile_once_at},
    store::ControllerCommand as Cmd,
    svc::autopilot::isolate_gray_failure_candidates,
};
use model::{Error, Result};
use pki::now_ms;
use std::{
    net::{Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    thread,
    time::Duration,
};
use transport::{
    ControllerClient,
    control::{GroupPromotionResult, PromotionAuditRequest},
};

fn seed_agents(
    c: &SingleNode,
    ids: RangeInclusive<u16>,
    rack: &str,
    base_port: u16,
    meta: bool,
) -> Result<()> {
    let cmds: Vec<_> = ids
        .map(|i| {
            let nm = format!("node-{i:04}");
            let st = meta.then(|| {
                let mut s = sample_agent_status(
                    rep_u16(i),
                    &nm,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, base_port + i)),
                    ReplicaRole::Standalone,
                    NodeState::Active,
                );
                s.group_id = None;
                s
            });
            let mut r = mk_agent_record(
                rep_u16(i),
                nm,
                rack,
                base_port + i,
                ReplicaRole::Standalone,
                st,
            );
            if meta {
                (
                    r.last_heartbeat_ms,
                    r.zone,
                    r.media_class,
                    r.tier_role,
                    r.primary_affinity,
                ) = (
                    1_000,
                    Some("zone-a".into()),
                    Some("nvme".into()),
                    Some("hot".into()),
                    Some(100),
                );
            }
            Cmd::UpsertAgent {
                record: Box::new(r),
            }
        })
        .collect();
    for ch in cmds.chunks(32) {
        c.propose_ok(Cmd::Batch {
            commands: ch.to_vec(),
        })?;
    }
    Ok(())
}

fn deliver_heartbeats(agents: &mut [(ControllerClient, AgentStatus)]) -> Result<()> {
    for (cli, st) in agents.iter_mut() {
        st.uptime_secs += 1;
        cli.heartbeat(&sample_heartbeat(st.clone()))?;
    }
    Ok(())
}

fn assert_grace_phase(
    leader: &ControllerNode,
    admin: &ControllerClient,
    expected: &[(ReplicaId, NodeState)],
    term: AuthorityTerm,
    epoch: u64,
) -> Result<()> {
    let snap = admin.cluster_snapshot()?;
    assert_eq!(snap.agents.len(), expected.len());
    for &(rid, st) in expected {
        assert_eq!(
            snap.agents
                .iter()
                .find(|a| a.replica_id == rid)
                .unwrap()
                .node_state,
            st
        );
    }
    assert!(
        snap.replica_groups.len() == 1
            && snap.replica_groups[0].term == term
            && leader.store().raft_meta().cluster_epoch == epoch
    );
    Ok(())
}

#[test]
fn leader_failover_respects_leader_grace_window_zero_false_failovers() -> Result<()> {
    let mut c = ThreeNode::start_with("grace-window-cluster", |cfg| {
        (
            cfg.heartbeat_interval_ms,
            cfg.failover_grace_ms,
            cfg.failover_check_interval_ms,
        ) = (300, 5_000, 0);
    })?;
    assert!(
        c.nodes
            .iter()
            .flatten()
            .all(|n| !n.has_background_failover_reconciler())
    );

    let mut agents = Vec::new();
    for i in 1..=3u8 {
        let nm = format!("grace-agent-{i}");
        let (_, _, cli) = enroll_peer(&c.admin, &c.seeds, PeerRole::Agent, &nm)?;
        let st = sample_agent_status(
            replica_id(i),
            &nm,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 21_000 + u16::from(i))),
            if i == 1 {
                ReplicaRole::Primary
            } else {
                ReplicaRole::Follower
            },
            NodeState::Active,
        );
        agents.push((cli, st));
    }
    let all_active = [
        (replica_id(1), NodeState::Active),
        (replica_id(2), NodeState::Active),
        (replica_id(3), NodeState::Active),
    ];

    // Phase 1: Before handoff.
    deliver_heartbeats(&mut agents)?;
    let old = c.nodes[c.leader].as_ref().unwrap();
    let pre_max = agents
        .iter()
        .map(|(_, s)| old.ephemeral().effective_heartbeat_ms(s.replica_id, 0))
        .max()
        .unwrap();
    let t_pre = pre_max
        .max(old.ephemeral().leader_elected_at_ms() + old.ephemeral().leader_grace_window_ms());
    assert!(
        old.ephemeral().lease_count() == 3
            && reconcile_once_at(old.consensus(), t_pre)?
                == ReconcileOutcome::ScannedHealthy { agents_scanned: 3 }
    );
    assert_grace_phase(old, &c.admin, &all_active, AuthorityTerm(1), 1)?;

    // Leader handoff -> Phase 2: During grace window, reconciliation is suppressed.
    drop(c.nodes[c.leader].take().unwrap());
    let nl = wait_for_leader(&c.nodes, Duration::from_secs(5)).expect("new leader");
    assert_ne!(nl, c.leader);
    let new_l = c.nodes[nl].as_ref().unwrap();
    let (elected, gwin) = (
        new_l.ephemeral().leader_elected_at_ms(),
        new_l.ephemeral().leader_grace_window_ms(),
    );
    assert!(
        elected > 0
            && gwin == 600
            && new_l.ephemeral().lease_count() == 0
            && reconcile_once_at(new_l.consensus(), elected + gwin / 2)?
                == ReconcileOutcome::SkippedInLeaderGraceWindow
    );
    assert_grace_phase(new_l, &c.admin, &all_active, AuthorityTerm(1), 1)?;

    // Phase 3: Post-grace after re-heartbeats.
    deliver_heartbeats(&mut agents)?;
    let post_max = agents
        .iter()
        .map(|(_, s)| new_l.ephemeral().effective_heartbeat_ms(s.replica_id, 0))
        .max()
        .unwrap();
    assert!(
        new_l.ephemeral().lease_count() == 3
            && reconcile_once_at(new_l.consensus(), post_max.max(elected + gwin))?
                == ReconcileOutcome::ScannedHealthy { agents_scanned: 3 }
    );
    assert_grace_phase(new_l, &c.admin, &all_active, AuthorityTerm(1), 1)?;
    c.shutdown()
}

#[test]
fn leader_grace_window_suppresses_expired_lease_during_grace_and_fences_after_grace() -> Result<()>
{
    let c = SingleNode::start_with("grace-window-controlled", |cfg| {
        (
            cfg.heartbeat_interval_ms,
            cfg.failover_grace_ms,
            cfg.failover_check_interval_ms,
        ) = (300, 200, 0);
    })?;
    assert!(!c.node().has_background_failover_reconciler());
    let (r1, r2, r3) = (replica_id(1), replica_id(2), replica_id(3));
    c.propose_ok(Cmd::Batch {
        commands: vec![
            Cmd::UpsertAgent {
                record: Box::new(mk_agent_record(
                    r1,
                    "ctrl-grace-agent-1",
                    "rack-1",
                    22_001,
                    ReplicaRole::Primary,
                    None,
                )),
            },
            Cmd::UpsertAgent {
                record: Box::new(mk_agent_record(
                    r2,
                    "ctrl-grace-agent-2",
                    "rack-2",
                    22_002,
                    ReplicaRole::Follower,
                    None,
                )),
            },
            Cmd::UpsertAgent {
                record: Box::new(mk_agent_record(
                    r3,
                    "ctrl-grace-agent-3",
                    "rack-3",
                    22_003,
                    ReplicaRole::Follower,
                    None,
                )),
            },
            Cmd::UpsertReplicaGroup {
                record: Box::new(mk_group(group_id(1), r1, vec![r1, r2, r3])),
            },
        ],
    })?;
    let (elected, gwin) = (
        c.node().ephemeral().leader_elected_at_ms(),
        c.node().ephemeral().leader_grace_window_ms(),
    );
    assert_eq!(gwin, 600);
    let t_after = elected + gwin;
    c.node()
        .ephemeral()
        .record_alive(r2, "ctrl-grace-agent-2", t_after);
    c.node()
        .ephemeral()
        .record_alive(r3, "ctrl-grace-agent-3", t_after);

    let all_active = [
        (r1, NodeState::Active),
        (r2, NodeState::Active),
        (r3, NodeState::Active),
    ];
    for eval_ms in [elected + 300, elected + gwin - 1] {
        assert_eq!(
            reconcile_once_at(c.node().consensus(), eval_ms)?,
            ReconcileOutcome::SkippedInLeaderGraceWindow
        );
        assert_grace_phase(c.node(), &c.admin, &all_active, AuthorityTerm(1), 1)?;
    }
    assert_eq!(
        reconcile_once_at(c.node().consensus(), t_after)?,
        ReconcileOutcome::AdvancedEpoch {
            failed_agents: vec![r1]
        }
    );
    assert_grace_phase(
        c.node(),
        &c.admin,
        &[
            (r1, NodeState::Fenced),
            (r2, NodeState::Active),
            (r3, NodeState::Active),
        ],
        AuthorityTerm(2),
        2,
    )?;
    assert!(!c.admin.cluster_snapshot()?.replica_groups[0].sub_quorum_fail_closed);
    c.shutdown()
}

#[test]
fn one_commit_epoch_failover_across_55_groups_in_single_raft_commit() -> Result<()> {
    let c = SingleNode::start_with("epoch-55-groups", |cfg| {
        (
            cfg.heartbeat_interval_ms,
            cfg.failover_grace_ms,
            cfg.failover_check_interval_ms,
        ) = (100, 250, 60_000);
    })?;
    let (r1, r2, r3) = (replica_id(1), replica_id(2), replica_id(3));
    let mut cmds: Vec<_> = [
        (1u16, r1, ReplicaRole::Primary),
        (2, r2, ReplicaRole::Follower),
        (3, r3, ReplicaRole::Follower),
    ]
    .into_iter()
    .map(|(i, r, role)| Cmd::UpsertAgent {
        record: Box::new(mk_agent_record(
            r,
            format!("epoch-agent-{i}"),
            format!("rack-{i}"),
            23_000 + i,
            role,
            None,
        )),
    })
    .collect();
    cmds.extend((1..=55u8).map(|g| Cmd::UpsertReplicaGroup {
        record: Box::new(mk_group(group_id(g), r1, vec![r1, r2, r3])),
    }));
    c.propose_ok(Cmd::Batch { commands: cmds })?;

    thread::sleep(Duration::from_millis(320));
    let now = now_ms();
    c.node().ephemeral().record_alive(r2, "epoch-agent-2", now);
    c.node().ephemeral().record_alive(r3, "epoch-agent-3", now);
    let (wal0, ord0) = (
        c.node().store().wal_sync_count(),
        c.node().store().raft_meta().applied_order,
    );
    reconcile_once(c.node().consensus())?;
    let snap = c.admin.cluster_snapshot()?;
    assert!(
        c.node().store().wal_sync_count() - wal0 == 1
            && c.node().store().raft_meta().applied_order - ord0 == 1
            && c.node().store().raft_meta().cluster_epoch == 2
            && snap.replica_groups.len() == 55
            && snap
                .replica_groups
                .iter()
                .all(|g| g.term == AuthorityTerm(2) && !g.sub_quorum_fail_closed)
            && snap
                .agents
                .iter()
                .find(|a| a.replica_id == r1)
                .unwrap()
                .node_state
                == NodeState::Fenced
    );

    let (_, _, a3) = c.enroll(PeerRole::Agent, "epoch-agent-3")?;
    let rep = a3.report_promotion_audit(&PromotionAuditRequest {
        epoch: 2,
        promotions: (1..=55u8)
            .map(|g| GroupPromotionResult {
                group_id: group_id(g),
                new_leader: r3,
                term: AuthorityTerm(2),
                durable_order: 100,
                surviving_members: vec![r2, r3],
            })
            .collect(),
        reported_at_ms: now_ms(),
    })?;
    assert!(
        rep.recorded_promotions == 55
            && c.admin
                .cluster_snapshot()?
                .replica_groups
                .iter()
                .all(|g| g.leader_replica == r3 && g.term == AuthorityTerm(2))
    );
    c.shutdown()
}

#[test]
fn watch_delta_tree_liveness_gray_failure_brake_and_220_agent_heartbeat_storm() -> Result<()> {
    let c = SingleNode::start_with("scale-single-node", |cfg| {
        (cfg.failover_grace_ms, cfg.state_capacity_bytes) = (0, DEFAULT_STATE_CAPACITY_BYTES);
    })?;
    let (r1, r2, r3) = (rep_u16(1), rep_u16(2), rep_u16(3));
    let (_, _, parent) = c.enroll(PeerRole::Agent, "node-0001")?;

    for (i, r, role) in [
        (1u16, r1, ReplicaRole::Primary),
        (2, r2, ReplicaRole::Follower),
        (3, r3, ReplicaRole::Follower),
    ] {
        c.propose_ok(Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                r,
                format!("node-{i:04}"),
                format!("rack-{i}"),
                26_000 + i,
                role,
                None,
            )),
        })?;
    }
    let mut g10 = mk_group(group_id(10), r1, vec![r1, r2, r3]);
    g10.erasure = Some(ErasureScheme::RS_2_1);
    c.propose_ok(Cmd::UpsertReplicaGroup {
        record: Box::new(g10),
    })?;

    let w0 = c.admin.watch_topology_delta(&watch_req(0))?;
    let rev = w0.revision;
    c.propose_ok(Cmd::UpsertAgent {
        record: Box::new(mk_agent_record(
            rep_u16(4),
            "node-0004",
            "rack-4",
            26_004,
            ReplicaRole::Standalone,
            None,
        )),
    })?;
    let wi = c.admin.watch_topology_delta(&watch_req(rev))?;
    assert!(
        w0.full_snapshot.is_some()
            && w0.delta.unwrap().requires_full_resync
            && wi.full_snapshot.is_none()
            && !wi.delta.as_ref().unwrap().requires_full_resync
            && wi.delta.unwrap().upserted_agents[0].node_id == "node-0004"
    );

    c.node().store().set_max_delta_ring(2)?;
    for i in 5..=8u16 {
        c.propose_ok(Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                rep_u16(i),
                format!("node-{i:04}"),
                "rack-1",
                26_000 + i,
                ReplicaRole::Standalone,
                None,
            )),
        })?;
    }
    let wo = c.admin.watch_topology_delta(&watch_req(rev))?;
    let tree = parent.tree_position(Some("node-0001"))?;
    let exp = compute_tree_position(
        &(1..=8).map(|i| format!("node-{i:04}")).collect::<Vec<_>>(),
        "node-0001",
    )
    .unwrap();
    let w_al = c.node().store().wal_sync_count();
    assert!(matches!(
        parent.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: now_ms(),
            dead_nodes: vec![],
            alive_nodes: vec!["node-0002".into(), "node-0003".into()],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    let lr = parent.report_liveness_delta(&AggregatedLivenessReport {
        reported_at_ms: now_ms(),
        dead_nodes: vec![],
        alive_nodes: vec![],
        degraded_nodes: vec![],
    })?;
    let w_after_lv = c.node().store().wal_sync_count();
    let ec8 = c.admin.get_erasure_status()?;
    let pol = c.admin.upsert_placement_policy(&de(r#"{"policy_id":"default","erasure_policy":"auto","tier1_replicas":3,"failure_domain":"zone","required_zone":null,"preferred_media_class":"nvme","single_node_disk_ec":false,"updated_at_ms":0}"#))?;
    let d1 = c.admin.advance_drain(&de(
        r#"{"target_node_id":"node-0001","timeout_ms":5000,"reason":"fw","force":false}"#,
    ))?;
    let d2 = c.admin.advance_drain(&de(
        r#"{"target_node_id":"node-0002","timeout_ms":5000,"reason":"unsafe","force":false}"#,
    ))?;
    assert!(
        wo.delta.unwrap().requires_full_resync
            && wo.full_snapshot.unwrap().agents.len() == 8
            && tree.cluster_size == 8
            && tree.position.unwrap() == exp
            && lr.accepted_alive == 0
            && lr.transitions_committed == 0
            && w_after_lv == w_al
            && ec8.healthy_nodes == 8
            && ec8.policy == ErasurePolicy::Auto
            && ec8.resolution.tier2_scheme == Some(ErasureScheme::RS_4_2)
            && ec8.resolution.next_upgrade_hint.contains("RS(8,2)")
            && c.admin.get_placement_policy(None)? == pol
            && d1.accepted
            && d1.node_state == NodeState::Maintenance
            && d1.evacuated_groups == 1
            && !d2.accepted
            && d2.node_state == NodeState::Active
    );

    // Gray-failure cascading isolation brake.
    c.propose_ok(Cmd::UpsertAgent {
        record: Box::new(mk_agent_record(
            r1,
            "node-0001",
            "rack-1",
            26_001,
            ReplicaRole::Primary,
            None,
        )),
    })?;
    seed_agents(&c, 9..=10, "rack-1", 26_000, false)?;
    let blk =
        isolate_gray_failure_candidates(c.node().consensus(), &[rep_u16(4), rep_u16(5)], "spike")?;
    blk.events[0].validate()?;
    let ok1 = isolate_gray_failure_candidates(c.node().consensus(), &[r1], "single")?;
    seed_agents(&c, 11..=21, "rack-1", 26_000, false)?;
    let qb = isolate_gray_failure_candidates(c.node().consensus(), &[r2], "quorum")?;
    assert!(
        blk.brake_triggered
            && blk.allowed.is_empty()
            && blk.blocked.len() == 2
            && blk.events[0].event_type == "node.gray_failure_brake_triggered"
            && c.node()
                .store()
                .find_agent_by_replica_id(rep_u16(4))?
                .unwrap()
                .node_state
                == NodeState::Active
            && !ok1.brake_triggered
            && ok1.allowed == [r1]
            && c.node()
                .store()
                .find_agent_by_replica_id(r1)?
                .unwrap()
                .node_state
                == NodeState::Degraded
            && qb.brake_triggered
            && qb.blocked == [r2]
            && c.admin
                .list_events()?
                .iter()
                .filter(|e| e.event_type == "node.gray_failure_brake_triggered")
                .count()
                >= 2
    );

    // Heartbeat storm across 220+ agents -> 0 Raft WAL fsyncs & 0 revision bumps.
    let total = 220u16;
    c.propose_ok(Cmd::UpsertAgent {
        record: Box::new(mk_agent_record(
            r1,
            "node-0001",
            "rack-1",
            26_001,
            ReplicaRole::Primary,
            None,
        )),
    })?;
    seed_agents(&c, 22..=total, "rack-a", 26_000, true)?;
    let (_, _, acli) = c.enroll(PeerRole::Agent, "storm-live-agent")?;
    let mut lst = sample_agent_status(
        rep_u16(999),
        "storm-live-agent",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 25_000)),
        ReplicaRole::Standalone,
        NodeState::Active,
    );
    lst.group_id = None;
    let mut lhb = sample_heartbeat(lst);
    (
        lhb.zone,
        lhb.media_class,
        lhb.tier_role,
        lhb.primary_affinity,
    ) = (
        Some("zone-a".into()),
        Some("nvme".into()),
        Some("hot".into()),
        Some(100),
    );
    acli.heartbeat(&lhb)?;

    let (wal0, app0, rev0) = (
        c.node().store().wal_sync_count(),
        c.node().store().raft_meta().applied_order,
        c.node().store().raft_meta().revision,
    );
    let subtree = parent
        .tree_position(Some("node-0001"))?
        .position
        .unwrap()
        .children_node_ids;
    assert!(!subtree.is_empty());
    assert!(matches!(
        acli.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: now_ms(),
            dead_nodes: vec![],
            alive_nodes: vec!["node-0002".into()],
            degraded_nodes: vec![],
        }),
        Err(Error::Unauthorized)
    ));
    for r in 1..=3u64 {
        (lhb.status.uptime_secs, lhb.status.disk.committed_bytes) = (200 + r * 10, r * 8192);
        (lhb.status.in_flight_maintenance, lhb.in_flight_maintenance) = (
            vec![MaintenanceKind::AutoSealer],
            vec![MaintenanceKind::AutoSealer],
        );
        let lr = parent.report_liveness_delta(&AggregatedLivenessReport {
            reported_at_ms: now_ms(),
            dead_nodes: vec![],
            alive_nodes: subtree.clone(),
            degraded_nodes: vec![],
        })?;
        assert!(
            acli.heartbeat(&lhb)?.revision == rev0
                && lr.accepted_alive == subtree.len()
                && lr.transitions_committed == 0
                && lr.revision == rev0
        );
    }
    let disc = topology(&c.admin)?;
    let le = disc
        .agents
        .iter()
        .find(|a| a.node_id == "storm-live-agent")
        .unwrap();
    assert!(
        c.node().store().wal_sync_count() == wal0
            && c.node().store().raft_meta().applied_order == app0
            && c.node().store().raft_meta().revision == rev0
            && disc.agents.len() == total as usize + 1
            && le.last_status.as_ref().unwrap().in_flight_maintenance
                == [MaintenanceKind::AutoSealer]
            && disc
                .agents
                .iter()
                .find(|a| a.node_id == "node-0193")
                .unwrap()
                .last_heartbeat_ms
                > 1_000
    );
    c.shutdown()
}
