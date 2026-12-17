use super::common::{
    SingleNode, audit_verified, base_cfg, free_port, group_id, mk_admin, mk_agent_record, mk_group,
    replica_id, sample_agent_status, sample_heartbeat, topology, wait_for_leader,
};
use contracts::{
    agent::{MaintenanceKind, NodeState},
    controller::{ConsensusHeartbeat, JoinTokenSpec, PeerRole, VoteRequest},
    replication::{
        AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId, ReplicaRole,
        ReplicateReply,
    },
};
use gamja_controller::{
    ControllerNode,
    audit::AuditInput,
    config::{ControllerConfig, ControllerPeerConfig, init_cluster},
    consensus::{ConsensusEngine, ConsensusRole, ProposeError, ReadConsistency},
    failover::reconcile_once,
    liveness::LivenessLeaseTable,
    store::{ControllerCommand as Cmd, ControllerStore},
};
use model::Result;
use pki::now_ms;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, TcpStream},
    sync::watch,
};
use transport::{
    PreboundListener, bootstrap::agents_to_endpoints_with_groups, control::GroupPromotionResult,
};
use zeroize::Zeroizing;

/// Deterministic directed TCP relay matrix simulating arbitrary asymmetric partitions
/// between 3 real mTLS `ControllerNode`s without needing root privileges or firewall rules.
struct PartitionProxyMatrix {
    ports: [[u16; 3]; 3],
    links: [[Option<watch::Sender<bool>>; 3]; 3],
    shutdown: watch::Sender<bool>,
    rt: Option<tokio::runtime::Runtime>,
}

impl PartitionProxyMatrix {
    fn start(target_ports: [u16; 3]) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (shutdown, _) = watch::channel(false);
        let mut ports = [[0u16; 3]; 3];
        let mut links: [[Option<watch::Sender<bool>>; 3]; 3] = Default::default();

        for src in 0..3 {
            for dst in 0..3 {
                if src == dst {
                    continue;
                }
                let target = SocketAddr::from((Ipv4Addr::LOCALHOST, target_ports[dst]));
                let (allow_tx, allow_rx) = watch::channel(true);
                let mut stop_rx = shutdown.subscribe();
                let bound_port = rt.block_on(async {
                    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                    let local_port = listener.local_addr().unwrap().port();
                    tokio::spawn(async move {
                        loop {
                            let accepted = tokio::select! {
                                _ = stop_rx.wait_for(|done| *done) => break,
                                res = listener.accept() => res,
                            };
                            let Ok((mut inbound, _)) = accepted else {
                                break;
                            };
                            let mut link_rx = allow_rx.clone();
                            if !*link_rx.borrow() {
                                continue;
                            }
                            let mut conn_stop = stop_rx.clone();
                            tokio::spawn(async move {
                                let connect_res = tokio::select! {
                                    _ = conn_stop.wait_for(|done| *done) => return,
                                    _ = link_rx.wait_for(|allowed| !*allowed) => return,
                                    res = TcpStream::connect(target) => res,
                                };
                                let Ok(mut outbound) = connect_res else {
                                    return;
                                };
                                let _ = inbound.set_nodelay(true);
                                let _ = outbound.set_nodelay(true);
                                tokio::select! {
                                    _ = copy_bidirectional(&mut inbound, &mut outbound) => {}
                                    _ = link_rx.wait_for(|allowed| !*allowed) => {}
                                    _ = conn_stop.wait_for(|done| *done) => {}
                                }
                            });
                        }
                    });
                    local_port
                });
                (ports[src][dst], links[src][dst]) = (bound_port, Some(allow_tx));
            }
        }
        Self {
            ports,
            links,
            shutdown,
            rt: Some(rt),
        }
    }

    fn set_link(&self, src: usize, dst: usize, allowed: bool) {
        if let Some(tx) = &self.links[src][dst] {
            let _ = tx.send(allowed);
        }
    }

    fn heal_all(&self) {
        for src in 0..3 {
            for dst in 0..3 {
                if src != dst {
                    self.set_link(src, dst, true);
                }
            }
        }
    }
}

impl Drop for PartitionProxyMatrix {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(rt) = self.rt.take() {
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}

fn wait_until_rt(
    rt: &tokio::runtime::Runtime,
    timeout: Duration,
    mut pred: impl FnMut() -> bool,
) -> bool {
    rt.block_on(async {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        pred()
    })
}

fn build_partitionable_three_node_cluster(
    root: &std::path::Path,
    cid: &str,
) -> Result<(
    Vec<ControllerConfig>,
    [PreboundListener; 3],
    gamja_controller::config::ClusterInitOutput,
    PartitionProxyMatrix,
)> {
    let listeners = [
        PreboundListener::bind_loopback_ephemeral()?,
        PreboundListener::bind_loopback_ephemeral()?,
        PreboundListener::bind_loopback_ephemeral()?,
    ];
    let real_ports = [
        listeners[0].addr().port(),
        listeners[1].addr().port(),
        listeners[2].addr().port(),
    ];
    let (names, ids) = (
        ["ctrl-1", "ctrl-2", "ctrl-3"],
        [replica_id(1), replica_id(2), replica_id(3)],
    );
    let matrix = PartitionProxyMatrix::start(real_ports);
    let mk_peers = |i: usize, ps: [u16; 3]| -> Vec<ControllerPeerConfig> {
        (0..3)
            .filter(|&j| j != i)
            .map(|j| ControllerPeerConfig {
                replica_id: ids[j],
                node_id: names[j].into(),
                addr: format!("https://127.0.0.1:{}", ps[j]),
            })
            .collect()
    };
    let mut cfgs: Vec<ControllerConfig> = (0..3)
        .map(|i| {
            let mut cfg = base_cfg(
                root,
                cid,
                group_id(19),
                ids[i],
                names[i],
                real_ports[i],
                mk_peers(i, real_ports),
            );
            (
                cfg.heartbeat_interval_ms,
                cfg.election_timeout_min_ms,
                cfg.election_timeout_max_ms,
                cfg.failover_grace_ms,
            ) = (80, 250, 450, 0);
            cfg
        })
        .collect();
    let init = init_cluster(&cfgs)?;
    for (i, cfg) in cfgs.iter_mut().enumerate() {
        cfg.peers = mk_peers(i, matrix.ports[i]);
    }
    Ok((cfgs, listeners, init, matrix))
}

#[test]
fn asymmetric_quorum_partition_forces_leader_step_down_failover_and_clean_rejoin() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (configs, listeners, init, matrix) =
        build_partitionable_three_node_cluster(dir.path(), "asym-partition-cluster")?;
    let wait_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let nodes: Vec<Option<ControllerNode>> = configs
        .iter()
        .cloned()
        .zip(listeners)
        .map(|(c, l)| Ok(Some(ControllerNode::start_with_listener(c, Some(l))?)))
        .collect::<Result<_>>()?;
    let ldr = wait_for_leader(&nodes, Duration::from_secs(5)).expect("initial leader");
    let (f1, f2) = ((ldr + 1) % 3, (ldr + 2) % 3);
    let node_at = |i: usize| nodes[i].as_ref().unwrap();

    let initial_term = node_at(ldr).store().raft_meta().current_term;
    node_at(ldr)
        .consensus()
        .propose(Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(50),
                "pre-partition-agent",
                "rack-a",
                17_050,
                ReplicaRole::Standalone,
                None,
            )),
        })
        .unwrap()
        .into_result()?;
    assert!(wait_until_rt(&wait_rt, Duration::from_secs(3), || {
        (0..3).all(|i| {
            node_at(i)
                .store()
                .find_agent_by_node_id("pre-partition-agent")
                .ok()
                .flatten()
                .is_some()
        })
    }));

    // Asymmetric partition isolating `ldr` while `f1 <-> f2` retains majority quorum.
    matrix.set_link(ldr, f1, false);
    matrix.set_link(ldr, f2, false);
    matrix.set_link(f2, ldr, false);
    assert!(wait_until_rt(&wait_rt, Duration::from_secs(5), || {
        [f1, f2].into_iter().any(|i| {
            node_at(i).is_leader() && node_at(i).store().raft_meta().current_term > initial_term
        }) && !node_at(ldr).is_leader()
    }));
    let new_ldr = [f1, f2]
        .into_iter()
        .find(|&i| node_at(i).is_leader())
        .unwrap();
    assert!(node_at(new_ldr).store().raft_meta().current_term > initial_term);

    // Cut remaining link -> old leader drops quorum lease and fails closed on writes & reads.
    matrix.set_link(f1, ldr, false);
    assert!(wait_until_rt(&wait_rt, Duration::from_secs(3), || {
        !node_at(ldr).is_leader() && !node_at(ldr).has_active_quorum()
    }));
    let old_cons = node_at(ldr).consensus();
    assert!(
        matches!(
            old_cons.require_leader(),
            Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_))
        ) && matches!(
            old_cons.require_read(ReadConsistency::Lease),
            Err(ProposeError::NoQuorum(_))
        ) && matches!(
            old_cons.propose(Cmd::UpsertAgent {
                record: Box::new(mk_agent_record(
                    replica_id(99),
                    "split-brain-stale-agent",
                    "rack-z",
                    17_099,
                    ReplicaRole::Standalone,
                    None
                )),
            }),
            Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_))
        )
    );

    // Majority commits writes while `ldr` is partitioned; partitioned node fails closed on linearizable read.
    let admin = mk_admin(
        vec![
            configs[f1].advertise_addr.clone(),
            configs[f2].advertise_addr.clone(),
        ],
        &init,
    )?;
    let _ = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("post-partition-agent".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    node_at(new_ldr)
        .consensus()
        .propose(Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(51),
                "post-partition-agent",
                "rack-b",
                17_051,
                ReplicaRole::Standalone,
                None,
            )),
        })
        .unwrap()
        .into_result()?;
    assert!(matches!(
        old_cons.require_read(ReadConsistency::Linearizable),
        Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
    ));

    // Heal all links -> old leader catches up with zero split-brain records and intact audit chain.
    let mut rev_rx = old_cons.subscribe_revision();
    let target_rev = node_at(new_ldr).store().raft_meta().revision;
    matrix.heal_all();
    wait_rt.block_on(async {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            rev_rx.wait_for(|&r| r >= target_rev),
        )
        .await;
    });
    assert!(wait_until_rt(&wait_rt, Duration::from_secs(3), || {
        node_at(ldr).has_active_quorum()
            && node_at(ldr)
                .store()
                .find_agent_by_node_id("post-partition-agent")
                .ok()
                .flatten()
                .is_some()
    }));
    let expected_term = node_at(new_ldr).store().raft_meta().current_term;
    for i in 0..3 {
        let s = node_at(i).store();
        assert!(
            s.raft_meta().current_term == expected_term
                && s.find_agent_by_node_id("pre-partition-agent")?.is_some()
                && s.find_agent_by_node_id("post-partition-agent")?.is_some()
                && s.find_agent_by_node_id("split-brain-stale-agent")?
                    .is_none()
        );
    }
    audit_verified(&admin)?;
    for n in nodes.into_iter().flatten() {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn deterministic_raft_stale_term_fencing_and_uncommitted_log_truncation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (gid, id_a, id_b, id_c) = (group_id(21), replica_id(1), replica_id(2), replica_id(3));
    let mk_eng = |name: &str, rid: ReplicaId| {
        let mut cfg = base_cfg(
            dir.path(),
            "det-raft-fence",
            gid,
            rid,
            name,
            free_port(),
            vec![],
        );
        (
            cfg.metrics_bind,
            cfg.heartbeat_interval_ms,
            cfg.election_timeout_min_ms,
            cfg.election_timeout_max_ms,
        ) = (None, 80, 250, 450);
        let store = Arc::new(ControllerStore::open(&cfg.state_dir, gid, rid).unwrap());
        ConsensusEngine::new(cfg, store, vec![], vec![], Zeroizing::new(vec![])).unwrap()
    };
    let (eng_a, eng_b, eng_c) = (
        mk_eng("ctrl-a", id_a),
        mk_eng("ctrl-b", id_b),
        mk_eng("ctrl-c", id_c),
    );
    let agent_cmd = |id, name: &str, rack: &str, port| Cmd::UpsertAgent {
        record: Box::new(mk_agent_record(
            replica_id(id),
            name,
            rack,
            port,
            ReplicaRole::Standalone,
            None,
        )),
    };

    // 1. Commit order 1 at term 1 across A, B, C; stage uncommitted order 2 on A & B.
    let b1 = eng_a.store().stage_leader_batch(
        AuthorityTerm(1),
        &agent_cmd(10, "base-agent", "rack-1", 17_010),
    )?;
    eng_a.store().apply_committed_up_to(b1.last_order())?;
    for e in [&eng_b, &eng_c] {
        assert!(matches!(
            e.replicate_batch(&b1)?,
            ReplicateReply::Accepted {
                durable_order: 1,
                ..
            }
        ));
        e.store().apply_committed_up_to(1)?;
    }
    let stale_b2 = eng_a.store().stage_leader_batch(
        AuthorityTerm(1),
        &agent_cmd(11, "stale-uncommitted-agent", "rack-stale", 17_011),
    )?;
    assert!(
        matches!(
            eng_b.replicate_batch(&stale_b2)?,
            ReplicateReply::Accepted {
                durable_order: 2,
                ..
            }
        ) && eng_b.store().raft_meta().committed_order == 1
    );

    // 2. Candidate C wins vote at term 2 -> stale leader A is fenced on ReadFence, ReplicateBatch, Heartbeat.
    let vote = eng_b.handle_vote(VoteRequest {
        group: gid,
        term: AuthorityTerm(2),
        candidate: id_c,
        last_order: 2,
        last_term: AuthorityTerm(1),
    })?;
    let stale_b3 = eng_a.store().stage_leader_batch(
        AuthorityTerm(1),
        &agent_cmd(12, "stale-after-fence", "rack-stale", 17_012),
    )?;
    let hb = eng_b.handle_heartbeat(ConsensusHeartbeat {
        group: gid,
        term: AuthorityTerm(1),
        leader: id_a,
        leader_commit: 3,
        leader_commit_term: AuthorityTerm(1),
        leader_addr: "https://127.0.0.1:7443".into(),
    })?;
    assert!(
        vote.granted
            && vote.term == AuthorityTerm(2)
            && eng_b.role() == ConsensusRole::Follower
            && eng_b.read_fence(ReadFenceRequest {
                group: gid,
                term: AuthorityTerm(1),
                leader: id_a,
                read_order: 2
            })? == ReadFenceReply::StaleTerm {
                current_term: AuthorityTerm(2)
            }
            && eng_b.replicate_batch(&stale_b3)?
                == ReplicateReply::StaleTerm {
                    current_term: AuthorityTerm(2)
                }
            && hb.term == AuthorityTerm(2)
            && eng_b.store().raft_meta().committed_order == 1
    );

    // 3. New leader C replicates authoritative order 2 -> B truncates stale suffix and applies C's entry.
    eng_c.store().persist_term_and_vote(2, Some(id_c))?;
    let mut c_b2 = eng_c.store().stage_leader_batch(
        AuthorityTerm(2),
        &agent_cmd(20, "authoritative-term2-agent", "rack-2", 17_020),
    )?;
    c_b2.leader_commit = 2;
    assert!(
        eng_b.replicate_batch(&c_b2)?
            == ReplicateReply::Accepted {
                term: AuthorityTerm(2),
                durable_order: 2
            }
            && eng_b.store().raft_meta().applied_order == 2
            && eng_b
                .store()
                .find_agent_by_node_id("authoritative-term2-agent")?
                .is_some()
            && eng_b
                .store()
                .find_agent_by_node_id("stale-uncommitted-agent")?
                .is_none()
            && eng_b
                .store()
                .find_agent_by_node_id("stale-after-fence")?
                .is_none()
    );
    Ok(())
}

#[test]
fn clock_skew_and_expired_lease_writer_fencing_prevents_split_brain() -> Result<()> {
    // Part A: Deterministic LivenessLeaseTable clock-skew & monotonicity invariants.
    {
        let table = LivenessLeaseTable::new(5_000);
        let (r1, r2, t0) = (replica_id(1), replica_id(2), 1_700_000_000_000u64);
        table.on_become_leader(t0);
        assert!(
            table.in_leader_grace_window() && table.effective_heartbeat_ms(r1, t0 - 120_000) == t0
        );
        table.record_heartbeat(
            r1,
            "skewed-forward",
            t0 + 60_000,
            vec![MaintenanceKind::Scrub],
            None,
            false,
        );
        assert!(
            table.effective_heartbeat_ms(r1, t0) == t0 + 60_000
                && t0.saturating_sub(t0 + 60_000) == 0
        );
        table.record_alive(r2, "mono-agent", t0 + 500);
        table.record_alive(r2, "mono-agent", t0 - 10_000);
        assert_eq!(table.effective_heartbeat_ms(r2, 0), t0 + 500);
        table.on_step_down();
        assert!(
            !table.in_leader_grace_window()
                && table.lease_count() == 0
                && table.leader_elected_at_ms() == 0
        );
    }

    // Part B: Expired-lease failover, stale-writer split-brain fencing, and ReplicaGroup upsert audit.
    let c = SingleNode::start_with("clock-skew-fence-cluster", |cfg| {
        (
            cfg.heartbeat_interval_ms,
            cfg.election_timeout_min_ms,
            cfg.election_timeout_max_ms,
            cfg.failover_grace_ms,
            cfg.failover_check_interval_ms,
        ) = (5, 20, 40, 2_000, 60_000);
    })?;
    let api = c.api();

    let grp = group_id(31);
    let (r_stale, r_new, r_fol) = (replica_id(31), replica_id(32), replica_id(33));
    let initial_now_ms = now_ms();
    let expired_ts = initial_now_ms.saturating_sub(10_000);

    let mk_group_agent = |rid: ReplicaId, name: &str, role: ReplicaRole, term: u64, hb_ms: u64| {
        let mut st = sample_agent_status(
            rid,
            name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 17_300 + u16::from(rid.0[15]))),
            role,
            NodeState::Active,
        );
        (st.group_id, st.last_term) = (Some(grp), AuthorityTerm(term));
        let mut rec = mk_agent_record(
            rid,
            name,
            "rack-1",
            17_300 + u16::from(rid.0[15]),
            role,
            Some(st),
        );
        rec.last_heartbeat_ms = hb_ms;
        rec
    };
    for rec in [
        mk_group_agent(r_stale, "writer-stale", ReplicaRole::Primary, 1, expired_ts),
        mk_group_agent(
            r_new,
            "writer-new",
            ReplicaRole::Follower,
            1,
            initial_now_ms,
        ),
        mk_group_agent(
            r_fol,
            "writer-fol",
            ReplicaRole::Follower,
            1,
            initial_now_ms,
        ),
    ] {
        c.propose_ok(Cmd::UpsertAgent {
            record: Box::new(rec),
        })?;
    }

    let ephemeral = c.node().ephemeral();
    ephemeral.on_become_leader(expired_ts);
    let wait_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    assert!(wait_until_rt(&wait_rt, Duration::from_secs(1), || {
        !ephemeral.in_leader_grace_window()
    }));
    let fresh_ms = now_ms();
    ephemeral.record_alive(r_new, "writer-new", fresh_ms);
    ephemeral.record_alive(r_fol, "writer-fol", fresh_ms);

    reconcile_once(c.node().consensus())?;
    let snap1 = c.admin.cluster_snapshot()?;
    let g1 = snap1
        .replica_groups
        .iter()
        .find(|g| g.group_id == grp)
        .unwrap();
    let stale1 = snap1
        .agents
        .iter()
        .find(|a| a.replica_id == r_stale)
        .unwrap();
    assert!(
        stale1.node_state == NodeState::Fenced
            && g1.term == AuthorityTerm(2)
            && !g1.sub_quorum_fail_closed
    );

    c.propose_ok(Cmd::RecordPromotionAudit(Box::new(
        gamja_controller::store::RecordPromotionAuditCmd {
            epoch: 2,
            promotions: vec![GroupPromotionResult {
                group_id: grp,
                new_leader: r_new,
                term: AuthorityTerm(2),
                durable_order: 10,
                surviving_members: vec![r_new, r_fol],
            }],
            reported_at_ms: now_ms(),
            audit: AuditInput {
                timestamp_ms: now_ms(),
                actor: "writer-new".into(),
                actor_role: PeerRole::Agent,
                action: "promotion_audit".into(),
                target: "epoch:2".into(),
                confirmation_digest: None,
                outcome: "ok".into(),
                detail: "promoted writer-new after expired lease fence".into(),
            },
        },
    )))?;

    let stale_peer = api.peer(PeerRole::Agent, "writer-stale");
    let send_stale_hb = |role, term| {
        let mut st = sample_agent_status(
            r_stale,
            "writer-stale",
            SocketAddr::from((Ipv4Addr::LOCALHOST, 17_331)),
            role,
            NodeState::Active,
        );
        (st.group_id, st.last_term) = (Some(grp), AuthorityTerm(term));
        assert_eq!(
            api.post_heartbeat(&stale_peer, &sample_heartbeat(st))
                .status,
            200
        );
    };
    send_stale_hb(ReplicaRole::Primary, 1);
    send_stale_hb(ReplicaRole::Primary, 2);
    c.propose_ok(Cmd::UpsertAgent {
        record: Box::new(mk_group_agent(
            r_stale,
            "writer-stale",
            ReplicaRole::Primary,
            1,
            now_ms() + 300_000,
        )),
    })?;

    let disc = topology(&c.admin)?;
    let g2 = disc
        .replica_groups
        .iter()
        .find(|g| g.group_id == grp)
        .unwrap();
    let rec_stale = disc
        .agents
        .iter()
        .find(|a| a.replica_id == r_stale)
        .unwrap();
    let eps = agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups);
    assert!(
        g2.leader_replica == r_new
            && g2.term == AuthorityTerm(2)
            && rec_stale.role == ReplicaRole::Follower
            && rec_stale.node_state == NodeState::Fenced
            && eps
                .iter()
                .any(|e| e.node_id == "writer-new" && e.is_primary)
            && !eps
                .iter()
                .any(|e| e.node_id == "writer-stale" && e.is_primary)
    );

    // Clean recovery as Follower at term 2 + ReplicaGroup upsert tracks leader & preserves audit chain.
    send_stale_hb(ReplicaRole::Follower, 2);
    let recovered = topology(&c.admin)?
        .agents
        .into_iter()
        .find(|a| a.replica_id == r_stale)
        .unwrap();
    assert!(recovered.role == ReplicaRole::Follower && recovered.node_state == NodeState::Active);

    let extra_grp = group_id(42);
    c.propose_ok(Cmd::UpsertReplicaGroup {
        record: Box::new(mk_group(
            extra_grp,
            replica_id(2),
            vec![replica_id(1), replica_id(2)],
        )),
    })?;
    assert_eq!(
        c.node()
            .store()
            .find_replica_group(extra_grp)?
            .unwrap()
            .leader_replica,
        replica_id(2)
    );
    audit_verified(&c.admin)?;
    c.shutdown()
}
