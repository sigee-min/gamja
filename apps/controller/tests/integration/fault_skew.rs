use super::common::{
    ApiCaller, audit_verified, build_single_node_cluster, free_port, group_id, mk_admin,
    mk_agent_record, mk_group, peer, replica_id, sample_agent_status, sample_heartbeat, topology,
    wait_for_leader,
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
    config::{
        ControllerConfig, ControllerPeerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        DEFAULT_FAILOVER_GRACE_MS, DEFAULT_STATE_CAPACITY_BYTES, init_cluster,
    },
    consensus::{ConsensusEngine, ConsensusRole, ProposeError},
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
                                drop(inbound);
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
                ports[src][dst] = bound_port;
                links[src][dst] = Some(allow_tx);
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
    let names = ["ctrl-1", "ctrl-2", "ctrl-3"];
    let ids = [replica_id(1), replica_id(2), replica_id(3)];
    let matrix = PartitionProxyMatrix::start(real_ports);

    let mut cfgs: Vec<ControllerConfig> = (0..3)
        .map(|i| {
            let peers: Vec<ControllerPeerConfig> = (0..3)
                .filter(|&j| j != i)
                .map(|j| ControllerPeerConfig {
                    replica_id: ids[j],
                    node_id: names[j].into(),
                    addr: format!("https://127.0.0.1:{}", real_ports[j]),
                })
                .collect();
            let mut cfg: ControllerConfig = serde_json::from_str(&format!(
                r#"{{"cluster_id":"{cid}","group_id":"{}","replica_id":"{}","node_id":"{}","bind":"127.0.0.1:{}","advertise_addr":"https://127.0.0.1:{}","metrics_bind":"127.0.0.1:0","state_dir":{},"peers":{},"cert_dns_names":["localhost","{}.gamja.local"],"cert_ip_addrs":["127.0.0.1"]}}"#,
                group_id(19).to_hex(),
                ids[i].to_hex(),
                names[i],
                real_ports[i],
                real_ports[i],
                serde_json::to_string(&root.join(names[i])).unwrap(),
                serde_json::to_string(&peers).unwrap(),
                names[i],
            ))
            .unwrap();
            cfg.heartbeat_interval_ms = 80;
            cfg.election_timeout_min_ms = 250;
            cfg.election_timeout_max_ms = 450;
            cfg.failover_grace_ms = 0;
            cfg
        })
        .collect();
    let init = init_cluster(&cfgs)?;
    for (i, cfg) in cfgs.iter_mut().enumerate() {
        cfg.peers = (0..3)
            .filter(|&j| j != i)
            .map(|j| ControllerPeerConfig {
                replica_id: ids[j],
                node_id: names[j].into(),
                addr: format!("https://127.0.0.1:{}", matrix.ports[i][j]),
            })
            .collect();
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
        .map(|(c, listener)| {
            Ok(Some(ControllerNode::start_with_listener(
                c,
                Some(listener),
            )?))
        })
        .collect::<Result<_>>()?;
    let ldr = wait_for_leader(&nodes, Duration::from_secs(5)).expect("initial leader");
    let f1 = (ldr + 1) % 3;
    let f2 = (ldr + 2) % 3;

    // Commit baseline data before injecting the partition and confirm replication to all 3 nodes.
    let initial_term = nodes[ldr]
        .as_ref()
        .unwrap()
        .store()
        .raft_meta()
        .current_term;
    nodes[ldr]
        .as_ref()
        .unwrap()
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
    assert!(
        wait_until_rt(&wait_rt, Duration::from_secs(3), || {
            (0..3).all(|i| {
                nodes[i]
                    .as_ref()
                    .unwrap()
                    .store()
                    .find_agent_by_node_id("pre-partition-agent")
                    .ok()
                    .flatten()
                    .is_some()
            })
        }),
        "baseline entry must replicate to all 3 nodes before partition"
    );

    // Inject asymmetric quorum partition isolating the old leader `ldr`:
    // - `ldr -> f1` and `ldr -> f2` dropped (old leader cannot obtain majority heartbeats or replicate)
    // - `f2 -> ldr` dropped, while `f1 -> ldr` stays open initially (asymmetric one-way path)
    // - `f1 <-> f2` stays healthy (2-of-3 majority quorum)
    matrix.set_link(ldr, f1, false);
    matrix.set_link(ldr, f2, false);
    matrix.set_link(f2, ldr, false);

    // Wait for `f1` or `f2` to elect a new leader at a strictly higher term AND for `ldr` to lose leadership.
    assert!(
        wait_until_rt(&wait_rt, Duration::from_secs(5), || {
            let new_ldr = [f1, f2].into_iter().find(|&i| {
                let n = nodes[i].as_ref().unwrap();
                n.is_leader() && n.store().raft_meta().current_term > initial_term
            });
            let old = nodes[ldr].as_ref().unwrap();
            new_ldr.is_some() && !old.is_leader()
        }),
        "majority side must elect a new leader and partitioned leader must step down"
    );
    let new_ldr = [f1, f2]
        .into_iter()
        .find(|&i| nodes[i].as_ref().unwrap().is_leader())
        .expect("new leader on majority side");
    let new_term = nodes[new_ldr]
        .as_ref()
        .unwrap()
        .store()
        .raft_meta()
        .current_term;
    assert!(new_term > initial_term);

    // Cut the remaining `f1 -> ldr` asymmetric link so `ldr` has zero active quorum lease.
    matrix.set_link(f1, ldr, false);
    assert!(
        wait_until_rt(&wait_rt, Duration::from_secs(3), || {
            let old = nodes[ldr].as_ref().unwrap();
            !old.is_leader() && !old.has_active_quorum()
        }),
        "isolated old leader must drop active quorum lease"
    );

    // Stale leader MUST fail closed on writes, leader checks, and readable quorum checks (no split-brain!).
    let old_cons = nodes[ldr].as_ref().unwrap().consensus();
    assert!(matches!(
        old_cons.require_leader(),
        Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_))
    ));
    assert!(matches!(
        old_cons.require_read(gamja_controller::consensus::ReadConsistency::Lease),
        Err(ProposeError::NoQuorum(_))
    ));
    assert!(matches!(
        old_cons.propose(Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(99),
                "split-brain-stale-agent",
                "rack-z",
                17_099,
                ReplicaRole::Standalone,
                None,
            )),
        }),
        Err(ProposeError::NotLeader(_) | ProposeError::NoQuorum(_))
    ));

    // Majority leader commits new writes + audited join token while `ldr` is partitioned away.
    let majority_seeds = vec![
        configs[f1].advertise_addr.clone(),
        configs[f2].advertise_addr.clone(),
    ];
    let admin = mk_admin(majority_seeds, &init)?;
    let _tok = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("post-partition-agent".into()),
        ttl_secs: 3600,
        max_uses: 1,
    })?;
    nodes[new_ldr]
        .as_ref()
        .unwrap()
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

    assert!(
        matches!(
            old_cons.require_read(gamja_controller::consensus::ReadConsistency::Linearizable),
            Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
        ),
        "partitioned controller cannot serve a linearizable read after the majority commits"
    );

    // Heal all directed links and wait deterministically via revision watch for `ldr` to catch up.
    let mut rev_rx = nodes[ldr]
        .as_ref()
        .unwrap()
        .consensus()
        .subscribe_revision();
    let target_rev = nodes[new_ldr]
        .as_ref()
        .unwrap()
        .store()
        .raft_meta()
        .revision;
    matrix.heal_all();
    wait_rt.block_on(async {
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            rev_rx.wait_for(|&rev| rev >= target_rev),
        )
        .await;
    });
    assert!(
        wait_until_rt(&wait_rt, Duration::from_secs(3), || {
            let old = nodes[ldr].as_ref().unwrap();
            old.has_active_quorum()
                && old
                    .store()
                    .find_agent_by_node_id("post-partition-agent")
                    .ok()
                    .flatten()
                    .is_some()
        }),
        "healed old leader must catch up all majority-committed entries"
    );

    // Final convergence check: all 3 nodes match term, committed data, zero split-brain records, valid audit chain.
    let expected_term = nodes[new_ldr]
        .as_ref()
        .unwrap()
        .store()
        .raft_meta()
        .current_term;
    for (idx, slot) in nodes.iter().enumerate() {
        let n = slot.as_ref().unwrap();
        let meta = n.store().raft_meta();
        assert_eq!(meta.current_term, expected_term, "node {idx} term mismatch");
        assert!(
            n.store()
                .find_agent_by_node_id("pre-partition-agent")?
                .is_some(),
            "node {idx} missing pre-partition-agent"
        );
        assert!(
            n.store()
                .find_agent_by_node_id("post-partition-agent")?
                .is_some(),
            "node {idx} missing post-partition-agent"
        );
        assert!(
            n.store()
                .find_agent_by_node_id("split-brain-stale-agent")?
                .is_none(),
            "node {idx} must never contain split-brain record"
        );
    }
    audit_verified(&admin)?;
    for node in nodes.into_iter().flatten() {
        node.shutdown()?;
    }
    Ok(())
}

#[test]
fn deterministic_raft_stale_term_fencing_and_uncommitted_log_truncation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let gid = group_id(21);
    let (id_a, id_b, id_c) = (replica_id(1), replica_id(2), replica_id(3));

    let make_engine = |name: &str, rid: ReplicaId, peers: Vec<ControllerPeerConfig>| {
        let state_dir = dir.path().join(name);
        let store = Arc::new(ControllerStore::open(&state_dir, gid, rid).unwrap());
        let cfg = ControllerConfig {
            cluster_id: "det-raft-fence".into(),
            group_id: gid,
            replica_id: rid,
            node_id: name.into(),
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            advertise_addr: format!("https://127.0.0.1:{}", free_port()),
            metrics_bind: None,
            state_dir,
            peers,
            cert_dns_names: vec![],
            cert_ip_addrs: vec![],
            heartbeat_interval_ms: 80,
            election_timeout_min_ms: 250,
            election_timeout_max_ms: 450,
            failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
            allow_loopback_hooks: false,
        };
        ConsensusEngine::new(cfg, store, vec![], vec![], Zeroizing::new(vec![])).unwrap()
    };

    let eng_a = make_engine("ctrl-a", id_a, vec![]);
    let eng_b = make_engine("ctrl-b", id_b, vec![]);
    let eng_c = make_engine("ctrl-c", id_c, vec![]);

    // 1. Commit order 1 at term 1 across A, B, and C.
    let batch1 = eng_a.store().stage_leader_batch(
        AuthorityTerm(1),
        &Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(10),
                "base-agent",
                "rack-1",
                17_010,
                ReplicaRole::Standalone,
                None,
            )),
        },
    )?;
    eng_a.store().apply_committed_up_to(batch1.last_order())?;
    assert!(matches!(
        eng_b.replicate_batch(&batch1)?,
        ReplicateReply::Accepted {
            durable_order: 1,
            ..
        }
    ));
    eng_b.store().apply_committed_up_to(1)?;
    assert!(matches!(
        eng_c.replicate_batch(&batch1)?,
        ReplicateReply::Accepted {
            durable_order: 1,
            ..
        }
    ));
    eng_c.store().apply_committed_up_to(1)?;

    // 2. Leader A stages uncommitted order 2 (term 1, leader_commit = 1) and sends to Follower B.
    let stale_batch2 = eng_a.store().stage_leader_batch(
        AuthorityTerm(1),
        &Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(11),
                "stale-uncommitted-agent",
                "rack-stale",
                17_011,
                ReplicaRole::Standalone,
                None,
            )),
        },
    )?;
    assert!(matches!(
        eng_b.replicate_batch(&stale_batch2)?,
        ReplicateReply::Accepted {
            durable_order: 2,
            ..
        }
    ));
    assert_eq!(eng_b.store().raft_meta().committed_order, 1);

    // 3. Candidate C starts election at term 2 -> Follower B grants vote and advances to term 2.
    let vote = eng_b.handle_vote(VoteRequest {
        group: gid,
        term: AuthorityTerm(2),
        candidate: id_c,
        last_order: 2,
        last_term: AuthorityTerm(1),
    })?;
    assert!(vote.granted && vote.term == AuthorityTerm(2));
    assert_eq!(eng_b.role(), ConsensusRole::Follower);

    // 4. Stale Leader A (term 1) is deterministically fenced on ReadFence, ReplicateBatch, and Heartbeat!
    let rf = eng_b.read_fence(ReadFenceRequest {
        group: gid,
        term: AuthorityTerm(1),
        leader: id_a,
        read_order: 2,
    })?;
    assert_eq!(
        rf,
        ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(2)
        }
    );

    let stale_batch3 = eng_a.store().stage_leader_batch(
        AuthorityTerm(1),
        &Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(12),
                "stale-after-fence",
                "rack-stale",
                17_012,
                ReplicaRole::Standalone,
                None,
            )),
        },
    )?;
    assert_eq!(
        eng_b.replicate_batch(&stale_batch3)?,
        ReplicateReply::StaleTerm {
            current_term: AuthorityTerm(2)
        }
    );
    let hb_reply = eng_b.handle_heartbeat(ConsensusHeartbeat {
        group: gid,
        term: AuthorityTerm(1),
        leader: id_a,
        leader_commit: 3,
        leader_commit_term: AuthorityTerm(1),
        leader_addr: "https://127.0.0.1:7443".into(),
    })?;
    assert_eq!(hb_reply.term, AuthorityTerm(2));
    assert_eq!(eng_b.store().raft_meta().committed_order, 1);

    // 5. New Leader C (term 2) replicates its own authoritative order 2 (replacing A's uncommitted suffix)
    //    and commits it -> Follower B truncates stale order 2 and applies C's order 2 with zero split-brain.
    eng_c.store().persist_term_and_vote(2, Some(id_c))?;
    let mut leader_c_batch2 = eng_c.store().stage_leader_batch(
        AuthorityTerm(2),
        &Cmd::UpsertAgent {
            record: Box::new(mk_agent_record(
                replica_id(20),
                "authoritative-term2-agent",
                "rack-2",
                17_020,
                ReplicaRole::Standalone,
                None,
            )),
        },
    )?;
    leader_c_batch2.leader_commit = 2;
    assert_eq!(
        eng_b.replicate_batch(&leader_c_batch2)?,
        ReplicateReply::Accepted {
            term: AuthorityTerm(2),
            durable_order: 2,
        }
    );
    assert_eq!(eng_b.store().raft_meta().applied_order, 2);
    assert!(
        eng_b
            .store()
            .find_agent_by_node_id("authoritative-term2-agent")?
            .is_some()
    );
    assert!(
        eng_b
            .store()
            .find_agent_by_node_id("stale-uncommitted-agent")?
            .is_none()
    );
    assert!(
        eng_b
            .store()
            .find_agent_by_node_id("stale-after-fence")?
            .is_none()
    );
    Ok(())
}

#[test]
fn clock_skew_and_expired_lease_writer_fencing_prevents_split_brain() -> Result<()> {
    // Part A: Pure deterministic LivenessLeaseTable clock-skew & monotonicity invariants (0ms wall-clock).
    {
        let table = LivenessLeaseTable::new(5_000);
        let r1 = replica_id(1);
        let r2 = replica_id(2);
        let now_ms = 1_700_000_000_000u64;

        table.on_become_leader(now_ms);
        assert!(table.in_leader_grace_window());
        // Severe backward clock skew in persisted durable timestamp is clamped to leader_elected_at_ms.
        assert_eq!(table.effective_heartbeat_ms(r1, now_ms - 120_000), now_ms);

        // Forward clock skew (future timestamp) never underflows failover age check.
        table.record_heartbeat(
            r1,
            "skewed-forward",
            now_ms + 60_000,
            vec![MaintenanceKind::Scrub],
            None,
            false,
        );
        let eff_fwd = table.effective_heartbeat_ms(r1, now_ms);
        assert_eq!(eff_fwd, now_ms + 60_000);
        assert_eq!(now_ms.saturating_sub(eff_fwd), 0);

        // Monotonic record_alive: delayed/clock-skewed older timestamp NEVER rewinds a newer lease.
        table.record_alive(r2, "mono-agent", now_ms + 500);
        table.record_alive(r2, "mono-agent", now_ms - 10_000);
        assert_eq!(table.effective_heartbeat_ms(r2, 0), now_ms + 500);

        // Leader step-down clears volatile leases and grace window immediately.
        table.on_step_down();
        assert!(
            !table.in_leader_grace_window()
                && table.lease_count() == 0
                && table.leader_elected_at_ms() == 0
        );
    }

    // Part B: Expired-lease failover & stale-writer split-brain fencing on live ControllerNode.
    let dir = tempfile::tempdir()?;
    let (mut cfg, init) = build_single_node_cluster(dir.path(), "clock-skew-fence-cluster")?;
    cfg.heartbeat_interval_ms = 5;
    cfg.election_timeout_min_ms = 20;
    cfg.election_timeout_max_ms = 40;
    cfg.failover_grace_ms = 2_000;
    // Long background interval so we drive `reconcile_once` synchronously and deterministically.
    cfg.failover_check_interval_ms = 60_000;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds, &init)?;
    let api = ApiCaller::new(&node);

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
        st.group_id = Some(grp);
        st.last_term = AuthorityTerm(term);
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

    // Bootstrap group at term 1: r_stale (Primary, expired lease), r_new & r_fol (Followers, fresh leases).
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
        node.consensus()
            .propose(Cmd::UpsertAgent {
                record: Box::new(rec),
            })
            .unwrap()
            .into_result()?;
    }

    // Backdate leader_elected_at_ms so expired_ts is not clamped by initial leader timestamp,
    // wait out the 10ms leader grace window, then refresh r_new and r_fol right before reconcile_once
    // so CPU load can never cause false expiry of healthy followers.
    let ephemeral = node.ephemeral();
    ephemeral.on_become_leader(expired_ts);
    let wait_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    assert!(
        wait_until_rt(&wait_rt, Duration::from_secs(1), || {
            !ephemeral.in_leader_grace_window()
        }),
        "10ms leader grace window must elapse"
    );
    let fresh_ms = now_ms();
    ephemeral.record_alive(r_new, "writer-new", fresh_ms);
    ephemeral.record_alive(r_fol, "writer-fol", fresh_ms);

    // Trigger deterministic single-pass failover reconciliation: r_stale MUST be fenced, term -> 2!
    reconcile_once(node.consensus())?;
    let snap1 = admin.cluster_snapshot()?;
    let g1 = snap1
        .replica_groups
        .iter()
        .find(|g| g.group_id == grp)
        .expect("group exists");
    let stale_after_expiry = snap1
        .agents
        .iter()
        .find(|a| a.replica_id == r_stale)
        .expect("stale agent exists");
    assert_eq!(stale_after_expiry.node_state, NodeState::Fenced);
    assert_eq!(g1.term, AuthorityTerm(2));
    assert!(!g1.sub_quorum_fail_closed);

    // Promote r_new to Primary at term 2 via RecordPromotionAudit.
    node.consensus()
        .propose(Cmd::RecordPromotionAudit(Box::new(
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
        )))
        .unwrap()
        .into_result()?;

    // Attempt 1: Stale writer (term 1 < 2) heartbeats claiming Primary + Active -> MUST stay Fenced & Follower!
    let stale_peer = peer(PeerRole::Agent, "writer-stale");
    let mut stale_claim_t1 = sample_agent_status(
        r_stale,
        "writer-stale",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 17_331)),
        ReplicaRole::Primary,
        NodeState::Active,
    );
    stale_claim_t1.group_id = Some(grp);
    stale_claim_t1.last_term = AuthorityTerm(1);
    let resp1 = api.post_heartbeat(&stale_peer, &sample_heartbeat(stale_claim_t1));
    assert_eq!(resp1.status, 200);

    // Attempt 2: Split-brain rival Primary heartbeat at EQUAL term 2 after promotion -> MUST stay Follower & Fenced!
    let mut stale_claim_t2 = sample_agent_status(
        r_stale,
        "writer-stale",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 17_331)),
        ReplicaRole::Primary,
        NodeState::Active,
    );
    stale_claim_t2.group_id = Some(grp);
    stale_claim_t2.last_term = AuthorityTerm(2);
    let resp2 = api.post_heartbeat(&stale_peer, &sample_heartbeat(stale_claim_t2));
    assert_eq!(resp2.status, 200);

    // Attempt 3: Forward clock-skewed UpsertAgent at stale term 1 -> apply::agents MUST still fence it!
    let skewed_upsert = mk_group_agent(
        r_stale,
        "writer-stale",
        ReplicaRole::Primary,
        1,
        now_ms() + 300_000,
    );
    node.consensus()
        .propose(Cmd::UpsertAgent {
            record: Box::new(skewed_upsert),
        })
        .unwrap()
        .into_result()?;

    // Verify ZERO split-brain: r_new is the sole Primary at term 2, r_stale is Fenced Follower.
    let disc = topology(&admin)?;
    let g2 = disc
        .replica_groups
        .iter()
        .find(|g| g.group_id == grp)
        .expect("group exists");
    let rec_stale = disc
        .agents
        .iter()
        .find(|a| a.replica_id == r_stale)
        .expect("stale agent");
    let eps = agents_to_endpoints_with_groups(&disc.agents, &disc.replica_groups);
    assert_eq!(g2.leader_replica, r_new);
    assert_eq!(g2.term, AuthorityTerm(2));
    assert_eq!(rec_stale.role, ReplicaRole::Follower);
    assert_eq!(rec_stale.node_state, NodeState::Fenced);
    assert!(
        eps.iter()
            .any(|e| e.node_id == "writer-new" && e.is_primary)
    );
    assert!(
        !eps.iter()
            .any(|e| e.node_id == "writer-stale" && e.is_primary)
    );

    // Attempt 4: Clean recovery once r_stale accepts fencing and heartbeats as Follower at current term 2.
    let mut clean_follower = sample_agent_status(
        r_stale,
        "writer-stale",
        SocketAddr::from((Ipv4Addr::LOCALHOST, 17_331)),
        ReplicaRole::Follower,
        NodeState::Active,
    );
    clean_follower.group_id = Some(grp);
    clean_follower.last_term = AuthorityTerm(2);
    let resp4 = api.post_heartbeat(&stale_peer, &sample_heartbeat(clean_follower));
    assert_eq!(resp4.status, 200);
    let recovered = topology(&admin)?
        .agents
        .into_iter()
        .find(|a| a.replica_id == r_stale)
        .unwrap();
    assert_eq!(recovered.role, ReplicaRole::Follower);
    assert_eq!(recovered.node_state, NodeState::Active);

    audit_verified(&admin)?;
    node.shutdown()
}

#[test]
fn replica_group_upsert_tracks_leader_and_audit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "group-fence-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds, &init)?;

    // Verify ReplicaGroup upsert persists and audit chain stays intact.
    let grp = group_id(42);
    node.consensus()
        .propose(Cmd::UpsertReplicaGroup {
            record: Box::new(mk_group(
                grp,
                replica_id(2),
                vec![replica_id(1), replica_id(2)],
            )),
        })
        .unwrap()
        .into_result()?;
    assert_eq!(
        node.store()
            .find_replica_group(grp)?
            .unwrap()
            .leader_replica,
        replica_id(2)
    );
    audit_verified(&admin)?;
    node.shutdown()
}
