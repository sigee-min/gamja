use super::reconcile_once_at;
use crate::{
    audit::AuditInput,
    config::{ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_STATE_CAPACITY_BYTES},
    consensus::ConsensusEngine,
    election_timing::{DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS},
    store::{AdvanceClusterEpochCmd, ControllerCommand, ControllerStore},
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, MAX_AUDIT_DETAIL_BYTES, PeerRole, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use pki::now_ms;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use zeroize::Zeroizing;

fn rid(id: u16) -> ReplicaId {
    let mut bytes = [0u8; 16];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    ReplicaId(bytes)
}

fn gid(id: u16) -> ReplicaGroupId {
    let mut bytes = [0u8; 16];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    ReplicaGroupId(bytes)
}

fn build_single_node_consensus(
    dir: &std::path::Path,
) -> (Arc<ControllerStore>, Arc<ConsensusEngine>) {
    let store = Arc::new(ControllerStore::open(dir, gid(0xff00), rid(0xff00)).unwrap());
    let cfg = ControllerConfig {
        node_id: "ctrl-1".into(),
        cluster_id: "failover-audit-test".into(),
        group_id: gid(0xff00),
        replica_id: rid(0xff00),
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
        advertise_addr: "https://127.0.0.1:7443".into(),
        metrics_bind: None,
        state_dir: dir.to_path_buf(),
        peers: vec![],
        cert_dns_names: vec![],
        cert_ip_addrs: vec![],
        heartbeat_interval_ms: 0,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: 1_000,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let consensus =
        ConsensusEngine::new(cfg, store.clone(), vec![], vec![], Zeroizing::new(vec![])).unwrap();
    consensus.ephemeral().on_become_leader(1);
    assert!(consensus.is_leader());
    assert!(consensus.has_active_quorum());
    assert!(!consensus.ephemeral().in_leader_grace_window());
    (store, consensus)
}

fn register_agent(consensus: &ConsensusEngine, id: u16, role: ReplicaRole, last_heartbeat_ms: u64) {
    let rec = AgentRecord {
        replica_id: rid(id),
        pool_id: "pool-0".into(),
        node_id: format!("agent-{id}"),
        rack: String::new(),
        rpc_addr: format!("127.0.0.1:{}", 7000 + id),
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    };
    consensus
        .propose(ControllerCommand::UpsertAgent {
            record: Box::new(rec),
        })
        .unwrap()
        .into_result()
        .unwrap();
}

fn register_group(consensus: &ConsensusEngine, id: u16, members: &[u16], leader: u16) {
    let rec = ReplicaGroupRecord {
        group_id: gid(id),
        leader_replica: rid(leader),
        term: AuthorityTerm(1),
        members: members.iter().copied().map(rid).collect(),
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    consensus
        .propose(ControllerCommand::UpsertReplicaGroup {
            record: Box::new(rec),
        })
        .unwrap()
        .into_result()
        .unwrap();
}

#[test]
fn epoch_failover_audit_reports_zero_changed_groups() {
    let dir = tempfile::tempdir().unwrap();
    let (store, consensus) = build_single_node_consensus(dir.path());
    let fresh_ms = now_ms();

    register_agent(&consensus, 1, ReplicaRole::Primary, fresh_ms);
    register_agent(&consensus, 2, ReplicaRole::Follower, fresh_ms);
    // Stale follower in a 3-node group: quorum (2/3) remains intact and leader is healthy.
    register_agent(&consensus, 3, ReplicaRole::Follower, 1);
    register_agent(&consensus, 4, ReplicaRole::Primary, fresh_ms);
    register_agent(&consensus, 5, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 6, ReplicaRole::Follower, fresh_ms);

    register_group(&consensus, 1, &[1, 2, 3], 1);
    register_group(&consensus, 2, &[4, 5, 6], 4);

    reconcile_once_at(&consensus, fresh_ms).unwrap();

    let (entries, _, _, _) = store.list_audit(0, 16).unwrap();
    let entry = entries
        .iter()
        .find(|e| e.action == "cluster_epoch_advance")
        .expect("cluster_epoch_advance audit entry");
    assert_eq!(entry.target, "epoch:1->2");
    assert!(
        entry
            .detail
            .contains("groups_scanned=2 affected_groups=0 changed_groups=[]"),
        "unexpected audit detail: {}",
        entry.detail
    );
    assert!(!entry.detail.contains(&gid(1).to_hex()));
    assert!(!entry.detail.contains(&gid(2).to_hex()));

    let g1 = store.find_replica_group(gid(1)).unwrap().unwrap();
    let g2 = store.find_replica_group(gid(2)).unwrap().unwrap();
    assert_eq!(g1.term, AuthorityTerm(1));
    assert!(!g1.sub_quorum_fail_closed);
    assert_eq!(g2.term, AuthorityTerm(1));
    assert!(!g2.sub_quorum_fail_closed);
}

#[test]
fn epoch_failover_audit_reports_one_changed_group_and_excludes_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (store, consensus) = build_single_node_consensus(dir.path());
    let fresh_ms = now_ms();

    // Leader of group 1 fails; group 2 is completely healthy and must not be reported.
    register_agent(&consensus, 1, ReplicaRole::Primary, 1);
    register_agent(&consensus, 2, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 3, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 4, ReplicaRole::Primary, fresh_ms);
    register_agent(&consensus, 5, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 6, ReplicaRole::Follower, fresh_ms);

    register_group(&consensus, 1, &[1, 2, 3], 1);
    register_group(&consensus, 2, &[4, 5, 6], 4);

    reconcile_once_at(&consensus, fresh_ms).unwrap();

    let (entries, _, _, _) = store.list_audit(0, 16).unwrap();
    let entry = entries
        .iter()
        .find(|e| e.action == "cluster_epoch_advance")
        .expect("cluster_epoch_advance audit entry");
    assert_eq!(entry.target, "epoch:1->2");
    assert!(
        entry.detail.contains(&format!(
            "groups_scanned=2 affected_groups=1 changed_groups=[{}]",
            gid(1).to_hex()
        )),
        "unexpected audit detail: {}",
        entry.detail
    );
    assert!(
        !entry.detail.contains(&gid(2).to_hex()),
        "unchanged group {} must not be reported: {}",
        gid(2).to_hex(),
        entry.detail
    );

    let g1 = store.find_replica_group(gid(1)).unwrap().unwrap();
    let g2 = store.find_replica_group(gid(2)).unwrap().unwrap();
    assert_eq!(g1.term, AuthorityTerm(2));
    assert_eq!(g2.term, AuthorityTerm(1));

    // Verify durable audit record survives store restart.
    drop(consensus);
    drop(store);
    let reopened = ControllerStore::open(dir.path(), gid(0xff00), rid(0xff00)).unwrap();
    let (reopened_entries, _, _, _) = reopened.list_audit(0, 16).unwrap();
    assert_eq!(reopened_entries.len(), 1);
    assert_eq!(reopened_entries[0].detail, entry.detail);
}

#[test]
fn epoch_failover_audit_reports_several_changed_groups_and_excludes_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let (store, consensus) = build_single_node_consensus(dir.path());
    let fresh_ms = now_ms();

    // Group 1: leader fails with surviving quorum (term advances -> changed).
    register_agent(&consensus, 1, ReplicaRole::Primary, 1);
    register_agent(&consensus, 2, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 3, ReplicaRole::Follower, fresh_ms);
    register_group(&consensus, 1, &[1, 2, 3], 1);

    // Group 2: two followers fail (sub-quorum fail-closed flips true -> changed).
    register_agent(&consensus, 4, ReplicaRole::Primary, fresh_ms);
    register_agent(&consensus, 5, ReplicaRole::Follower, 1);
    register_agent(&consensus, 6, ReplicaRole::Follower, 1);
    register_group(&consensus, 2, &[4, 5, 6], 4);

    // Group 3: all members healthy (unchanged).
    register_agent(&consensus, 7, ReplicaRole::Primary, fresh_ms);
    register_agent(&consensus, 8, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 9, ReplicaRole::Follower, fresh_ms);
    register_group(&consensus, 3, &[7, 8, 9], 7);

    // Group 4: single-member standalone group (skipped -> unchanged even if member fails).
    register_agent(&consensus, 10, ReplicaRole::Standalone, 1);
    register_group(&consensus, 4, &[10], 10);

    reconcile_once_at(&consensus, fresh_ms).unwrap();

    let (entries, _, _, _) = store.list_audit(0, 16).unwrap();
    let entry = entries
        .iter()
        .find(|e| e.action == "cluster_epoch_advance")
        .expect("cluster_epoch_advance audit entry");
    assert_eq!(entry.target, "epoch:1->2");
    assert!(
        entry.detail.contains(&format!(
            "groups_scanned=4 affected_groups=2 changed_groups=[{},{}]",
            gid(1).to_hex(),
            gid(2).to_hex()
        )),
        "unexpected audit detail: {}",
        entry.detail
    );
    assert!(!entry.detail.contains(&gid(3).to_hex()));
    assert!(!entry.detail.contains(&gid(4).to_hex()));

    assert_eq!(
        store.find_replica_group(gid(1)).unwrap().unwrap().term,
        AuthorityTerm(2)
    );
    assert!(
        store
            .find_replica_group(gid(2))
            .unwrap()
            .unwrap()
            .sub_quorum_fail_closed
    );
    assert_eq!(
        store.find_replica_group(gid(3)).unwrap().unwrap().term,
        AuthorityTerm(1)
    );
    assert_eq!(
        store.find_replica_group(gid(4)).unwrap().unwrap().term,
        AuthorityTerm(1)
    );
}

#[test]
fn epoch_failover_audit_preserves_caller_detail_and_bounds_changed_group_list() {
    let dir = tempfile::tempdir().unwrap();
    let (store, consensus) = build_single_node_consensus(dir.path());
    let fresh_ms = now_ms();

    // 18 groups whose leader fails + 1 healthy unchanged group = 19 scanned, 18 changed.
    let mut failed_leaders = Vec::new();
    for g in 1u16..=18 {
        let base = g * 3;
        register_agent(&consensus, base, ReplicaRole::Primary, fresh_ms);
        register_agent(&consensus, base + 1, ReplicaRole::Follower, fresh_ms);
        register_agent(&consensus, base + 2, ReplicaRole::Follower, fresh_ms);
        register_group(&consensus, g, &[base, base + 1, base + 2], base);
        failed_leaders.push(rid(base));
    }
    register_agent(&consensus, 100, ReplicaRole::Primary, fresh_ms);
    register_agent(&consensus, 101, ReplicaRole::Follower, fresh_ms);
    register_agent(&consensus, 102, ReplicaRole::Follower, fresh_ms);
    register_group(&consensus, 19, &[100, 101, 102], 100);

    consensus
        .propose(ControllerCommand::AdvanceClusterEpoch(Box::new(
            AdvanceClusterEpochCmd {
                failed_agents: failed_leaders,
                reason: "tree liveness-delta".into(),
                now_ms: fresh_ms,
                audit: AuditInput {
                    timestamp_ms: fresh_ms,
                    actor: "agent-reporter".into(),
                    actor_role: PeerRole::Agent,
                    action: "cluster_epoch_advance".into(),
                    target: "failed_agents=18".into(),
                    confirmation_digest: None,
                    outcome: "ok".into(),
                    detail: "tree liveness-delta dead report".into(),
                },
            },
        )))
        .unwrap()
        .into_result()
        .unwrap();

    let (entries, _, _, _) = store.list_audit(0, 16).unwrap();
    let entry = entries
        .iter()
        .find(|e| e.action == "cluster_epoch_advance")
        .expect("cluster_epoch_advance audit entry");
    assert_eq!(entry.target, "failed_agents=18");
    assert!(
        entry
            .detail
            .starts_with("tree liveness-delta dead report | ")
    );
    assert!(
        entry
            .detail
            .contains("groups_scanned=19 affected_groups=18 changed_groups=["),
        "unexpected audit detail: {}",
        entry.detail
    );
    assert!(entry.detail.contains(",+2 more]"));
    assert!(!entry.detail.contains(&gid(19).to_hex()));
    assert!(entry.detail.len() <= MAX_AUDIT_DETAIL_BYTES);
}
