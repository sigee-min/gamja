//! Deterministic ReadIndex tests without election timing or network scheduling assumptions.
use super::{
    ConsensusEngine, ConsensusRole, ProposeError, ReadConsistency,
    exec::DEFAULT_MAX_LINEARIZABLE_READS,
    peers::PeerRpcTransport,
    tests::{force_leader_for_test, peer_cfg, test_config},
};
use crate::{
    config::ControllerPeerConfig,
    store::{ControllerCommand, ControllerStore},
};
use contracts::{
    agent::NodeState,
    controller::{
        AgentRecord, ConsensusHeartbeat, ConsensusHeartbeatReply, ReadIndexReply, ReadIndexRequest,
        VoteReply, VoteRequest,
    },
    replication::{
        AuthorityTerm, QuorumReplica, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicateReply,
        ReplicatedBatch,
    },
};
use gateway_kit::ShutdownSignal;
use model::{Error, Result, time::Clock, token_bucket::MonotonicClock};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const GID: ReplicaGroupId = ReplicaGroupId([42; 16]);

fn rid(id: u8) -> ReplicaId {
    ReplicaId([id; 16])
}

fn agent_cmd(id: u8) -> ControllerCommand {
    ControllerCommand::UpsertAgent {
        record: Box::new(AgentRecord {
            replica_id: rid(id),
            pool_id: "ab".repeat(16),
            node_id: format!("agent-{id}"),
            rack: "rack-a".into(),
            rpc_addr: format!("127.0.0.1:{}", 7000 + u16::from(id)),
            metrics_addr: None,
            role: ReplicaRole::Standalone,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
        }),
    }
}

#[derive(Default)]
struct Network {
    nodes: Mutex<HashMap<ReplicaId, Weak<ConsensusEngine>>>,
    blocked: Mutex<HashSet<(ReplicaId, ReplicaId)>>,
    suppressed_heartbeats: Mutex<HashSet<ReplicaId>>,
    suppressed_links: Mutex<HashSet<(ReplicaId, ReplicaId)>>,
    confirmed_indexes: AtomicUsize,
}

impl Network {
    fn peer(&self, from: ReplicaId, to: ReplicaId) -> Result<Arc<ConsensusEngine>> {
        if self.blocked.lock().contains(&(from, to)) {
            return Err(unreachable_peer());
        }
        self.nodes
            .lock()
            .get(&to)
            .and_then(Weak::upgrade)
            .ok_or_else(unreachable_peer)
    }

    fn isolate(&self, id: ReplicaId) {
        let mut blocked = self.blocked.lock();
        for peer in [rid(1), rid(2), rid(3)] {
            if peer != id {
                blocked.insert((id, peer));
                blocked.insert((peer, id));
            }
        }
    }
}

fn unreachable_peer() -> Error {
    Error::resource_exhausted("test peer unreachable")
}

struct NetworkPeer {
    id: ReplicaId,
    net: Arc<Network>,
}

impl PeerRpcTransport for NetworkPeer {
    fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        _: Duration,
    ) -> Result<VoteReply> {
        self.net.peer(self.id, peer.replica_id)?.handle_vote(*req)
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        _: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        if self.net.suppressed_heartbeats.lock().contains(&self.id)
            || self
                .net
                .suppressed_links
                .lock()
                .contains(&(self.id, peer.replica_id))
        {
            return Err(unreachable_peer());
        }
        self.net
            .peer(self.id, peer.replica_id)?
            .handle_heartbeat(hb.clone())
    }

    fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        _: Duration,
    ) -> Result<ReplicateReply> {
        self.net
            .peer(self.id, peer.replica_id)?
            .replicate_batch(batch)
    }

    fn read_index(
        &self,
        peer: &ControllerPeerConfig,
        req: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        let reply = self
            .net
            .peer(self.id, peer.replica_id)?
            .handle_read_index(*req)
            .map_err(Error::from)?;
        self.net.confirmed_indexes.fetch_add(1, Ordering::SeqCst);
        Ok(reply)
    }
}

struct ManualClock(AtomicU64);

impl ManualClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }

    fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

pub(super) struct NetworkFixture {
    // The nodes must shut down before the backing directories are dropped.
    pub(super) nodes: [Arc<ConsensusEngine>; 3],
    net: Arc<Network>,
    _dirs: [TempDir; 3],
}

impl NetworkFixture {
    pub(super) fn new() -> Self {
        Self::build(false, Arc::new(MonotonicClock::new()))
    }

    pub(super) fn with_loopback_hooks() -> Self {
        Self::build(true, Arc::new(MonotonicClock::new()))
    }

    fn with_clock(lease_clock: Arc<dyn Clock>) -> Self {
        Self::build(false, lease_clock)
    }

    fn build(allow_loopback_hooks: bool, lease_clock: Arc<dyn Clock>) -> Self {
        let net = Arc::new(Network::default());
        let dirs = std::array::from_fn(|_| tempfile::tempdir().unwrap());
        let nodes = std::array::from_fn(|i| {
            let id = i as u8 + 1;
            let peers = (1..=3).filter(|p| *p != id).map(peer_cfg).collect();
            let mut cfg = test_config(dirs[i].path(), GID, rid(id), peers);
            cfg.node_id = format!("ctrl-{id}");
            cfg.advertise_addr = peer_cfg(id).addr;
            cfg.allow_loopback_hooks = allow_loopback_hooks;
            let store = Arc::new(ControllerStore::open(dirs[i].path(), GID, rid(id)).unwrap());
            store.set_allow_loopback_hooks(allow_loopback_hooks);
            let engine = ConsensusEngine::with_test_hooks(
                cfg,
                store,
                Arc::new(NetworkPeer {
                    id: rid(id),
                    net: Arc::clone(&net),
                }),
                Arc::clone(&lease_clock),
                DEFAULT_MAX_LINEARIZABLE_READS,
            )
            .unwrap();
            net.nodes.lock().insert(rid(id), Arc::downgrade(&engine));
            engine
        });
        Self {
            nodes,
            net,
            _dirs: dirs,
        }
    }

    pub(super) fn elect(&self, i: usize) {
        self.nodes[i].run_election(&ShutdownSignal::new());
        assert_eq!(self.nodes[i].role(), ConsensusRole::Leader);
        let term = self.nodes[i].store().raft_meta().current_term;
        assert_eq!(self.nodes[i].barrier_committed_term(), Some(term));
    }

    fn shutdown(&self) {
        for node in &self.nodes {
            node.shutdown();
        }
    }
}

impl Drop for NetworkFixture {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !predicate() {
        assert!(
            Instant::now() < deadline,
            "test synchronization deadline exceeded"
        );
        thread::yield_now();
    }
}

fn has_agent(node: &ConsensusEngine, id: u8) -> bool {
    node.store()
        .find_agent_by_node_id(&format!("agent-{id}"))
        .unwrap()
        .is_some()
}

#[test]
fn acknowledged_write_without_commit_notification_cannot_be_read_stale_after_leader_loss() {
    let fixture = NetworkFixture::new();
    fixture.elect(0);
    let leader = &fixture.nodes[0];
    let follower = &fixture.nodes[1];
    // Permit durable replication but suppress every commit-index heartbeat from A.
    fixture.net.suppressed_heartbeats.lock().insert(rid(1));
    leader
        .propose(agent_cmd(11))
        .unwrap()
        .into_result()
        .unwrap();
    let committed = leader.store().raft_meta().committed_order;
    wait_until(|| follower.store().last_log_cursor().0 >= committed);
    assert!(has_agent(leader, 11));
    assert!(follower.store().raft_meta().applied_order < committed);
    assert!(!has_agent(follower, 11));

    fixture.net.isolate(rid(1));
    leader.shutdown();
    // The old gate was exactly this lease check: contact is fresh despite the
    // missing commit index, so it would serve a snapshot missing the acked write.
    assert!(follower.require_read(ReadConsistency::Lease).is_ok());
    assert!(!has_agent(follower, 11));
    assert!(matches!(
        follower.require_read(ReadConsistency::Linearizable),
        Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
    ));

    // The majority elects B. Its term-start entry commits the previous write,
    // and C can now obtain a fresh index from B before reading its snapshot.
    fixture.elect(1);
    let other = &fixture.nodes[2];
    wait_until(|| other.store().raft_meta().applied_order >= committed);
    other.require_read(ReadConsistency::Linearizable).unwrap();
    assert!(has_agent(other, 11));
}

#[test]
fn follower_waits_for_snapshot_application_after_receiving_confirmed_index() {
    let fixture = NetworkFixture::new();
    fixture.elect(0);
    let leader = &fixture.nodes[0];
    let follower = &fixture.nodes[1];
    fixture.net.suppressed_links.lock().insert((rid(1), rid(2)));
    leader
        .propose(agent_cmd(13))
        .unwrap()
        .into_result()
        .unwrap();
    let committed = leader.store().raft_meta().committed_order;
    wait_until(|| follower.store().last_log_cursor().0 >= committed);
    assert!(!has_agent(follower, 13));

    thread::scope(|scope| {
        let read = scope.spawn(|| follower.require_read(ReadConsistency::Linearizable));
        wait_until(|| fixture.net.confirmed_indexes.load(Ordering::SeqCst) == 1);
        assert!(
            !read.is_finished(),
            "follower returned before applying the confirmed index"
        );
        assert!(follower.store().raft_meta().applied_order < committed);
        fixture
            .net
            .suppressed_links
            .lock()
            .remove(&(rid(1), rid(2)));
        leader.send_leader_heartbeats(AuthorityTerm(1));
        read.join().unwrap().unwrap();
        assert!(has_agent(follower, 13));
    });
}

#[test]
fn cannot_confirm_before_term_start_entry_commits() {
    let fixture = NetworkFixture::new();
    let leader = &fixture.nodes[0];
    force_leader_for_test(leader, 1);
    assert_eq!(leader.barrier_committed_term(), None);
    let req = ReadIndexRequest {
        group: GID,
        timeout_ms: 10,
    };
    assert!(matches!(
        leader.handle_read_index(req),
        Err(ProposeError::NoQuorum(_))
    ));
    assert_eq!(leader.store().raft_meta().committed_order, 0);
    leader.ensure_leader_barrier_and_ca_seed(1);
    assert_eq!(leader.barrier_committed_term(), Some(1));
    leader.require_read(ReadConsistency::Linearizable).unwrap();
}

/// Elect node 0, partition it from the majority, elect a follower holding its
/// committed barrier, and commit `agent-12` on the new leader without forging
/// any post-partition acknowledgement on the isolated leader.
fn partition_old_leader_after_new_leader_write(clock: Arc<ManualClock>) -> (NetworkFixture, u64) {
    let fixture = NetworkFixture::with_clock(clock);
    fixture.elect(0);
    let old = &fixture.nodes[0];
    let ack_before_partition = old.state.lock().last_quorum_ack_ms;
    fixture.net.isolate(rid(1));
    // No background driver on A: it still believes it is leader, including
    // its former quorum lease. A committed its barrier with either B or C,
    // so only the follower that replicated it is guaranteed to win a vote.
    let committed = old.store().raft_meta().committed_order;
    let candidate = (1..fixture.nodes.len())
        .find(|&i| fixture.nodes[i].store().last_log_cursor().0 >= committed)
        .expect("a follower must hold the committed barrier");
    fixture.elect(candidate);
    let new = &fixture.nodes[candidate];
    new.propose(agent_cmd(12)).unwrap().into_result().unwrap();
    assert!(has_agent(new, 12));
    assert!(!has_agent(old, 12));
    assert_eq!(old.role(), ConsensusRole::Leader);
    assert_eq!(old.state.lock().last_quorum_ack_ms, ack_before_partition);
    (fixture, ack_before_partition)
}

#[test]
fn partitioned_old_leader_with_fresh_lease_cannot_read_after_new_leader_write() {
    let clock = Arc::new(ManualClock::new(1_000));
    let (fixture, ack_before_partition) =
        partition_old_leader_after_new_leader_write(Arc::clone(&clock));
    let old = &fixture.nodes[0];
    let boundary_ms = old.config().election_timeout_min_ms;

    // Advance controlled time to the last valid millisecond under conservative
    // floored-millisecond accounting (`elapsed_ms == window - 1`) without
    // forging any post-partition acknowledgement.
    clock.advance_ms(boundary_ms - 1);
    assert_eq!(old.state.lock().last_quorum_ack_ms, ack_before_partition);
    assert_eq!(old.lease_elapsed_ms(ack_before_partition), boundary_ms - 1);

    let (term, leader_id, _) = old
        .require_read(ReadConsistency::Lease)
        .expect("fresh local lease below election_timeout_min_ms must allow Lease read");
    assert_eq!((term, leader_id), (AuthorityTerm(1), rid(1)));
    assert_eq!(old.role(), ConsensusRole::Leader);
    assert!(matches!(
        old.require_read(ReadConsistency::Linearizable),
        Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
    ));
}

#[test]
fn partitioned_old_leader_with_expired_lease_denies_lease_read_after_boundary() {
    let clock = Arc::new(ManualClock::new(1_000));
    let (fixture, ack_before_partition) =
        partition_old_leader_after_new_leader_write(Arc::clone(&clock));
    let old = &fixture.nodes[0];
    let boundary_ms = old.config().election_timeout_min_ms;

    // At exactly the configured lease window (`elapsed_ms == window`), the
    // conservative millisecond-clock Lease gate must reject stale reads and
    // step the isolated leader down.
    clock.advance_ms(boundary_ms);
    assert_eq!(old.state.lock().last_quorum_ack_ms, ack_before_partition);
    assert_eq!(old.lease_elapsed_ms(ack_before_partition), boundary_ms);

    let lease_err = old
        .require_read(ReadConsistency::Lease)
        .expect_err("expired local lease at election_timeout_min_ms must deny Lease read");
    assert!(
        matches!(lease_err, ProposeError::NoQuorum(ref msg) if msg.contains("lost quorum lease")),
        "expected expired-lease NoQuorum refusal, got {lease_err:?}"
    );
    assert_eq!(old.role(), ConsensusRole::Follower);
    assert!(matches!(
        old.require_read(ReadConsistency::Linearizable),
        Err(ProposeError::NoQuorum(_) | ProposeError::NotLeader(_))
    ));
}

#[test]
fn quorum_and_follower_lease_windows_expire_conservatively_at_boundary() {
    let clock = Arc::new(ManualClock::new(1_000));
    let fixture = NetworkFixture::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    fixture.elect(0);
    let leader = &fixture.nodes[0];
    let follower = &fixture.nodes[1];
    let max_window_ms = leader.config().election_timeout_max_ms;
    assert_eq!(leader.state.lock().last_quorum_ack_ms, 1_000);
    assert_eq!(follower.state.lock().last_leader_contact_ms, 1_000);

    clock.advance_ms(max_window_ms - 1);
    assert!(leader.has_active_quorum());
    assert!(follower.has_active_quorum());
    assert!(follower.require_read(ReadConsistency::Lease).is_ok());

    clock.advance_ms(1);
    assert!(!leader.has_active_quorum());
    assert!(!follower.has_active_quorum());
    let follower_err = follower
        .require_read(ReadConsistency::Lease)
        .expect_err("follower lease at election_timeout_max_ms must deny Lease read");
    assert!(
        matches!(
            follower_err,
            ProposeError::NoQuorum(ref msg) if msg.contains("lacks active leader quorum lease")
        ),
        "expected expired follower lease NoQuorum refusal, got {follower_err:?}"
    );
}

#[derive(Default)]
struct RoundCounter {
    rounds: AtomicUsize,
    gate: Mutex<bool>,
    wake: Condvar,
}

impl PeerRpcTransport for RoundCounter {
    fn request_vote(
        &self,
        _: &ControllerPeerConfig,
        _: &VoteRequest,
        _: Duration,
    ) -> Result<VoteReply> {
        Err(unreachable_peer())
    }

    fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        // Only one follower ever acknowledges, so its heartbeat count is exactly
        // the number of confirmation rounds (not a count of all peer RPCs).
        if peer.replica_id != rid(2) {
            return Err(unreachable_peer());
        }
        self.rounds.fetch_add(1, Ordering::SeqCst);
        let mut open = self.gate.lock();
        let deadline = Instant::now() + timeout;
        while !*open {
            if self.wake.wait_until(&mut open, deadline).timed_out() {
                return Err(unreachable_peer());
            }
        }
        Ok(ConsensusHeartbeatReply {
            term: hb.term,
            durable_order: hb.leader_commit,
            durable_term: hb.leader_commit_term,
        })
    }

    fn replicate_batch(
        &self,
        _: &ControllerPeerConfig,
        _: &ReplicatedBatch,
        _: Duration,
    ) -> Result<ReplicateReply> {
        Err(unreachable_peer())
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Err(unreachable_peer())
    }
}

#[test]
fn lease_is_round_free_and_linearizable_reads_batch_into_two_rounds() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ControllerStore::open(dir.path(), GID, rid(1)).unwrap());
    let transport = Arc::new(RoundCounter::default());
    let leader = ConsensusEngine::with_test_transport(
        test_config(dir.path(), GID, rid(1), vec![peer_cfg(2), peer_cfg(3)]),
        store,
        transport.clone(),
    )
    .unwrap();
    force_leader_for_test(&leader, 1);
    // Seed a committed current-term barrier without any asynchronous
    // post-proposal heartbeats that could contaminate the round counter.
    let b = leader
        .store()
        .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop)
        .unwrap();
    leader
        .store()
        .apply_committed_up_to(b.last_order())
        .unwrap();
    leader.state.lock().barrier_committed_term = Some(1);

    for _ in 0..100 {
        let (_, _, addr) = leader.require_read(ReadConsistency::Lease).unwrap();
        assert!(Arc::ptr_eq(&addr, &leader.advertise_addr));
    }
    assert_eq!(transport.rounds.load(Ordering::SeqCst), 0);

    *transport.gate.lock() = true;
    leader.require_read(ReadConsistency::Linearizable).unwrap();
    assert_eq!(transport.rounds.load(Ordering::SeqCst), 1);

    *transport.gate.lock() = false;
    const N: usize = 8;
    thread::scope(|scope| {
        let first = scope.spawn(|| leader.require_read(ReadConsistency::Linearizable));
        wait_until(|| transport.rounds.load(Ordering::SeqCst) == 2);
        let readers: Vec<_> = (0..N)
            .map(|_| scope.spawn(|| leader.require_read(ReadConsistency::Linearizable)))
            .collect();
        wait_until(|| leader.pending_reads.waiting_count() == N);
        *transport.gate.lock() = true;
        transport.wake.notify_all();
        first.join().unwrap().unwrap();
        for reader in readers {
            reader.join().unwrap().unwrap();
        }
    });
    assert_eq!(transport.rounds.load(Ordering::SeqCst), 3);
    leader.shutdown();
}

#[test]
fn linearizable_read_admission_bound_rejects_excess_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ControllerStore::open(dir.path(), GID, rid(1)).unwrap());
    let transport = Arc::new(RoundCounter::default());
    let leader = ConsensusEngine::with_test_hooks(
        test_config(dir.path(), GID, rid(1), vec![peer_cfg(2), peer_cfg(3)]),
        store,
        transport.clone(),
        Arc::new(MonotonicClock::new()),
        2,
    )
    .unwrap();
    force_leader_for_test(&leader, 1);
    let b = leader
        .store()
        .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop)
        .unwrap();
    leader
        .store()
        .apply_committed_up_to(b.last_order())
        .unwrap();
    leader.state.lock().barrier_committed_term = Some(1);

    *transport.gate.lock() = false;
    thread::scope(|scope| {
        let first = scope.spawn(|| leader.require_read(ReadConsistency::Linearizable));
        wait_until(|| transport.rounds.load(Ordering::SeqCst) == 1);
        let second = scope.spawn(|| leader.require_read(ReadConsistency::Linearizable));
        wait_until(|| leader.executor.active_linearizable_reads() == 2);

        // Excess linearizable reads fail fast with canonical 503 unavailable without waiting.
        let started = Instant::now();
        let excess = leader.require_read(ReadConsistency::Linearizable);
        assert!(
            matches!(excess, Err(ProposeError::NoQuorum(ref msg)) if msg.contains("admission limit")),
            "expected admission-limit refusal, got {excess:?}"
        );
        let excess_rpc = leader.handle_read_index(ReadIndexRequest {
            group: GID,
            timeout_ms: 1_000,
        });
        assert!(
            matches!(excess_rpc, Err(ProposeError::NoQuorum(ref msg)) if msg.contains("admission limit")),
            "expected RPC admission-limit refusal, got {excess_rpc:?}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "admission rejection must fail fast without waiting for deadline"
        );
        // Lease reads remain unaffected by linearizable read admission saturation.
        leader.require_read(ReadConsistency::Lease).unwrap();

        *transport.gate.lock() = true;
        transport.wake.notify_all();
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
    });
    assert_eq!(leader.executor.active_linearizable_reads(), 0);
    leader.require_read(ReadConsistency::Linearizable).unwrap();
    leader.shutdown();
}

struct FixedReadIndexTransport {
    reply: ReadIndexReply,
}

impl PeerRpcTransport for FixedReadIndexTransport {
    fn request_vote(
        &self,
        _: &ControllerPeerConfig,
        _: &VoteRequest,
        _: Duration,
    ) -> Result<VoteReply> {
        Err(unreachable_peer())
    }

    fn heartbeat(
        &self,
        _: &ControllerPeerConfig,
        _: &ConsensusHeartbeat,
        _: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        Err(unreachable_peer())
    }

    fn replicate_batch(
        &self,
        _: &ControllerPeerConfig,
        _: &ReplicatedBatch,
        _: Duration,
    ) -> Result<ReplicateReply> {
        Err(unreachable_peer())
    }

    fn read_index(
        &self,
        _: &ControllerPeerConfig,
        _: &ReadIndexRequest,
        _: Duration,
    ) -> Result<ReadIndexReply> {
        Ok(self.reply)
    }
}

#[test]
fn real_transport_server_consensus_progress_not_starved_by_concurrent_linearizable_reads() {
    use crate::{api, config::init_cluster};
    use transport::{
        ConsensusPeerClient, ControllerClient, MultiplexServices, PreboundListener, ServerConfig,
        start_controller_tls,
    };

    let dir = tempfile::tempdir().unwrap();
    let listener = PreboundListener::bind_loopback_ephemeral().unwrap();
    let bind = listener.addr();
    let mut pki_cfg = test_config(dir.path(), GID, rid(2), vec![]);
    pki_cfg.node_id = "ctrl-2".into();
    pki_cfg.bind = bind;
    pki_cfg.advertise_addr = format!("https://{bind}");
    let init = init_cluster(std::slice::from_ref(&pki_cfg)).unwrap();

    let mut cfg = pki_cfg;
    cfg.peers = vec![peer_cfg(1), peer_cfg(3)];
    cfg.election_timeout_min_ms = 2_000;
    cfg.election_timeout_max_ms = 3_000;

    // Stage a real leader batch at order 1 so we can ship it to the follower over mTLS.
    let leader_dir = tempfile::tempdir().unwrap();
    let leader_store = ControllerStore::open(leader_dir.path(), GID, rid(1)).unwrap();
    let batch = leader_store
        .stage_leader_batch(AuthorityTerm(1), &ControllerCommand::Noop)
        .unwrap();
    assert_eq!(batch.last_order(), 1);

    let follower_store = Arc::new(ControllerStore::open(&cfg.state_dir, GID, rid(2)).unwrap());
    // Follower's ReadIndex RPC returns order 1, so linearizable reads block waiting for
    // inbound replicate + heartbeat commit to advance local `applied_order` to 1.
    let follower = ConsensusEngine::with_test_hooks(
        cfg.clone(),
        follower_store,
        Arc::new(FixedReadIndexTransport {
            reply: ReadIndexReply {
                term: AuthorityTerm(1),
                read_index: 1,
            },
        }),
        Arc::new(MonotonicClock::new()),
        4,
    )
    .unwrap();
    // Establish leader term 1 on the follower without committing order 1 yet.
    follower
        .handle_heartbeat(ConsensusHeartbeat {
            group: GID,
            term: AuthorityTerm(1),
            leader: rid(1),
            leader_addr: "https://127.0.0.1:17441".into(),
            leader_commit: 0,
            leader_commit_term: AuthorityTerm::ZERO,
        })
        .unwrap();

    // Mount the real HTTP/mTLS transport server with only 4 Tokio blocking workers so
    // 4 waiting linearizable reads saturate 100% of the server's blocking pool.
    let pki_dir = cfg.pki_dir();
    let ca_pem = model::fs::read_bounded(&pki_dir.join("ca.crt"), 64 * 1024).unwrap();
    let cert_pem = model::fs::read_bounded(&pki_dir.join("tls.crt"), 64 * 1024).unwrap();
    let key_pem = model::fs::read_bounded(&pki_dir.join("tls.key"), 64 * 1024).unwrap();
    let mut server_cfg = ServerConfig::mtls(bind);
    server_cfg.prebound_listener = Some(listener);
    server_cfg.max_connections = 64;
    server_cfg.max_workers = 4;
    server_cfg.request_timeout = Duration::from_secs(10);
    let services = MultiplexServices::default()
        .with_quorum(follower.clone())
        .with_controller_api(api::build_handler(follower.clone()));
    let server = start_controller_tls(server_cfg, services, &cert_pem, &key_pem, &ca_pem).unwrap();

    let origin = format!("https://{bind}");
    let admin = ControllerClient::connect_mtls(
        vec![origin.clone()],
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )
    .unwrap();
    let peer_client = ConsensusPeerClient::new(&ca_pem, &cert_pem, &key_pem).unwrap();

    thread::scope(|scope| {
        // Saturate all 4 Tokio blocking workers + all 4 linearizable read permits.
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let c = admin.clone();
                scope.spawn(move || c.cluster_snapshot())
            })
            .collect();
        wait_until(|| follower.executor.active_linearizable_reads() == 4);

        // Excess linearizable read via async gate (/v1/ctrl/consensus/read-index) is
        // rejected immediately with canonical ResourceExhausted even while all 4 blocking
        // workers are occupied.
        let excess_start = Instant::now();
        let excess = peer_client.read_index(
            &origin,
            &ReadIndexRequest {
                group: GID,
                timeout_ms: 1_000,
            },
            Duration::from_secs(2),
        );
        assert!(
            matches!(excess, Err(Error::ResourceExhausted(_))),
            "expected ResourceExhausted when admission limit is hit, got {excess:?}"
        );
        assert!(excess_start.elapsed() < Duration::from_millis(500));

        // Now send real mTLS replicate + heartbeat RPCs through the same transport server.
        // Without dedicated consensus execution capacity, these would queue behind the 4
        // blocked readers and deadlock until timeout.
        let consensus_start = Instant::now();
        let repl = peer_client
            .replicate_batch(&origin, &batch, Duration::from_secs(2))
            .expect("replicate_batch must not be starved by waiting linearizable reads");
        assert!(matches!(repl, ReplicateReply::Accepted { .. }));

        let hb = peer_client
            .consensus_heartbeat(
                &origin,
                &ConsensusHeartbeat {
                    group: GID,
                    term: AuthorityTerm(1),
                    leader: rid(1),
                    leader_addr: "https://127.0.0.1:17441".into(),
                    leader_commit: 1,
                    leader_commit_term: AuthorityTerm(1),
                },
                Duration::from_secs(2),
            )
            .expect("heartbeat must not be starved by waiting linearizable reads");
        assert_eq!(hb.durable_order, 1);
        assert!(
            consensus_start.elapsed() < Duration::from_millis(500),
            "consensus progress should complete promptly, took {:?}",
            consensus_start.elapsed()
        );
        assert!(follower.store().raft_meta().applied_order >= 1);

        // Unblocked by the heartbeat's log application, all 4 waiting reads succeed.
        for reader in readers {
            reader.join().unwrap().unwrap();
        }
    });

    assert_eq!(follower.executor.active_linearizable_reads(), 0);
    server.shutdown().unwrap();
    follower.shutdown();
}
