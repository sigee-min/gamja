//! Deterministic membership-validation regressions for [`crate::run_election`]: a malformed peer
//! list (repeated, local, misbound, or over-limit) is rejected before any RPC is issued and
//! before the local durable term/vote changes, so one replica can never count twice toward a
//! probe or vote quorum.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, ElectionOutcome, QuorumConfig, QuorumPeer, ReplState,
    ReplicaApplier, run_election,
    test_support::{RealJournalPort, create_store, grp_id, rep_id},
};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, LogCursor, MAX_REPLICAS_PER_GROUP,
    QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId, ReplicateReply, ReplicatedBatch,
};
use model::{Error, Result};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::Limits;

const GROUP: u8 = 31;
const TERM: u64 = 5;

fn applier(dir: &Path, n: u8) -> Result<Arc<ReplicaApplier>> {
    let store = create_store(dir, &format!("r{n}.img"), 64 << 20, Limits::default())?;
    let journal = RealJournalPort::open(&store, true)?;
    let catchup = Arc::new(CatchupLog::open(
        dir.join(format!("clog-{n}")),
        store.clone(),
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    Ok(Arc::new(ReplicaApplier::new(
        grp_id(GROUP),
        rep_id(n),
        journal,
        Arc::new(ReplState::new(store)),
        catchup,
    )?))
}

/// Forwards to a real replica while counting every probe/vote RPC; `claimed` is the identity
/// the client reports, which may disagree with the wrapped replica.
struct Counting {
    claimed: ReplicaId,
    inner: Arc<ReplicaApplier>,
    rpcs: Arc<AtomicUsize>,
}

impl QuorumReplica for Counting {
    fn replica_id(&self) -> ReplicaId {
        self.claimed
    }
    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.rpcs.fetch_add(1, Ordering::SeqCst);
        self.inner.replicate_batch(batch)
    }
    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.rpcs.fetch_add(1, Ordering::SeqCst);
        self.inner.read_fence(request)
    }
    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        self.rpcs.fetch_add(1, Ordering::SeqCst);
        self.inner.request_vote(request)
    }
    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.rpcs.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch_log(request)
    }
}

fn peer(
    replica: ReplicaId,
    claimed: ReplicaId,
    inner: &Arc<ReplicaApplier>,
    rpcs: &Arc<AtomicUsize>,
) -> QuorumPeer {
    QuorumPeer {
        replica,
        node: format!("node-{}", replica.0[15]),
        client: Arc::new(Counting {
            claimed,
            inner: inner.clone(),
            rpcs: rpcs.clone(),
        }),
    }
}

fn config(replica: ReplicaId) -> QuorumConfig {
    QuorumConfig::new(grp_id(GROUP), replica, AuthorityTerm(TERM))
}

fn other_candidate_vote(candidate: ReplicaId) -> VoteRequest {
    VoteRequest {
        group: grp_id(GROUP),
        term: AuthorityTerm(TERM),
        candidate,
        last_order: LogCursor::EMPTY.order,
        last_term: LogCursor::EMPTY.term,
    }
}

/// The rejected election issued no RPC, left both replicas at their prior term, and consumed
/// no vote for `TERM` on either side.
fn assert_untouched(
    local: &ReplicaApplier,
    remote: &ReplicaApplier,
    rpcs: &AtomicUsize,
) -> Result<()> {
    assert_eq!(rpcs.load(Ordering::SeqCst), 0, "no RPC before validation");
    assert_eq!(local.current_term()?, AuthorityTerm::ZERO);
    assert_eq!(remote.current_term()?, AuthorityTerm::ZERO);
    for replica in [local, remote] {
        let reply = replica.request_vote(other_candidate_vote(rep_id(9)))?;
        assert!(reply.granted, "the term's vote must remain unclaimed");
    }
    Ok(())
}

fn assert_invalid(outcome: Result<ElectionOutcome>) {
    assert!(
        matches!(outcome, Err(Error::InvalidArgument(_))),
        "malformed membership must fail closed with InvalidArgument"
    );
}

#[test]
fn repeated_peer_cannot_satisfy_probe_or_vote_quorum() -> Result<()> {
    let dir = tempfile::tempdir()?;
    // The local replica ranks highest, so a counted duplicate would let it stand and win.
    let a = applier(dir.path(), 3)?;
    let b = applier(dir.path(), 2)?;
    let rpcs = Arc::new(AtomicUsize::new(0));
    let peers = vec![
        peer(rep_id(2), rep_id(2), &b, &rpcs),
        peer(rep_id(2), rep_id(2), &b, &rpcs),
    ];
    assert_invalid(run_election(&a, config(rep_id(3)), peers, &BTreeSet::new()));
    assert_untouched(&a, &b, &rpcs)
}

#[test]
fn local_mismatched_and_over_limit_peer_lists_are_rejected_before_rpc() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = applier(dir.path(), 3)?;
    let b = applier(dir.path(), 2)?;
    let rpcs = Arc::new(AtomicUsize::new(0));

    // The local replica listed as its own peer.
    let local = vec![
        peer(rep_id(2), rep_id(2), &b, &rpcs),
        peer(rep_id(3), rep_id(3), &b, &rpcs),
    ];
    assert_invalid(run_election(&a, config(rep_id(3)), local, &BTreeSet::new()));

    // A client that speaks for a different replica than the configured member.
    let mismatched = vec![
        peer(rep_id(2), rep_id(2), &b, &rpcs),
        peer(rep_id(4), rep_id(2), &b, &rpcs),
    ];
    assert_invalid(run_election(
        &a,
        config(rep_id(3)),
        mismatched,
        &BTreeSet::new(),
    ));

    // Boundary: one distinct peer past MAX_REPLICAS_PER_GROUP (local + peers).
    let over_limit = (0..MAX_REPLICAS_PER_GROUP)
        .map(|i| {
            let id = rep_id(10 + i as u8);
            peer(id, id, &b, &rpcs)
        })
        .collect::<Vec<_>>();
    assert_invalid(run_election(
        &a,
        config(rep_id(3)),
        over_limit,
        &BTreeSet::new(),
    ));

    assert_untouched(&a, &b, &rpcs)
}

#[test]
fn distinct_peers_still_elect_and_build_the_coordinator() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = applier(dir.path(), 3)?;
    let b = applier(dir.path(), 2)?;
    let c = applier(dir.path(), 1)?;
    let rpcs = Arc::new(AtomicUsize::new(0));
    let peers = vec![
        peer(rep_id(2), rep_id(2), &b, &rpcs),
        peer(rep_id(1), rep_id(1), &c, &rpcs),
    ];
    match run_election(&a, config(rep_id(3)), peers, &BTreeSet::new())? {
        ElectionOutcome::Leader {
            coordinator,
            votes_granted,
            ..
        } => {
            assert!(votes_granted >= 2, "quorum of distinct replicas");
            coordinator.shutdown();
        }
        ElectionOutcome::Follower { .. } => {
            return Err(Error::Conflict(
                "highest-ranked local replica must lead".into(),
            ));
        }
    }
    assert_eq!(a.current_term()?, AuthorityTerm(TERM));
    Ok(())
}
