//! Deterministic election, vote-exclusivity, and term-history tests for [`crate::run_election`],
//! [`crate::ReplicaApplier`] and leader backfill.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, ElectionOutcome, QuorumConfig,
    QuorumPeer, ReplState, ReplicaApplier, election_rank, run_election,
    test_support::{
        RealJournalPort, dummy_batch, grp_id, open_store, open_store_sized, rep_id, sim_offline,
    },
};
use bytes::Bytes;
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, LogCursor, MAX_FETCH_LOG_BYTES,
    MAX_FETCH_LOG_ENTRIES, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId,
    ReplicaId, ReplicateReply, ReplicatedBatch, ReplicatedEntry,
};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};
use volume::{Limits, Store, journal::approval::ReplicatedRecord};

const GROUP: u8 = 21;

/// One replica with durable `ReplState`, `ApprovalJournal` and `CatchupLog` on its own image.
struct Replica {
    id: ReplicaId,
    image: PathBuf,
    clog: PathBuf,
    journal: Arc<RealJournalPort>,
    applier: Arc<ReplicaApplier>,
}

impl Replica {
    fn create(dir: &Path, n: u8) -> Result<Self> {
        Self::create_in(dir, n, grp_id(GROUP))
    }
    fn create_sized(dir: &Path, n: u8, bytes: u64) -> Result<Self> {
        Self::create_in_sized(dir, n, grp_id(GROUP), bytes)
    }
    fn create_in(dir: &Path, n: u8, lane: ReplicaGroupId) -> Result<Self> {
        Self::create_in_sized(dir, n, lane, 64 << 20)
    }
    fn create_in_sized(dir: &Path, n: u8, lane: ReplicaGroupId, bytes: u64) -> Result<Self> {
        let image = dir.join(format!("r{n}.img"));
        let store = open_store_sized(&image, bytes, true, Limits::default())?;
        let clog = dir.join(format!("clog-{n}"));
        let journal = RealJournalPort::open(&store, true)?;
        let applier = Self::open_applier(lane, n, store, &clog, journal.clone())?;
        Ok(Self {
            id: rep_id(n),
            image,
            clog,
            journal,
            applier,
        })
    }

    fn open_applier(
        lane: ReplicaGroupId,
        n: u8,
        store: Arc<Store>,
        clog: &Path,
        journal: Arc<RealJournalPort>,
    ) -> Result<Arc<ReplicaApplier>> {
        let catchup = Arc::new(CatchupLog::open(
            clog.to_path_buf(),
            store.clone(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?);
        Ok(Arc::new(ReplicaApplier::new(
            lane,
            rep_id(n),
            journal,
            Arc::new(ReplState::new(store)),
            catchup,
        )?))
    }

    /// Crash and reopen: drop every in-memory handle and recover state and journal from disk.
    fn restart(self, n: u8) -> Result<Self> {
        let Self {
            id,
            image,
            clog,
            journal,
            applier,
        } = self;
        let lane = applier.group();
        drop(applier);
        drop(journal);
        let store = open_store_sized(&image, 0, false, Limits::default())?;
        let journal = RealJournalPort::open(&store, false)?;
        let applier = Self::open_applier(lane, n, store, &clog, journal.clone())?;
        Ok(Self {
            id,
            image,
            clog,
            journal,
            applier,
        })
    }

    fn peer(&self) -> QuorumPeer {
        QuorumPeer {
            replica: self.id,
            node: format!("node-{}", self.id.0[15]),
            client: self.applier.clone(),
        }
    }

    /// Append one committed single-entry batch created in `term` (as a follower of some leader).
    fn append(&self, order: u64, term: u64) -> Result<()> {
        self.append_with_commit(order, term, order)
    }

    /// Append one single-entry batch created in `term` whose leader has committed `commit`.
    fn append_with_commit(&self, order: u64, term: u64, commit: u64) -> Result<()> {
        let prev_term = if order == 1 {
            0
        } else {
            self.journal.last_term()
        };
        let mut batch = dummy_batch(self.applier.group(), term, order, prev_term, payload(order));
        batch.leader_commit = commit;
        match self.applier.replicate_batch(&batch)? {
            ReplicateReply::Accepted { .. } => Ok(()),
            other => Err(Error::Conflict(
                format!("seed append rejected: {other:?}").into(),
            )),
        }
    }
}

/// As the Pool runtime does, publish `entry(order)` in the leader's own journal first, then
/// replicate it through the coordinator.
fn lead(
    leader: &Replica,
    coordinator: &crate::QuorumCoordinator,
    order: u64,
    term: u64,
) -> Result<()> {
    let entry = entry(order);
    leader.journal.append_replicated_batch(&[ReplicatedRecord {
        order,
        epoch: entry.epoch,
        term,
        origin_incarnation: entry.origin_incarnation,
        origin_sequence: entry.origin_sequence,
        mutation: &entry.mutation,
        payload: &entry.payload,
    }])?;
    coordinator.replicate_entries(vec![entry])
}

fn payload(order: u64) -> Bytes {
    Bytes::from(vec![(order & 0xff) as u8; 32])
}

fn entry(order: u64) -> ReplicatedEntry {
    let payload = payload(order);
    ReplicatedEntry {
        shard_id: 0,
        order,
        epoch: 1,
        origin_incarnation: [1; 16],
        origin_sequence: order,
        mutation: b"BLK1election".to_vec(),
        payload_hash: ChunkId::from_bytes(&payload),
        payload,
    }
}

fn config(replica: ReplicaId, term: u64) -> QuorumConfig {
    QuorumConfig::new(grp_id(GROUP), replica, AuthorityTerm(term))
}

/// Peer link that never answers (network partition).
struct Partitioned(ReplicaId);

impl QuorumReplica for Partitioned {
    fn replica_id(&self) -> ReplicaId {
        self.0
    }
    fn replicate_batch(&self, _: &ReplicatedBatch) -> Result<ReplicateReply> {
        Err(sim_offline("partitioned"))
    }
    fn read_fence(&self, _: ReadFenceRequest) -> Result<ReadFenceReply> {
        Err(sim_offline("partitioned"))
    }
    fn request_vote(&self, _: VoteRequest) -> Result<VoteReply> {
        Err(sim_offline("partitioned"))
    }
    fn fetch_log(&self, _: FetchLogRequest) -> Result<FetchLogReply> {
        Err(sim_offline("partitioned"))
    }
}

fn partitioned(id: ReplicaId) -> QuorumPeer {
    QuorumPeer {
        replica: id,
        node: "partitioned".into(),
        client: Arc::new(Partitioned(id)),
    }
}

fn vote(group: ReplicaGroupId, term: u64, candidate: ReplicaId, last: LogCursor) -> VoteRequest {
    VoteRequest {
        group,
        term: AuthorityTerm(term),
        candidate,
        last_order: last.order,
        last_term: last.term,
    }
}

#[test]
fn election_rank_prefers_newer_last_term_over_longer_stale_tail() {
    let committed = election_rank(LogCursor::new(AuthorityTerm(2), 12), rep_id(1));
    let stale_tail = election_rank(LogCursor::new(AuthorityTerm(1), 18), rep_id(9));
    assert!(committed > stale_tail);
    let tie_low = election_rank(LogCursor::new(AuthorityTerm(2), 12), rep_id(1));
    let tie_high = election_rank(LogCursor::new(AuthorityTerm(2), 12), rep_id(2));
    assert!(tie_high > tie_low, "replica id breaks exact log ties");
}

/// B2: a replica holding a longer stale-term (uncommitted) tail must lose to the replicas that
/// hold the committed newer-term log, both in ranking and in the vote.
#[test]
fn higher_order_stale_term_tail_loses_to_committed_newer_term_log() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let r1 = Replica::create(dir.path(), 1)?;
    let r2 = Replica::create(dir.path(), 2)?;
    let stale = Replica::create(dir.path(), 3)?;

    // Old term-1 primary (replica 3) durably wrote 1..=5 but only 1..=2 reached a quorum.
    for order in 1..=5 {
        stale.append(order, 1)?;
    }
    // Term-2 primary committed order 3 on replicas 1 and 2.
    for r in [&r1, &r2] {
        r.append(1, 1)?;
        r.append(2, 1)?;
        r.append(3, 2)?;
    }
    assert!(stale.applier.last_log().order > r2.applier.last_log().order);

    // The stale replica, standing alone as the only eligible candidate, cannot gather votes.
    let only_stale: BTreeSet<ReplicaId> = [r1.id, r2.id].into();
    let lost = run_election(
        &stale.applier,
        config(stale.id, 3),
        vec![r1.peer(), r2.peer()],
        &only_stale,
    );
    assert!(
        matches!(lost, Err(Error::Conflict(_))),
        "stale tail must not win"
    );

    // From the stale replica's own view the committed newer-term log ranks highest.
    match run_election(
        &stale.applier,
        config(stale.id, 4),
        vec![r1.peer(), r2.peer()],
        &BTreeSet::new(),
    )? {
        ElectionOutcome::Follower { winner, .. } => assert_eq!(winner, r2.id),
        ElectionOutcome::Leader { .. } => panic!("stale replica must not lead"),
    }

    // The committed log's holder wins and keeps the term-2 entry.
    match run_election(
        &r2.applier,
        config(r2.id, 4),
        vec![r1.peer(), stale.peer()],
        &BTreeSet::new(),
    )? {
        ElectionOutcome::Leader {
            coordinator,
            votes_granted,
            ..
        } => {
            assert!(votes_granted >= 2);
            coordinator.shutdown();
        }
        ElectionOutcome::Follower { .. } => panic!("committed log holder must lead"),
    }
    assert_eq!(r2.journal.history(), vec![(1, 1), (2, 1), (3, 2)]);
    Ok(())
}

/// B5: two candidates that each see a different quorum (A and B cannot reach each other but both
/// reach C) must not both lead the same term, including across a crash/restart of the voter.
#[test]
fn two_candidates_in_one_term_cannot_both_win() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::create(dir.path(), 5)?;
    let b = Replica::create(dir.path(), 4)?;
    let c = Replica::create(dir.path(), 1)?;
    for r in [&a, &b, &c] {
        r.append(1, 1)?;
    }

    let a_view = run_election(
        &a.applier,
        config(a.id, 2),
        vec![partitioned(b.id), c.peer()],
        &BTreeSet::new(),
    )?;
    let a_won = matches!(a_view, ElectionOutcome::Leader { .. });
    assert!(a_won, "A ranks highest in its own view and gets C's vote");
    if let ElectionOutcome::Leader { coordinator, .. } = a_view {
        coordinator.shutdown();
    }

    // C crashes and restarts: its single vote for term 2 must survive.
    let c = c.restart(1)?;

    let b_view = run_election(
        &b.applier,
        config(b.id, 2),
        vec![partitioned(a.id), c.peer()],
        &BTreeSet::new(),
    );
    assert!(
        matches!(b_view, Err(Error::Conflict(_))),
        "B must not win term 2 already granted to A"
    );
    assert_eq!(b.applier.current_term()?, AuthorityTerm(2));
    let denied = c
        .applier
        .request_vote(vote(grp_id(GROUP), 2, b.id, b.applier.last_log()))?;
    assert!(!denied.granted);
    let regranted = c
        .applier
        .request_vote(vote(grp_id(GROUP), 2, a.id, a.applier.last_log()))?;
    assert!(
        regranted.granted,
        "re-request by the same candidate is idempotent"
    );
    Ok(())
}

/// The read-fence probe adopts the term but grants no vote: a later candidate can still win it.
#[test]
fn read_fence_probe_never_grants_leadership() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::create(dir.path(), 1)?;
    let b = Replica::create(dir.path(), 2)?;
    let reply = b.applier.read_fence(ReadFenceRequest {
        group: grp_id(GROUP),
        term: AuthorityTerm(3),
        leader: a.id,
        read_order: 0,
    })?;
    assert_eq!(
        reply,
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(3),
            durable_order: 0,
            durable_term: AuthorityTerm::ZERO,
        }
    );
    let granted = b
        .applier
        .request_vote(vote(grp_id(GROUP), 3, rep_id(7), LogCursor::EMPTY))?;
    assert!(granted.granted, "a probe must not consume the term's vote");
    Ok(())
}

/// A43: a term-2 leader backfilling term-1 history keeps each entry's creation term, so the
/// follower's term history equals the leader's (also after a crash/restart of the follower's
/// catch-up log) and the first fresh term-2 batch is accepted on its first retry.
#[test]
fn backfill_preserves_entry_terms() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let leader = Replica::create(dir.path(), 1)?;
    let follower = Replica::create(dir.path(), 2)?;
    for order in 1..=3 {
        leader.append(order, 1)?;
    }

    leader.applier.promote_to_term(AuthorityTerm(2), 3)?;
    let coordinator = leader
        .applier
        .assume_leadership(config(leader.id, 2), vec![follower.peer()])?;
    lead(&leader, &coordinator, 4, 2)?;
    coordinator.shutdown();

    assert_eq!(
        follower.journal.history(),
        vec![(1, 1), (2, 1), (3, 1), (4, 2)]
    );
    assert_eq!(
        follower.applier.last_log(),
        LogCursor::new(AuthorityTerm(2), 4)
    );

    let follower = follower.restart(2)?;
    let terms: Vec<(u64, u64)> = follower
        .applier
        .replicated_log()
        .held_entries(0, 4)?
        .into_iter()
        .map(|(term, entry)| (entry.order, term.get()))
        .collect();
    assert_eq!(terms, vec![(1, 1), (2, 1), (3, 1), (4, 2)]);
    Ok(())
}

/// A11: a follower holding a deposed-term tail (written by an old primary but never committed)
/// accepts the new leader's batch only after log matching at `(prev_order, prev_term)` removes
/// that tail; the leader resumes from the cursor the follower reports. The committed prefix is
/// never touched and can never be truncated.
#[test]
fn follower_divergent_tail_is_replaced_and_committed_prefix_untouched() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let leader = Replica::create(dir.path(), 1)?;
    let follower = Replica::create(dir.path(), 2)?;
    for r in [&leader, &follower] {
        r.append(1, 1)?;
        r.append(2, 1)?;
    }
    // The deposed term-1 primary reached only this follower with 3..=5.
    for order in 3..=5 {
        follower.append_with_commit(order, 1, 2)?;
    }
    // The term-2 primary wrote order 3 that only the new leader holds.
    leader.append_with_commit(3, 2, 2)?;
    let committed_payloads = follower.journal.payloads()[..2].to_vec();

    leader.applier.promote_to_term(AuthorityTerm(3), 3)?;
    let coordinator = leader
        .applier
        .assume_leadership(config(leader.id, 3), vec![follower.peer()])?;
    // The uncommitted term-2 entry at order 3 committed through a term-3 leadership barrier at 4.
    lead(&leader, &coordinator, 5, 3)?;
    coordinator.shutdown();

    assert_eq!(
        follower.journal.history(),
        vec![(1, 1), (2, 1), (3, 2), (4, 3), (5, 3)]
    );
    assert_eq!(follower.journal.payloads()[..2], committed_payloads);
    assert_eq!(follower.journal.payloads()[4], payload(5).to_vec());
    let log = follower.applier.replicated_log();
    assert!(log.committed_floor()? >= 4);
    assert!(matches!(log.truncate_after(1), Err(Error::Conflict(_))));
    Ok(())
}

/// A11 on the pull path: a follower with a longer deposed tail than the leader's log converges
/// to the leader's log through `catch_up_from`, instead of hiding the leader's entries behind
/// its own longer log end.
#[test]
fn longer_divergent_tail_converges_through_catch_up() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let leader = Replica::create(dir.path(), 1)?;
    let follower = Replica::create(dir.path(), 2)?;
    for r in [&leader, &follower] {
        r.append(1, 1)?;
        r.append(2, 1)?;
    }
    for order in 3..=8 {
        follower.append_with_commit(order, 1, 2)?;
    }
    leader.append_with_commit(3, 2, 2)?;
    leader.applier.promote_to_term(AuthorityTerm(3), 3)?;
    leader.applier.observe_term(AuthorityTerm(3))?;

    follower.applier.catch_up_from(leader.applier.as_ref())?;
    assert_eq!(follower.applier.last_log().order, 8);
    leader.applier.replicated_log().commit_through(3)?;
    let report = follower.applier.catch_up_from(leader.applier.as_ref())?;
    assert_eq!(report.durable_order, 3);
    assert_eq!(follower.journal.history(), vec![(1, 1), (2, 1), (3, 2)]);
    assert_eq!(
        follower.applier.last_log(),
        LogCursor::new(AuthorityTerm(2), 3)
    );
    Ok(())
}

/// B4: the archive is derived from the journal, so a crash between a durable journal append and
/// archiving it (on a follower, and on a primary) leaves nothing to disagree about: on reopen
/// commit is learned again, the archive is extended from the journal, and replication continues.
#[test]
fn crash_between_append_and_archive_reopens_and_keeps_replicating() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let leader = Replica::create(dir.path(), 1)?;
    let follower = Replica::create(dir.path(), 2)?;
    leader.append(1, 1)?;
    follower.append(1, 1)?;
    // Order 2 is durable on both journals but not yet known committed: not archived anywhere.
    leader.append_with_commit(2, 1, 1)?;
    follower.append_with_commit(2, 1, 1)?;
    assert_eq!(follower.applier.replicated_log().archive().last_order(), 1);

    let leader = leader.restart(1)?;
    let follower = follower.restart(2)?;
    assert_eq!(follower.applier.replicated_log().committed_floor()?, 1);

    // The primary commits its held earlier-term tail through a term-2 barrier at order 3.
    leader.applier.promote_to_term(AuthorityTerm(2), 2)?;
    let coordinator = leader
        .applier
        .assume_leadership(config(leader.id, 2), vec![follower.peer()])?;
    assert_eq!(leader.applier.replicated_log().archive().last_order(), 3);
    lead(&leader, &coordinator, 4, 2)?;
    lead(&leader, &coordinator, 5, 2)?;

    assert_eq!(
        follower.journal.history(),
        vec![(1, 1), (2, 1), (3, 2), (4, 2), (5, 2)]
    );
    // The follower learned commit through 4 from the last batch and archived 2..=4 from its
    // journal; order 5 stays held and uncommitted until the next leader message.
    let log = follower.applier.replicated_log();
    assert_eq!(log.committed_floor()?, 4);
    assert_eq!(follower.applier.replicated_log().archive().last_order(), 4);
    let served = follower.applier.fetch_log(FetchLogRequest {
        group: grp_id(GROUP),
        requester: leader.id,
        min_term: AuthorityTerm(2),
        after_order: 0,
        max_entries: MAX_FETCH_LOG_ENTRIES as u32,
        max_bytes: MAX_FETCH_LOG_BYTES as u32,
    })?;
    assert_eq!(served.leader_commit, 4);
    let mut orders = Vec::new();
    let mut after = 0;
    let mut reply = served;
    loop {
        for batch in &reply.batches {
            orders.extend(
                batch
                    .entries
                    .iter()
                    .map(|entry| (entry.order, batch.entry_term.get())),
            );
            after = batch.last_order();
        }
        if !reply.has_more {
            break;
        }
        reply = follower.applier.fetch_log(FetchLogRequest {
            group: grp_id(GROUP),
            requester: leader.id,
            min_term: AuthorityTerm(2),
            after_order: after,
            max_entries: MAX_FETCH_LOG_ENTRIES as u32,
            max_bytes: MAX_FETCH_LOG_BYTES as u32,
        })?;
    }
    assert_eq!(orders, vec![(1, 1), (2, 1), (3, 2), (4, 2)]);

    // A graceful shutdown hands the final commit index to the follower.
    coordinator.shutdown();
    assert_eq!(log.committed_floor()?, 5);
    assert_eq!(follower.journal.projected_order(), 5);
    Ok(())
}

/// A read fence carries the leader's commit index, and a follower adopts it only within the log
/// prefix proven identical to that term's leader: a deposed tail is never made visible by it.
#[test]
fn read_fence_commits_only_the_prefix_matched_in_its_term() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let follower = Replica::create(dir.path(), 2)?;
    let fence = |term: u64, read_order: u64| ReadFenceRequest {
        group: grp_id(GROUP),
        term: AuthorityTerm(term),
        leader: rep_id(1),
        read_order,
    };
    follower.append(1, 1)?;
    // A deposed term-1 primary left 2..=3 here uncommitted.
    follower.append_with_commit(2, 1, 1)?;
    follower.append_with_commit(3, 1, 1)?;
    let log = follower.applier.replicated_log().clone();
    assert_eq!(log.committed_floor()?, 1);

    // The term-2 leader has matched nothing here yet: its commit index is not adopted.
    follower.applier.read_fence(fence(2, 3))?;
    assert_eq!(log.committed_floor()?, 1);

    // Once the term-2 leader matched through 2, its commit index is adopted up to that prefix.
    let mut batch = dummy_batch(grp_id(GROUP), 1, 2, 1, payload(2));
    batch = batch.with_authority(AuthorityTerm(2), rep_id(1));
    batch.leader_commit = 1;
    assert!(matches!(
        follower.applier.replicate_batch(&batch)?,
        ReplicateReply::Accepted {
            durable_order: 2,
            ..
        }
    ));
    follower.applier.read_fence(fence(2, 3))?;
    assert_eq!(log.committed_floor()?, 2);
    assert_eq!(follower.journal.projected_order(), 2);

    // A newer term resets the proof: its fence commits nothing it has not matched.
    follower.applier.read_fence(fence(3, 3))?;
    assert_eq!(log.committed_floor()?, 2);
    assert_eq!(follower.journal.history(), vec![(1, 1), (2, 1), (3, 1)]);
    Ok(())
}

/// An election probe is not a commit notification: a candidate that does not lead the term knows
/// no commit index, so its probe must never make a follower commit the prefix it matched with the
/// term's leader. Before the probe carried `read_order == 0`, the candidate's log end was sent as a
/// read index and the follower committed (made visible) the leader's uncommitted entries 2..=3.
#[test]
fn election_probe_never_commits_a_followers_matched_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let follower = Replica::create(dir.path(), 2)?;
    let candidate = Replica::create(dir.path(), 3)?;
    for replica in [&follower, &candidate] {
        replica.append(1, 1)?;
        // The term-2 leader replicated 2..=3 but has committed only 1.
        replica.append_with_commit(2, 2, 1)?;
        replica.append_with_commit(3, 2, 1)?;
    }
    let log = follower.applier.replicated_log().clone();
    assert_eq!(log.committed_floor()?, 1);

    // The probe reaches the follower; nobody may stand, so only the probe's effect remains.
    let ineligible = BTreeSet::from([follower.id, candidate.id]);
    assert!(
        run_election(
            &candidate.applier,
            config(candidate.id, 2),
            vec![follower.peer()],
            &ineligible,
        )
        .is_err()
    );
    assert_eq!(log.committed_floor()?, 1);
    assert_eq!(follower.journal.projected_order(), 1);
    Ok(())
}

/// Raft §5.4.2 / Figure 8 (3 replicas):
/// - A holds `(1, 1..=5)` with commit `3`; B and C hold `(1, 1..=3)` with commit `3`.
/// - A claims term 2 while partitioned from B and C: its barrier at order 6 fails to reach
///   quorum, so orders `4..=5` stay uncommitted and invisible (even through `planned_step_down`).
/// - B and C elect C in term 3; C commits term-3 entries `4..=5`.
/// - When A rejoins C, A's uncommitted `(1, 4..=5)` and `(2, 6)` barrier are replaced cleanly
///   by C's `(3, 4..=5)` with zero committed entries lost or exposed prematurely.
#[test]
fn figure_8_earlier_term_tail_never_commits_without_current_term_quorum() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::create(dir.path(), 1)?;
    let b = Replica::create(dir.path(), 2)?;
    let c = Replica::create(dir.path(), 3)?;
    for r in [&a, &b, &c] {
        for order in 1..=3 {
            r.append(order, 1)?;
        }
    }
    // Only A holds uncommitted earlier-term entries 4..=5.
    a.append_with_commit(4, 1, 3)?;
    a.append_with_commit(5, 1, 3)?;
    assert_eq!(a.applier.replicated_log().committed_floor()?, 3);
    assert_eq!(a.journal.projected_order(), 3);

    // A claims term 2 while partitioned from B and C.
    a.applier.promote_to_term(AuthorityTerm(2), 5)?;
    let coord_a = crate::QuorumCoordinator::new(
        config(a.id, 2),
        vec![partitioned(b.id), partitioned(c.id)],
        a.applier.repl_state().clone(),
        a.applier.replicated_log().clone(),
    )?;
    // Barrier appended at order 6 (term 2), but without quorum NOTHING above 3 committed.
    assert_eq!(a.applier.last_log(), LogCursor::new(AuthorityTerm(2), 6));
    assert_eq!(coord_a.committed_order(), 3);
    assert_eq!(a.applier.replicated_log().committed_floor()?, 3);
    assert_eq!(a.journal.projected_order(), 3);
    assert_eq!(a.applier.replicated_log().archive().last_order(), 3);

    // planned_step_down must NEVER record uncommitted barrier/tail order 6 as committed.
    let (fenced_term, final_order) =
        coord_a.planned_step_down(AuthorityTerm(2), std::time::Duration::from_secs(2))?;
    assert_eq!((fenced_term, final_order), (AuthorityTerm(2), 3));
    assert_eq!(
        a.applier.repl_state().load_meta()?.unwrap().committed_order,
        3
    );
    coord_a.shutdown();

    // B and C form a quorum and elect C in term 3.
    let ElectionOutcome::Leader {
        coordinator: coord_c,
        ..
    } = run_election(
        &c.applier,
        config(c.id, 3),
        vec![partitioned(a.id), b.peer()],
        &BTreeSet::new(),
    )?
    else {
        panic!("expected C to win term 3 with B");
    };
    lead(&c, &coord_c, 4, 3)?;
    lead(&c, &coord_c, 5, 3)?;
    assert_eq!(coord_c.committed_order(), 5);
    coord_c.shutdown();

    // A reconnects to C and replaces its uncommitted `(1, 4..=5), (2, 6)` with C's `(3, 4..=5)`.
    let report = a.applier.catch_up_from(c.applier.as_ref())?;
    assert_eq!(report.durable_order, 5);
    assert_eq!(
        a.journal.history(),
        vec![(1, 1), (2, 1), (3, 1), (4, 3), (5, 3)]
    );
    assert_eq!(a.applier.replicated_log().committed_floor()?, 5);
    assert_eq!(a.journal.projected_order(), 5);
    Ok(())
}

/// Restart recovery around the leadership barrier:
/// - Crash after barrier append but before quorum leaves committed floor at 3 (unprojected 4..=6).
/// - Once quorum commits barrier 6 and the replica crashes before checkpoint, reopening restores
///   both `committed_floor == 6` and `projected_order == 6` immediately.
#[test]
fn leadership_barrier_restart_before_and_after_quorum_restores_exact_floor() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::create(dir.path(), 1)?;
    let b = Replica::create(dir.path(), 2)?;
    let c = Replica::create(dir.path(), 3)?;
    for r in [&a, &b, &c] {
        for order in 1..=3 {
            r.append(order, 1)?;
        }
    }
    a.append_with_commit(4, 1, 3)?;
    a.append_with_commit(5, 1, 3)?;

    // Crash after barrier appended without quorum.
    a.applier.promote_to_term(AuthorityTerm(2), 5)?;
    let coord_a = crate::QuorumCoordinator::new(
        config(a.id, 2),
        vec![partitioned(b.id), partitioned(c.id)],
        a.applier.repl_state().clone(),
        a.applier.replicated_log().clone(),
    )?;
    assert_eq!(coord_a.committed_order(), 3);
    coord_a.shutdown();
    drop(coord_a);

    let a = a.restart(1)?;
    assert_eq!(a.applier.last_log(), LogCursor::new(AuthorityTerm(2), 6));
    assert_eq!(a.applier.replicated_log().committed_floor()?, 3);
    assert_eq!(a.journal.projected_order(), 3);

    // Now B is reachable: A wins term 3, appends barrier 7, and commits 4..=7 via quorum.
    a.applier.promote_to_term(AuthorityTerm(3), 6)?;
    let coord_a = a
        .applier
        .assume_leadership(config(a.id, 3), vec![b.peer(), partitioned(c.id)])?;
    assert_eq!(coord_a.committed_order(), 7);
    assert_eq!(a.journal.projected_order(), 7);
    assert_eq!(b.journal.projected_order(), 7);
    coord_a.shutdown();
    drop(coord_a);

    // Crash after quorum (before any checkpoint) and reopen: committed floor AND read-view
    // projection both recover immediately to 7.
    let a = a.restart(1)?;
    let b = b.restart(2)?;
    assert_eq!(a.applier.replicated_log().committed_floor()?, 7);
    assert_eq!(a.journal.projected_order(), 7);
    assert_eq!(b.applier.replicated_log().committed_floor()?, 7);
    assert_eq!(b.journal.projected_order(), 7);
    Ok(())
}

/// Single-replica group commits an uncommitted earlier-term tail through the exact same `GJB1`
/// leadership barrier with quorum of 1.
#[test]
fn single_replica_group_commits_earlier_term_tail_via_barrier_quorum_of_one() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let solo = Replica::create(dir.path(), 1)?;
    solo.append(1, 1)?;
    solo.append_with_commit(2, 1, 1)?;
    assert_eq!(solo.applier.replicated_log().committed_floor()?, 1);
    assert_eq!(solo.journal.projected_order(), 1);

    solo.applier.promote_to_term(AuthorityTerm(2), 2)?;
    let coord = solo.applier.assume_leadership(config(solo.id, 2), vec![])?;
    assert_eq!(solo.applier.last_log(), LogCursor::new(AuthorityTerm(2), 3));
    assert_eq!(coord.committed_order(), 3);
    assert_eq!(solo.applier.replicated_log().committed_floor()?, 3);
    assert_eq!(solo.journal.projected_order(), 3);
    lead(&solo, &coord, 4, 2)?;
    assert_eq!(coord.committed_order(), 4);
    coord.shutdown();
    Ok(())
}

struct FixedPeer(FetchLogReply);
impl QuorumReplica for FixedPeer {
    fn replica_id(&self) -> ReplicaId {
        rep_id(1)
    }
    fn replicate_batch(&self, _: &ReplicatedBatch) -> Result<ReplicateReply> {
        unreachable!()
    }
    fn read_fence(&self, _: ReadFenceRequest) -> Result<ReadFenceReply> {
        unreachable!()
    }
    fn request_vote(&self, _: VoteRequest) -> Result<VoteReply> {
        unreachable!()
    }
    fn fetch_log(&self, _: FetchLogRequest) -> Result<FetchLogReply> {
        Ok(self.0.clone())
    }
}

#[test]
fn old_peer_mixed_page_only_transfers_its_committed_prefix() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let follower = Replica::create(dir.path(), 2)?;
    let mut batch = dummy_batch(grp_id(GROUP), 1, 1, 0, payload(1));
    batch.entries.push(entry(2));
    batch.validate()?;
    let peer = FixedPeer(FetchLogReply {
        term: AuthorityTerm(2),
        leader_commit: 1,
        earliest_retained_order: 1,
        batches: vec![batch],
        has_more: false,
    });
    let report = follower.applier.catch_up_from(&peer)?;
    assert_eq!((report.applied_entries, report.durable_order), (1, 1));
    assert_eq!(follower.journal.payloads(), vec![payload(1)]);
    Ok(())
}

#[test]
fn fetch_log_reply_is_cursor_pruned_and_catch_up_fails_closed_on_pruned_empty_reply() -> Result<()>
{
    let reply = FetchLogReply {
        term: AuthorityTerm(1),
        leader_commit: 20,
        earliest_retained_order: 10,
        batches: Vec::new(),
        has_more: false,
    };
    assert!(!reply.is_cursor_pruned(9));
    assert!(!reply.is_cursor_pruned(10));
    assert!(reply.is_cursor_pruned(8));
    assert!(reply.is_cursor_pruned(0));
    assert!(
        !FetchLogReply {
            earliest_retained_order: 1,
            ..reply.clone()
        }
        .is_cursor_pruned(0)
    );

    let dir = tempfile::tempdir()?;
    let follower = Replica::create(dir.path(), 2)?;
    follower.applier.observe_term(AuthorityTerm(1))?;
    let leader = FixedPeer(reply);
    let err = follower.applier.catch_up_from(&leader).unwrap_err();
    assert!(CatchupLog::is_log_gap_pruned(&err), "unexpected err: {err}");
    Ok(())
}

#[test]
fn peer_probe_never_certifies_speculative_tail_across_restart_and_failover() -> Result<()> {
    for shard in 0..4 {
        let group = crate::derive_shard_group_id(grp_id(GROUP), shard);
        let dir = tempfile::tempdir()?;
        let node = |n| Replica::create_in(dir.path(), n, group);
        let (a, b, c, d, e) = (node(1)?, node(2)?, node(3)?, node(4)?, node(5)?);
        for r in [&a, &b, &d, &e] {
            r.append(1, 1)?;
        }
        let mut x = dummy_batch(group, 1, 2, 1, Bytes::from_static(b"X"));
        x.leader_commit = 1;
        b.applier.replicate_batch(&x)?;
        let fence = |read_order| ReadFenceRequest {
            group,
            term: AuthorityTerm(2),
            leader: a.id,
            read_order,
        };
        b.applier.read_fence(fence(0))?;
        let c = c.restart(3)?;
        // C can recover the committed boundary from B, but not X.
        assert_eq!(c.applier.catch_up_from(&*b.applier)?.durable_order, 1);
        a.applier.promote_to_term(AuthorityTerm(2), 1)?;
        let primary = a.applier.assume_leadership(
            QuorumConfig::new(group, a.id, AuthorityTerm(2)),
            vec![partitioned(b.id), partitioned(c.id), d.peer(), e.peer()],
        )?;
        lead(&a, &primary, 2, 2)?;
        assert_eq!(primary.committed_order(), 2);
        c.applier.read_fence(fence(2))?;
        assert_eq!(c.journal.projected_order(), 1);
        let c = c.restart(3)?;
        assert_eq!(c.applier.last_log().order, 1);
        let mut y = dummy_batch(group, 2, 2, 1, payload(2));
        y.entries[0] = entry(2);
        y.leader_commit = 1;
        for r in [&b, &c] {
            assert!(matches!(
                r.applier.replicate_batch(&y)?,
                ReplicateReply::Accepted {
                    durable_order: 2,
                    ..
                }
            ));
            r.applier.read_fence(fence(2))?;
            assert_eq!(r.journal.projected_order(), 2);
            assert_eq!(r.journal.payloads(), a.journal.payloads());
        }
        primary.shutdown();
        let c = c.restart(3)?;
        c.applier.promote_to_term(AuthorityTerm(3), 2)?;
        let next = c.applier.assume_leadership(
            QuorumConfig::new(group, c.id, AuthorityTerm(3)),
            vec![partitioned(a.id), b.peer(), d.peer(), e.peer()],
        )?;
        lead(&c, &next, 3, 3)?;
        next.shutdown();
        assert_eq!(c.journal.payloads()[1], payload(2));
    }
    Ok(())
}

#[test]
fn truncation_caps_same_term_fence_at_surviving_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let c = Replica::create(dir.path(), 3)?;
    c.append(1, 1)?;
    let wrong = dummy_batch(grp_id(GROUP), 2, 2, 2, payload(2));
    assert!(matches!(
        c.applier.replicate_batch(&wrong),
        Err(Error::Corruption(_))
    ));
    c.append_with_commit(2, 2, 1)?;
    c.append_with_commit(3, 2, 1)?;
    c.applier.read_fence(ReadFenceRequest {
        group: grp_id(GROUP),
        term: AuthorityTerm(2),
        leader: rep_id(4),
        read_order: 3,
    })?;
    assert_eq!(c.journal.projected_order(), 1);
    c.applier.replicated_log().truncate_after(2)?;
    c.applier.read_fence(ReadFenceRequest {
        group: grp_id(GROUP),
        term: AuthorityTerm(2),
        leader: rep_id(1),
        read_order: 3,
    })?;
    assert_eq!(c.journal.projected_order(), 2);
    Ok(())
}

use crate::log_archive_tests::{append_entries, collect_archived_cursors};

fn durable_lane(
    path: &Path,
    create: bool,
) -> Result<(Arc<RealJournalPort>, Arc<crate::ReplicatedLog>)> {
    let store = open_store(path, create)?;
    let journal = RealJournalPort::open(&store, create)?;
    let archive = Arc::new(CatchupLog::open(
        path.join("archive"),
        store,
        DEFAULT_MAX_CATCHUP_BYTES,
    )?);
    let port: Arc<dyn ApprovalApplyPort> = journal.clone();
    Ok((
        journal,
        crate::ReplicatedLog::new(grp_id(GROUP), rep_id(1), &port, archive)?,
    ))
}

#[test]
fn incremental_commits_resume_both_lane_cuts_until_checkpoint_and_reopen() -> Result<()> {
    for n in [20, 40] {
        let dir = tempfile::tempdir()?;
        let (journal, log) = durable_lane(dir.path(), true)?;
        append_entries(&journal, 1, n, 1, 64)?;
        let expected = journal
            .read_log(0, u64::MAX, usize::MAX, usize::MAX, false)?
            .entries
            .into_iter()
            .map(|e| (e.order, e.term))
            .collect::<Vec<_>>();
        let before = journal.proof_read_count();
        let start = std::time::Instant::now();
        for order in 1..=n {
            assert_eq!(log.commit_through(order)?, order);
        }
        let visits = journal.proof_read_count() - before;
        eprintln!(
            "commits={n} visits={visits} serialized_commit_time={:?}",
            start.elapsed()
        );
        assert_eq!(visits, 2 * n);
        assert_eq!(*journal.projected.lock(), expected);
        assert_eq!(journal.checkpoint(10)?, 10);
        // Re-anchoring at order 10 cannot move the requested end to 11.
        assert!(
            journal
                .read_log(0, 1, 1, usize::MAX, true)?
                .entries
                .is_empty()
        );
        assert_eq!(
            journal.read_log(0, 11, 4, usize::MAX, true)?.entries.len(),
            1
        );
        append_entries(&journal, n + 1, 2, 2, 64)?;
        log.truncate_after(n)?;
        drop((log, journal));
        let (journal, log) = durable_lane(dir.path(), false)?;
        assert_eq!(log.committed_floor()?, n);
        assert_eq!(log.commit_through(n)?, n);
        assert_eq!(journal.projected_order(), n);
        assert_eq!(&journal.projected.lock()[..], &expected[10..]);
        assert_eq!(collect_archived_cursors(log.archive(), n)?, expected);
        append_entries(&journal, n + 1, 1, 3, 64)?;
        assert_eq!(log.commit_through(n + 1)?, n + 1);
        assert_eq!(journal.checkpoint((n - 9) as usize)?, (n - 9) as usize);
        assert!(
            journal
                .read_log(0, u64::MAX, usize::MAX, usize::MAX, true)?
                .entries
                .is_empty()
        );
    }
    Ok(())
}

#[test]
fn sequential_predecessors_and_replaced_suffix_match_exhaustive_replay() -> Result<()> {
    for n in [20, 40] {
        let dir = tempfile::tempdir()?;
        let (journal, log) = durable_lane(dir.path(), true)?;
        let mut visits = 0;
        let mut elapsed = std::time::Duration::ZERO;
        for order in 1..=n {
            append_entries(&journal, order, 1, 1, 64)?;
            let before = journal.proof_read_count();
            let start = std::time::Instant::now();
            assert_eq!(log.term_at(order)?, Some(AuthorityTerm(1)));
            elapsed += start.elapsed();
            visits += journal.proof_read_count() - before;
        }
        eprintln!("predecessors={n} visits={visits} lookup_time={elapsed:?}");
        assert_eq!(visits, n);
        assert_eq!(log.committed_floor()?, 0);
        drop((log, journal));
        let store = open_store(dir.path(), false)?;
        let journal = RealJournalPort::open(&store, false)?;
        let archive = Arc::new(CatchupLog::open(
            dir.path().join("archive"),
            store.clone(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?);
        let follower = ReplicaApplier::new(
            grp_id(GROUP),
            rep_id(2),
            journal.clone(),
            Arc::new(ReplState::new(store)),
            archive,
        )?;
        let log = follower.replicated_log().clone();
        let wrong = dummy_batch(grp_id(GROUP), 2, n + 1, 2, payload(n + 1));
        assert!(
            matches!(follower.replicate_batch(&wrong)?,ReplicateReply::LogGap{last_durable_order,..} if last_durable_order==n-1)
        );
        drop(follower);
        assert_eq!(log.term_at(n)?, None);
        append_entries(&journal, n, 1, 2, 64)?;
        let verify = |journal: &RealJournalPort, log: &crate::ReplicatedLog| -> Result<()> {
            let entries = journal
                .read_log(0, u64::MAX, usize::MAX, usize::MAX, false)?
                .entries;
            assert_eq!(entries.len() as u64, n);
            assert_eq!(log.term_at(n)?, Some(AuthorityTerm(2)));
            for e in entries {
                assert_eq!(log.term_at(e.order)?, Some(AuthorityTerm(e.term)));
            }
            Ok(())
        };
        verify(&journal, &log)?;
        drop((log, journal));
        let (journal, log) = durable_lane(dir.path(), false)?;
        verify(&journal, &log)?;
    }
    Ok(())
}

// Count materialized payload bytes, copied mutations and frame body bytes admitted for
// checksum verification before any slicing. Each materialized entry validates its payload.
thread_local! {static OVERLAP:std::cell::Cell<(usize,usize,usize)>=const{std::cell::Cell::new((0,0,0))};}
pub(super) fn count_overlap(payload: usize, frame: usize) {
    let (p, m, f) = OVERLAP.get();
    OVERLAP.set((p + payload, m + usize::from(frame == 0), f + frame));
}

#[test]
fn tiny_overlap_stops_inside_large_frame_and_journal_even_after_restart() -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let tiny = |log: &crate::ReplicatedLog| -> Result<_> {
        OVERLAP.set((0, 0, 0));
        let held = log.held_entries(0, 1)?;
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].1.payload.len(), 8);
        Ok(OVERLAP.get())
    };
    // A full shipping page needs a 256 MiB sparse container so the embedded journal
    // lanes hold all 7 MiB of payload on disk alongside the real archive.
    let large = tempfile::tempdir()?;
    let c = Replica::create_sized(large.path(), 3, 256 << 20)?;
    for order in 1..=8 {
        let mut batch = dummy_batch(
            grp_id(GROUP),
            1,
            order,
            u64::from(order > 1),
            Bytes::from(vec![7; if order == 1 { 8 } else { 1 << 20 }]),
        );
        batch.leader_commit = 0;
        c.applier.replicate_batch(&batch)?;
    }
    let large_log = c.applier.replicated_log();
    assert_eq!(tiny(large_log)?, (8, 1, 0));
    large_log.commit_through(8)?;
    let large_cost = tiny(large_log)?;
    let first = dummy_batch(grp_id(GROUP), 1, 1, 0, Bytes::from_static(&[7; 8]));
    let first_size = contracts::replication::codec::encode_batch(&first)?.len();
    assert_eq!(large_cost, (8, 1, first_size));
    eprintln!("tail=7MiB archive={large_cost:?}");
    assert_eq!(large_log.held_entries(0, 7)?.len(), 7);
    let mut baseline = None;
    for tail in [0, 7] {
        let dir = tempfile::tempdir()?;
        let (journal, log) = durable_lane(dir.path(), true)?;
        append_entries(&journal, 1, 1, 1, 8)?;
        if tail > 0 {
            append_entries(&journal, 2, tail, 1, 4096)?;
        }
        let before = journal.proof_read_count();
        assert_eq!(tiny(&log)?, (8, 1, 0));
        assert_eq!(journal.proof_read_count() - before, 1);
        log.commit_through(1 + tail)?;
        let costs = tiny(&log)?;
        eprintln!("tail={tail} archive={costs:?}");
        assert_eq!((costs.0, costs.1), (8, 1));
        assert_eq!(*baseline.get_or_insert(costs), costs);
        drop((log, journal));
        let (_journal, log) = durable_lane(dir.path(), false)?;
        assert_eq!(tiny(&log)?, costs);
        if tail > 0 {
            let path = dir.path().join("archive/seg-00000000000000000001.clog");
            let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
            file.seek(SeekFrom::End(-1))?;
            file.write_all(&[0xff])?;
            assert_eq!(tiny(&log)?, costs);
            assert!(matches!(log.held_entries(0, 8), Err(Error::Corruption(_))));
            file.seek(SeekFrom::Start(crate::catchup::FRAME_HEADER_BYTES as u64))?;
            file.write_all(&[0xff])?;
            assert!(matches!(tiny(&log), Err(Error::Corruption(_))));
        }
    }
    Ok(())
}

#[test]
fn overlap_compares_both_sides_of_archive_journal_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let c = Replica::create(dir.path(), 3)?;
    c.append(1, 1)?;
    c.append_with_commit(2, 1, 1)?;
    let mut both = dummy_batch(grp_id(GROUP), 1, 1, 0, payload(1));
    both.entries
        .extend(dummy_batch(grp_id(GROUP), 1, 2, 1, payload(2)).entries);
    assert!(matches!(
        c.applier.replicate_batch(&both)?,
        ReplicateReply::Accepted {
            durable_order: 2,
            ..
        }
    ));
    for i in 0..2 {
        let mut conflict = both.clone();
        conflict.entries[i].mutation.push(7);
        assert!(matches!(
            c.applier.replicate_batch(&conflict),
            Err(Error::Corruption(_))
        ));
        assert_eq!(c.applier.replicated_log().committed_floor()?, 1);
    }
    Ok(())
}
