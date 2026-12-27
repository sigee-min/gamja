//! Raft-equivalent Tier 1 replica-group election.
//!
//! This module is the single authority for RPO=0 leader election of a replica group at a target
//! authority term:
//!
//! 1. **Probe** every quorum peer with `ReadFence(term)`. The fence moves peers to `term` (fencing
//!    the failed Primary's stale-term writes) and reports each peer's last log cursor, but it never
//!    grants leadership.
//! 2. **Rank** the eligible candidates by Raft's up-to-date rule — last log entry term, then last
//!    order — with the replica id as a deterministic tiebreak ([`election_rank`]). A longer
//!    stale-term uncommitted tail therefore never outranks the committed newer-term log.
//! 3. **Vote**: only the top-ranked replica stands. It records its own vote for `term` and asks
//!    every peer for theirs (`RequestVote`). Each replica grants at most one candidate per term,
//!    durably, and only a candidate whose log is at least as up-to-date as its own, so at most one
//!    candidate can gather a quorum per term even when replicas see different probe sets.
//! 4. **Commit**: the winner claims the term ([`ReplicaApplier::promote_to_term`]) and establishes a
//!    verified coordinator ([`ReplicaApplier::assume_leadership`]). Non-winners catch up from the
//!    winner via `FetchLog` and stay followers at `term`.
//!
//! Peer membership ([`QuorumConfig::validate_membership`]) and the local identity are validated
//! before any RPC is issued; such argument errors leave durable term and vote state untouched.
//! On every other failure path the local replica has durably adopted at least `term` before the error
//! is returned, so the caller only needs to demote its role to the replica's current term.

use crate::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, LogCursor, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaId,
    quorum_size,
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

/// Deterministic total order of election candidates: Raft up-to-date log cursor first
/// (`(last_term, last_order)`), replica id second.
pub fn election_rank(log: LogCursor, replica: ReplicaId) -> (LogCursor, ReplicaId) {
    (log, replica)
}

/// Canonical Raft §5.4.1 log-up-to-date predicate: returns `true` iff `candidate` is at least
/// as up-to-date as `local` (`(candidate.term, candidate.order) >= (local.term, local.order)`).
#[inline]
pub fn is_log_up_to_date(candidate: LogCursor, local: LogCursor) -> bool {
    candidate >= local
}

/// Pure Raft §5.2 / §5.4.1 single-term vote evaluation result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteDecision {
    /// Resulting authoritative term (`max(current_term, request.term)`).
    pub term: AuthorityTerm,
    /// Resulting durable `voted_for` state to persist when `persist_required` is `true`.
    pub voted_for: Option<ReplicaId>,
    /// Whether this replica grants its vote to `request.candidate`.
    pub granted: bool,
    /// Whether `request.term > current_term` (caller must step down from Leader/Candidate).
    pub stepped_down: bool,
    /// Whether durable term/vote state changed and must be persisted before replying.
    pub persist_required: bool,
}

/// Single canonical Raft vote-evaluation predicate shared across data-plane `ReplicaApplier`
/// and `gamja-controller` `ConsensusEngine`.
pub fn evaluate_vote_request(
    current_term: AuthorityTerm,
    voted_for: Option<ReplicaId>,
    local_log: LogCursor,
    request: &VoteRequest,
) -> VoteDecision {
    if request.term < current_term {
        return VoteDecision {
            term: current_term,
            voted_for,
            granted: false,
            stepped_down: false,
            persist_required: false,
        };
    }
    let stepped_down = request.term > current_term;
    let effective_term = if stepped_down {
        request.term
    } else {
        current_term
    };
    let effective_voted_for = if stepped_down { None } else { voted_for };
    let candidate_log = LogCursor::new(request.last_term, request.last_order);
    let can_vote = effective_voted_for.is_none_or(|voted| voted == request.candidate);
    let granted = can_vote && is_log_up_to_date(candidate_log, local_log);
    let next_voted_for = if granted {
        Some(request.candidate)
    } else {
        effective_voted_for
    };
    let persist_required = stepped_down || (granted && effective_voted_for.is_none());
    VoteDecision {
        term: effective_term,
        voted_for: next_voted_for,
        granted,
        stepped_down,
        persist_required,
    }
}

/// Incremental Raft vote-tally transition after recording one peer's [`VoteReply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteTallyOutcome {
    Pending { votes_granted: usize },
    Won { votes_granted: usize },
    Superseded { higher_term: AuthorityTerm },
}

/// Single canonical Raft vote tally & term-supersession state machine (starts with `1` self-vote).
#[derive(Clone, Copy, Debug)]
pub struct VoteTally {
    term: AuthorityTerm,
    quorum: usize,
    votes_granted: usize,
    highest_seen_term: AuthorityTerm,
}

impl VoteTally {
    /// Start an election tally at `term` across `total_replicas` (including the candidate's self-vote).
    pub fn new(term: AuthorityTerm, total_replicas: usize) -> Self {
        Self {
            term,
            quorum: quorum_size(total_replicas),
            votes_granted: 1,
            highest_seen_term: term,
        }
    }

    /// Record one peer's [`VoteReply`] and return whether the candidate is still pending, won quorum,
    /// or was superseded by a strictly higher term.
    pub fn record_reply(&mut self, reply: VoteReply) -> VoteTallyOutcome {
        if reply.term > self.term {
            if reply.term > self.highest_seen_term {
                self.highest_seen_term = reply.term;
            }
            return VoteTallyOutcome::Superseded {
                higher_term: self.highest_seen_term,
            };
        }
        if reply.granted {
            self.votes_granted = self.votes_granted.saturating_add(1);
        }
        if self.highest_seen_term > self.term {
            VoteTallyOutcome::Superseded {
                higher_term: self.highest_seen_term,
            }
        } else if self.votes_granted >= self.quorum {
            VoteTallyOutcome::Won {
                votes_granted: self.votes_granted,
            }
        } else {
            VoteTallyOutcome::Pending {
                votes_granted: self.votes_granted,
            }
        }
    }

    pub fn quorum(&self) -> usize {
        self.quorum
    }

    pub fn votes_granted(&self) -> usize {
        self.votes_granted
    }

    pub fn higher_term(&self) -> Option<AuthorityTerm> {
        (self.highest_seen_term > self.term).then_some(self.highest_seen_term)
    }

    pub fn won(&self) -> bool {
        self.highest_seen_term <= self.term && self.votes_granted >= self.quorum
    }
}

/// Sample a randomized Raft election timeout in `[min_ms, max_ms)` using OS CSPRNG entropy.
pub fn random_election_timeout(min_ms: u64, max_ms: u64) -> Duration {
    election_timeout(min_ms, max_ms, || {
        let mut bytes = [0u8; 8];
        let _ = getrandom::fill(&mut bytes);
        u64::from_le_bytes(bytes)
    })
}

pub(crate) fn election_timeout(min_ms: u64, max_ms: u64, draw: impl FnOnce() -> u64) -> Duration {
    if max_ms <= min_ms {
        return Duration::from_millis(min_ms);
    }
    let span = max_ms - min_ms;
    let offset = draw() % span;
    Duration::from_millis(min_ms + offset)
}

/// Result of [`run_election`] for the local replica.
pub enum ElectionOutcome {
    /// The local replica won `term` with a quorum of votes and leads behind a verified,
    /// attached [`QuorumCoordinator`].
    Leader {
        coordinator: Arc<QuorumCoordinator>,
        durable_order: u64,
        /// Replicas (including the local one) that granted their vote.
        votes_granted: usize,
    },
    /// Another replica ranks highest; the local replica caught up from it and follows at `term`.
    Follower {
        winner: ReplicaId,
        winner_node: String,
        durable_order: u64,
        /// Replicas (including the local one) that confirmed the probe.
        quorum_confirmed: usize,
    },
}

struct ProbedPeer {
    peer: QuorumPeer,
    log: LogCursor,
}

enum Probe {
    Confirmed(LogCursor),
    HigherTerm(AuthorityTerm),
    NoAnswer,
}

/// Run one election for `config.term` among the local `applier` and its quorum `peers`.
///
/// Replicas in `ineligible` are probed and asked to vote but never stand as candidates.
pub fn run_election(
    applier: &ReplicaApplier,
    config: QuorumConfig,
    peers: Vec<QuorumPeer>,
    ineligible: &BTreeSet<ReplicaId>,
) -> Result<ElectionOutcome> {
    // Every peer entry is counted as an independent probe/vote, so membership is validated before
    // any RPC or durable term/vote change: a repeated, local, or misbound peer never counts.
    config.validate_membership(&peers)?;
    if config.group != applier.group() || config.replica != applier.replica_id() {
        return Err(Error::InvalidArgument(
            "election config does not match the local replica".into(),
        ));
    }
    let term = config.term;
    let local = applier.last_log();

    let probed = match probe_peers(&config, &peers)? {
        Ok(probed) => probed,
        Err(higher) => return Err(superseded(applier, higher)),
    };

    let total_replicas = 1 + peers.len();
    let needed = quorum_size(total_replicas);
    let quorum_confirmed = 1 + probed.len();
    if quorum_confirmed < needed {
        applier.observe_term(term)?;
        return Err(Error::Conflict(
            format!(
                "election for term {term} failed closed without quorum ({quorum_confirmed} < {needed})"
            )
            .into(),
        ));
    }

    let leadable = !ineligible.contains(&config.replica) && applier.require_leadable().is_ok();
    let local_candidate = leadable.then_some((local, None));
    let winner = local_candidate
        .into_iter()
        .chain(
            probed
                .iter()
                .filter(|p| !ineligible.contains(&p.peer.replica))
                .map(|p| (p.log, Some(&p.peer))),
        )
        .max_by_key(|(log, peer)| election_rank(*log, peer.map_or(config.replica, |p| p.replica)));
    let Some((winner_log, winner_peer)) = winner else {
        applier.observe_term(term)?;
        return Err(Error::Conflict(
            format!("no eligible candidate available for term {term}").into(),
        ));
    };

    match winner_peer {
        Some(winner) => follow_winner(applier, term, winner, winner_log, quorum_confirmed),
        None => stand_for_election(applier, config, peers),
    }
}

fn follow_winner(
    applier: &ReplicaApplier,
    term: AuthorityTerm,
    winner: &QuorumPeer,
    winner_log: LogCursor,
    quorum_confirmed: usize,
) -> Result<ElectionOutcome> {
    let caught_up = if winner_log > applier.last_log() {
        applier.catch_up_from(winner.client.as_ref()).map(|_| ())
    } else {
        Ok(())
    };
    applier.observe_term(term)?;
    caught_up?;
    Ok(ElectionOutcome::Follower {
        winner: winner.replica,
        winner_node: winner.node.clone(),
        durable_order: applier.last_log().order,
        quorum_confirmed,
    })
}

fn stand_for_election(
    applier: &ReplicaApplier,
    config: QuorumConfig,
    peers: Vec<QuorumPeer>,
) -> Result<ElectionOutcome> {
    let term = config.term;
    let local = applier.last_log();
    let request = VoteRequest {
        group: config.group,
        term,
        candidate: config.replica,
        last_order: local.order,
        last_term: local.term,
    };
    request.validate()?;

    let own = applier.request_vote(request)?;
    if !own.granted {
        applier.observe_term(term)?;
        return Err(Error::Conflict(
            format!("term {term} was already granted to another candidate").into(),
        ));
    }

    let replies = model::exec::global_fanout_pool().map(
        peers.iter().map(|p| p.client.clone()).collect(),
        move |client| client.request_vote(request),
    )?;
    let mut tally = VoteTally::new(term, 1 + peers.len());
    for reply in replies.into_iter().flatten() {
        let _ = tally.record_reply(reply);
    }
    if let Some(higher) = tally.higher_term() {
        return Err(superseded(applier, higher));
    }
    let votes_granted = tally.votes_granted();
    let needed = tally.quorum();
    if !tally.won() {
        return Err(Error::Conflict(
            format!("election for term {term} lost: {votes_granted} of {needed} votes granted")
                .into(),
        ));
    }

    let durable_order = applier.promote_to_term(term, local.order)?;
    let coordinator = applier.assume_leadership(config, peers)?;
    Ok(ElectionOutcome::Leader {
        coordinator,
        durable_order,
        votes_granted,
    })
}

/// Probe every peer with `ReadFence(config.term)`. Returns `Err(higher)` (inner) when any peer
/// already holds a strictly higher term.
fn probe_peers(
    config: &QuorumConfig,
    peers: &[QuorumPeer],
) -> Result<std::result::Result<Vec<ProbedPeer>, AuthorityTerm>> {
    let request = ReadFenceRequest::probe(config.group, config.term, config.replica);
    request.validate()?;
    let probes = model::exec::global_fanout_pool().map(peers.to_vec(), move |peer| {
        let probe = match peer.client.read_fence(request) {
            Ok(ReadFenceReply::Confirmed {
                durable_order,
                durable_term,
                ..
            }) => Probe::Confirmed(LogCursor::new(durable_term, durable_order)),
            Ok(ReadFenceReply::StaleTerm { current_term }) => Probe::HigherTerm(current_term),
            Err(_) => Probe::NoAnswer,
        };
        (peer, probe)
    })?;

    let mut higher: Option<AuthorityTerm> = None;
    let mut probed = Vec::with_capacity(probes.len());
    for (peer, probe) in probes {
        match probe {
            Probe::Confirmed(log) => probed.push(ProbedPeer { peer, log }),
            Probe::HigherTerm(current) if current > config.term => {
                higher = Some(higher.map_or(current, |h| h.max(current)));
            }
            Probe::HigherTerm(_) | Probe::NoAnswer => {}
        }
    }
    Ok(higher.map_or(Ok(probed), Err))
}

fn superseded(applier: &ReplicaApplier, higher: AuthorityTerm) -> Error {
    if let Err(error) = applier.observe_term(higher) {
        return error;
    }
    Error::Conflict(format!("election superseded by strictly higher term {higher}").into())
}
