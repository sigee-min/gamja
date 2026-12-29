use crate::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{AuthorityTerm, LogCursor, ReplicaId, quorum_size};
use contracts::replication::{Ballot, BallotReply};
use model::{Error, Result};
use std::{sync::Arc, time::Duration};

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
    let granted = can_vote && candidate_log >= local_log;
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
        if reply.term == self.term && reply.granted {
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
}

/// Which leader this member last heard, and when, or that it confirmed its own
/// leadership with a quorum. Every lane shares one, so the member is judged and
/// not the lane. A vote grant does not move it.
pub struct LeaderPresence {
    lease: u64,
    now: Box<dyn Fn() -> u64 + Send + Sync>,
    heard: parking_lot::Mutex<Option<(AuthorityTerm, ReplicaId, u64)>>,
}

impl LeaderPresence {
    /// `lease` is the shortest election timeout; `now` counts milliseconds.
    pub fn new(lease: Duration, now: impl Fn() -> u64 + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            lease: lease.as_millis() as u64,
            now: Box::new(now),
            heard: Default::default(),
        })
    }

    pub(crate) fn heard(&self, term: AuthorityTerm, leader: ReplicaId) {
        let mut heard = self.heard.lock();
        if heard.is_none_or(|(known, ..)| known <= term) {
            *heard = Some((term, leader, (self.now)()));
        }
    }

    /// The leader of at least `current` that was heard within the lease.
    fn leader(&self, current: AuthorityTerm) -> Option<(AuthorityTerm, ReplicaId)> {
        let (term, leader, at) = (*self.heard.lock())?;
        (term >= current && (self.now)() < at + self.lease).then_some((term, leader))
    }

    pub fn recent(&self, current: AuthorityTerm) -> bool {
        self.leader(current).is_some()
    }

    /// Whether a heard leader stands against this preview. That leader itself,
    /// asking for no newer term, only completes its other lanes.
    pub(crate) fn refuses(&self, current: AuthorityTerm, request: &VoteRequest) -> bool {
        self.leader(current)
            .is_some_and(|(term, id)| id != request.candidate || request.term > term)
    }

    /// Leadership ended here: the own quorum no longer speaks for anyone.
    pub fn forget(&self) {
        *self.heard.lock() = None;
    }
}

/// Follower clock shared by startup, failover and operator-triggered campaigns.
#[derive(Default)]
pub struct ElectionTimer {
    contact: u64,
    deadline: Option<u64>,
    failures: u32,
}

impl ElectionTimer {
    pub fn due(
        &mut self,
        now: u64,
        timeout: Duration,
        contact: u64,
        trigger: bool,
        draw: impl FnOnce(u64, u64) -> Duration,
    ) -> bool {
        let heard = self.contact != contact;
        if heard {
            self.contact = contact;
            self.failures = 0;
        }
        let run =
            !heard && (self.deadline.is_some_and(|d| now >= d) || (trigger && self.failures == 0));
        if heard || run || self.deadline.is_none() {
            let delay = timeout
                .saturating_mul(1 << self.failures.min(2))
                .as_millis() as u64;
            self.deadline =
                Some(now.saturating_add(draw(delay, delay.saturating_mul(2)).as_millis() as u64));
            if run {
                self.failures = self.failures.saturating_add(1);
            }
        }
        run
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

pub(crate) fn campaign_term(
    terms: impl IntoIterator<Item = AuthorityTerm>,
) -> Result<AuthorityTerm> {
    terms.into_iter().max().unwrap_or_default().next()
}

pub(crate) fn campaign(
    applier: &ReplicaApplier,
    config: QuorumConfig,
    peers: Vec<QuorumPeer>,
    initial: Option<&contracts::replication::Configuration>,
) -> Result<Option<Arc<QuorumCoordinator>>> {
    // A campaign out of silence yields to newer contact. A named transfer expects
    // the leader it replaces to keep talking.
    let contact = (!config.transfer).then(|| applier.election_contact());
    let mut local = applier.last_log();
    let voters = applier.electors(&config, &peers)?;
    if initial.is_some_and(|before| before != &voters) {
        return Err(Error::conflict("election membership changed; retry"));
    }
    let term = config.term;
    if applier.current_term()? >= term {
        return Err(Error::conflict("campaign term advanced"));
    }
    let electors: Vec<_> = peers
        .iter()
        .filter(|peer| voters.is_voter(peer.replica))
        .cloned()
        .collect();
    let mut ticket = applier.replicated_log().journal()?.lane().snapshot().ticket;
    for preview in [true, false] {
        // A named transfer can receive a final append during pre-vote.
        // Take each cursor with its own vote, then release before peer RPCs.
        let guard = applier.replicated_log().apply_lock.lock();
        if contact.is_some_and(|at_start| applier.election_contact() != at_start) {
            return Err(Error::conflict("election interrupted by newer contact"));
        }
        let last = applier.last_log();
        if last != local && applier.current_electors()?.as_ref() != Some(&voters) {
            return Err(Error::conflict("election membership changed; retry"));
        }
        local = last;
        let request = VoteRequest {
            group: config.group,
            term,
            candidate: config.replica,
            last_order: local.order,
            last_term: local.term,
        };
        request.validate()?;
        if !matches!(applier.vote_locked(request, &voters, preview, config.transfer)?, BallotReply::Vote(reply) if reply.granted)
        {
            return Err(Error::conflict("candidate lost its local vote"));
        }
        let ballot = if preview {
            Ballot::PreVote(request, voters.clone(), config.transfer)
        } else {
            ticket = applier.replicated_log().journal()?.lane().snapshot().ticket;
            Ballot::Elect(request, voters.clone())
        };
        drop(guard);
        let replies = ballots(&config, &electors, ballot)?;
        let mut granted = std::collections::BTreeSet::from([config.replica]);
        for (id, reply) in replies {
            let BallotReply::Vote(reply) = reply else {
                continue;
            };
            if reply.term > term || (preview && reply.term == term) {
                return Err(superseded(applier, reply.term));
            }
            if reply.granted && (preview || reply.term == term) {
                granted.insert(id);
            }
        }
        if !voters.has_quorum(&granted) {
            return Ok(None);
        }
    }
    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    if let Some(network) = &config.network {
        network.elected(&config, applier.replicated_log());
    }
    applier.lead(config, peers, local, voters, ticket).map(Some)
}

pub(crate) fn ballots(
    config: &QuorumConfig,
    peers: &[QuorumPeer],
    ballot: Ballot,
) -> Result<Vec<(ReplicaId, BallotReply)>> {
    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    if let Some(network) = &config.network {
        let received = Arc::new(parking_lot::Mutex::new(std::collections::BTreeMap::new()));
        let deadline = network.now() + config.rpc_timeout.as_millis() as u64;
        for peer in peers {
            let (id, client, replies) = (peer.replica, peer.client.clone(), received.clone());
            let ballot = ballot.clone();
            network.send(
                config.replica,
                id,
                Arc::new(move |discard| {
                    if let Ok(reply) = client.ballot(ballot.clone())
                        && !discard
                    {
                        replies.lock().insert(id, reply);
                    }
                }),
            );
        }
        network.run_until(deadline);
        return Ok(received
            .lock()
            .iter()
            .map(|(id, reply)| (*id, reply.clone()))
            .collect());
    }
    let _ = config;
    Ok(model::exec::global_fanout_pool()
        .map(
            peers.iter().map(|p| p.client.clone()).collect(),
            move |client| match client.ballot(ballot.clone()) {
                Ok(reply) => Some((client.replica_id(), reply)),
                _ => None,
            },
        )?
        .into_iter()
        .flatten()
        .collect())
}

fn superseded(applier: &ReplicaApplier, higher: AuthorityTerm) -> Error {
    if let Err(error) = applier.observe_term(higher) {
        return error;
    }
    Error::Conflict(format!("election superseded by strictly higher term {higher}").into())
}
