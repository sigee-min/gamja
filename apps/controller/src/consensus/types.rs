use crate::{
    config::ControllerConfig,
    store::{ApplyOutcome, ControllerCommand},
};
use contracts::{controller::LeaderRedirect, replication::ReplicaId};
use model::Error;
use std::{
    collections::VecDeque,
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

// Sync reply channel for blocking ConsensusEngine::propose group-commit waiters.
#[allow(clippy::disallowed_types)]
pub(super) type ProposalWaiterTx =
    mpsc::SyncSender<std::result::Result<ApplyOutcome, ProposeError>>;

pub(super) struct PendingProposal {
    pub(super) command: ControllerCommand,
    pub(super) tx: ProposalWaiterTx,
}

pub(super) const GROUP_COMMIT_CONCURRENCY_HOT_WINDOW: Duration = Duration::from_millis(2);

#[derive(Default)]
pub(super) struct ProposeQueue {
    pub(super) pending: VecDeque<PendingProposal>,
    pub(super) flushing: bool,
    pub(super) last_multi_batch_at: Option<Instant>,
}

impl ProposeQueue {
    /// Linger briefly for additional coalescing only when a single proposal is pending AND
    /// recent concurrency was observed (another caller arrived during the previous flush or a
    /// multi-command batch ran within [`GROUP_COMMIT_CONCURRENCY_HOT_WINDOW`]).
    pub(super) fn should_linger(&self, now: Instant, arrived_during_prev_flush: bool) -> bool {
        if self.pending.len() != 1 {
            return false;
        }
        if arrived_during_prev_flush {
            return true;
        }
        self.last_multi_batch_at.is_some_and(|at| {
            now.saturating_duration_since(at) <= GROUP_COMMIT_CONCURRENCY_HOT_WINDOW
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsensusRole {
    Follower,
    Candidate,
    Leader,
}

pub(super) struct ConsensusState {
    pub(super) role: ConsensusRole,
    pub(super) current_term: u64,
    pub(super) leader_id: Option<ReplicaId>,
    pub(super) leader_addr: Option<Arc<str>>,
    pub(super) election_deadline: Instant,
    pub(super) last_quorum_ack_ms: u64,
    pub(super) last_leader_contact_ms: u64,
    pub(super) ca_initialized: bool,
    pub(super) barrier_committed_term: Option<u64>,
}

/// Error returned when a proposal cannot execute locally on this controller node.
#[derive(Debug)]
pub enum ProposeError {
    /// This node is not the leader; caller should follow `LeaderRedirect` (`421`) or fail closed (`503`).
    NotLeader(LeaderRedirect),
    /// Quorum is unavailable (`< q` replicas reachable) -> fail closed (`503`).
    NoQuorum(String),
    /// Domain or storage error.
    Other(Error),
}

impl ProposeError {
    /// Copy this error for fan-out to every group-commit waiter (single clone authority).
    pub(crate) fn duplicate(&self) -> Self {
        match self {
            Self::NotLeader(redirect) => Self::NotLeader(redirect.clone()),
            Self::NoQuorum(message) => Self::NoQuorum(message.clone()),
            Self::Other(err) => Self::Other(err.duplicate()),
        }
    }

    /// Reclassify a failure that happened after the proposal was appended to
    /// the leader log and sent to peers.
    ///
    /// Peers may already hold (and a later leader may commit) the entry, so
    /// neither a redirect nor a quorum refusal may be presented as a clean
    /// pre-append rejection that a client could safely replay. Every such
    /// failure becomes [`Error::OutcomeUnknown`]; an existing
    /// `OutcomeUnknown` is kept as is.
    pub(crate) fn after_local_append(self) -> Self {
        self.into_outcome_unknown("proposal appended locally but not committed")
    }

    /// Reclassify a failure to record an external, non-idempotent side effect
    /// (an agent admin RPC, a webhook delivery) that already ran.
    ///
    /// The effect stays applied whatever the proposal did, so a redirect or a
    /// quorum refusal for the record must not reach a client as a clean
    /// rejection it would replay against the next leader: every such failure
    /// becomes [`Error::OutcomeUnknown`].
    pub(crate) fn after_external_effect(self) -> Self {
        self.into_outcome_unknown("external side effect applied but its record was not committed")
    }

    /// The single "possibly applied" reclassification behind
    /// [`Self::after_local_append`] and [`Self::after_external_effect`]; an
    /// existing [`Error::OutcomeUnknown`] keeps its text.
    fn into_outcome_unknown(self, context: &str) -> Self {
        let detail = match self {
            Self::Other(Error::OutcomeUnknown(_)) => return self,
            Self::NotLeader(redirect) => redirect.message,
            Self::NoQuorum(message) => message,
            Self::Other(err) => err.to_string(),
        };
        Self::Other(Error::outcome_unknown(format!("{context}: {detail}")))
    }
}

impl From<Error> for ProposeError {
    fn from(err: Error) -> Self {
        Self::Other(err)
    }
}

/// Single authority collapsing a proposal failure into the domain error.
///
/// Leader-redirect and quorum failures keep their diagnostic text and stay
/// `ResourceExhausted`; callers needing the `421` redirect use
/// `api::response::propose_error_response` instead.
impl From<ProposeError> for Error {
    fn from(err: ProposeError) -> Self {
        match err {
            ProposeError::NotLeader(redirect) => Self::ResourceExhausted(redirect.message.into()),
            ProposeError::NoQuorum(message) => Self::ResourceExhausted(message.into()),
            ProposeError::Other(err) => err,
        }
    }
}

pub(super) struct ControllerTlsMaterial {
    pub(super) ca_pem: Vec<u8>,
    pub(super) cert_pem: Vec<u8>,
    pub(super) key_pem: Zeroizing<Vec<u8>>,
}

pub(super) fn random_election_timeout(config: &ControllerConfig) -> Duration {
    replication::random_election_timeout(
        config.election_timeout_min_ms,
        config.election_timeout_max_ms,
    )
}
