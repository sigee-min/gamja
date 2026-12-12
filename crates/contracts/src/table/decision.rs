//! Internal transaction authority. Logical keys never include a route, term or retry attempt.
use super::{MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

pub const MAX_DECISION_PAGE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionId {
    pub scope: [u8; 32],
    pub transaction: TransactId,
}

impl DecisionId {
    pub fn key(self) -> Vec<u8> {
        [self.scope.as_slice(), &self.transaction.0].concat()
    }
    pub fn bucket(self) -> u8 {
        model::ChunkId::from_bytes(&self.key()).0[0]
    }
}

/// Stable prepared action identity, independent of agent and replica placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Participant {
    pub table: TableId,
    pub partition: PartitionId,
    pub action: TransactId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub id: DecisionId,
    pub digest: [u8; 32],
    pub attempt: u64,
    /// Strictly increasing. Duplicate or noncanonical identities are invalid.
    pub participants: Vec<Participant>,
}

impl Reservation {
    pub fn validate(&self) -> Result<()> {
        self.id.transaction.validate()?;
        if !(1..=MAX_TRANSACT_WRITE_ITEMS).contains(&self.participants.len())
            || !self.participants.windows(2).all(|p| p[0] < p[1])
        {
            return Err(Error::InvalidArgument(
                "invalid decision participants".into(),
            ));
        }
        for p in &self.participants {
            p.table.validate()?;
            p.partition.validate()?;
            p.action.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Commit,
    Abort,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub reservation: Reservation,
    pub revision: u64,
    pub decision: Option<Outcome>,
    pub acknowledged: Vec<Participant>,
}

impl DecisionRecord {
    pub fn settled(&self) -> bool {
        self.decision.is_some() && self.acknowledged == self.reservation.participants
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionCursor {
    pub bucket: u8,
    pub after: Option<DecisionId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionRequest {
    /// Must succeed before prepare. Replays return the existing state, even after settlement.
    Reserve(Reservation),
    Lookup(DecisionId),
    /// Commit requires exactly the canonical participant votes. Abort carries none.
    Decide {
        reservation: Reservation,
        revision: u64,
        outcome: Outcome,
        votes: Vec<Participant>,
    },
    Ack {
        reservation: Reservation,
        outcome: Outcome,
        participant: Participant,
    },
    /// Follow next even for empty pages. The limit bounds evaluated rows.
    Unresolved {
        cursor: DecisionCursor,
        limit: usize,
    },
}

impl DecisionRequest {
    /// Reject malformed requests identically before sending and at the authority.
    pub fn is_valid(&self) -> bool {
        use DecisionRequest::*;
        match self {
            Lookup(id) => id.transaction.validate().is_ok(),
            Unresolved { cursor, limit } => {
                (1..=MAX_DECISION_PAGE).contains(limit)
                    && cursor.after.is_none_or(|id| {
                        id.bucket() == cursor.bucket && id.transaction.validate().is_ok()
                    })
            }
            Reserve(r) => r.validate().is_ok(),
            Decide {
                reservation: r,
                outcome,
                votes,
                ..
            } => {
                r.validate().is_ok()
                    && match outcome {
                        Outcome::Commit => votes == &r.participants,
                        Outcome::Abort => votes.is_empty(),
                    }
            }
            Ack {
                reservation: r,
                participant,
                ..
            } => r.validate().is_ok() && r.participants.binary_search(participant).is_ok(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionReply {
    Record(DecisionRecord),
    Absent,
    /// Definite identity, vote, outcome or revision mismatch.
    Rejected,
    Page {
        records: Vec<DecisionRecord>,
        next: Option<DecisionCursor>,
    },
}

/// An ambiguous result must retain all participant fences until an authoritative lookup.
pub trait DecisionPort: Send + Sync {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply>;
}
