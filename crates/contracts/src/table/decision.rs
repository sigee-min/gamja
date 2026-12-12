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
    /// The table namespace is shared by local and gateway coordinators.
    pub fn table(transaction: TransactId) -> Self {
        Self {
            scope: model::ChunkId::from_bytes(b"gamja/table/2pc/v1").0,
            transaction,
        }
    }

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
    pub fn acknowledge(&self, port: &dyn DecisionPort, participant: Participant) -> Result<()> {
        let outcome = self
            .decision
            .ok_or_else(|| Error::outcome_unknown("missing decision"))?;
        let reply = port.decision(&DecisionRequest::Ack {
            reservation: self.reservation.clone(),
            outcome,
            participant,
        })?;
        match reply {
            DecisionReply::Record(r)
                if r.reservation == self.reservation
                    && r.decision == self.decision
                    && r.acknowledged.binary_search(&participant).is_ok() =>
            {
                Ok(())
            }
            _ => Err(Error::outcome_unknown(
                "unconfirmed transaction acknowledgment",
            )),
        }
    }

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
    /// Must succeed before prepare. Identical reservations replay the existing state.
    /// A fresh set of action IDs may advance a fully acknowledged abort by one attempt.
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

#[cfg(feature = "test-support")]
#[derive(Default)]
pub struct TestDecisions(parking_lot::Mutex<Vec<DecisionRecord>>);

#[cfg(feature = "test-support")]
impl DecisionPort for TestDecisions {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        assert!(request.is_valid());
        let mut rows = self.0.lock();
        let id = match request {
            DecisionRequest::Lookup(id) => *id,
            DecisionRequest::Reserve(r)
            | DecisionRequest::Decide { reservation: r, .. }
            | DecisionRequest::Ack { reservation: r, .. } => r.id,
            DecisionRequest::Unresolved { .. } => panic!("unexpected test scan"),
        };
        let row = rows.iter_mut().find(|r| r.reservation.id == id);
        let fresh = |r: &Reservation| DecisionRecord {
            reservation: r.clone(),
            revision: 1,
            decision: None,
            acknowledged: vec![],
        };
        let Some(row) = row else {
            if let DecisionRequest::Reserve(r) = request {
                rows.push(fresh(r));
                return Ok(DecisionReply::Record(fresh(r)));
            }
            return Ok(DecisionReply::Absent);
        };
        match request {
            DecisionRequest::Lookup(_) => (),
            DecisionRequest::Reserve(r) if *r == row.reservation => (),
            DecisionRequest::Reserve(r)
                if row.settled()
                    && row.decision == Some(Outcome::Abort)
                    && row.reservation.attempt + 1 == r.attempt
                    && row.reservation.digest == r.digest =>
            {
                *row = fresh(r)
            }
            DecisionRequest::Decide {
                reservation,
                revision,
                outcome,
                ..
            } if *reservation == row.reservation
                && row.revision == *revision
                && row.decision.is_none() =>
            {
                row.decision = Some(*outcome);
                row.revision += 1;
            }
            DecisionRequest::Ack {
                reservation,
                outcome,
                participant,
            } if *reservation == row.reservation && row.decision == Some(*outcome) => {
                if let Err(i) = row.acknowledged.binary_search(participant) {
                    row.acknowledged.insert(i, *participant);
                    row.revision += 1;
                }
            }
            _ => return Ok(DecisionReply::Rejected),
        }
        Ok(DecisionReply::Record(row.clone()))
    }
}

#[cfg(feature = "test-support")]
impl TestDecisions {
    pub fn reserve(&self, action: TransactId, table: TableId, partition: PartitionId) {
        self.reserve_group(
            action,
            vec![Participant {
                action,
                table,
                partition,
            }],
        );
    }
    pub fn reserve_group(&self, transaction: TransactId, mut participants: Vec<Participant>) {
        participants.sort_unstable();
        let reservation = Reservation {
            id: DecisionId::table(transaction),
            digest: [9; 32],
            attempt: 1,
            participants,
        };
        assert!(matches!(
            self.decision(&DecisionRequest::Reserve(reservation)),
            Ok(DecisionReply::Record(_))
        ));
    }
    pub fn finish(&self, transaction: TransactId, outcome: Outcome) {
        let Ok(DecisionReply::Record(r)) =
            self.decision(&DecisionRequest::Lookup(DecisionId::table(transaction)))
        else {
            panic!("missing test reservation")
        };
        let votes = if outcome == Outcome::Commit {
            r.reservation.participants.clone()
        } else {
            vec![]
        };
        assert!(matches!(
            self.decision(&DecisionRequest::Decide {
                reservation: r.reservation,
                revision: r.revision,
                outcome,
                votes
            }),
            Ok(DecisionReply::Record(_))
        ));
    }
}
