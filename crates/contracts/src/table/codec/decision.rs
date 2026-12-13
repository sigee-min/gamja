//! Decision rows and the internal Table RPC share the bounded Table wire primitives.
use super::{FrameKind, Reader, Writer, decode_framed, encode_framed};
use crate::table::{MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId, decision::*};
use model::{Error, Result};

impl DecisionRecord {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| w.write_record(self))
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        decode_framed(raw, FrameKind::Decision, |r| r.read_record())
    }
}

impl Writer<'_> {
    pub(super) fn write_id(&mut self, id: &DecisionId) -> Result<()> {
        id.encode_into(self.buf);
        Ok(())
    }
    fn write_cursor(&mut self, cursor: &DecisionCursor) -> Result<()> {
        self.u8(cursor.bucket);
        self.opt(cursor.after.as_ref(), Self::write_id)
    }
    fn write_participant(&mut self, p: &Participant) -> Result<()> {
        self.u64(p.table.0);
        self.u64(p.partition.0);
        self.buf.extend_from_slice(&p.action.0);
        Ok(())
    }
    fn write_reservation(&mut self, r: &Reservation) -> Result<()> {
        r.validate()?;
        self.write_id(&r.id)?;
        self.buf.extend_from_slice(&r.digest);
        self.u64(r.attempt);
        self.vec(&r.participants, Self::write_participant)?;
        self.vec(&r.groups, |w, g| {
            w.buf.extend_from_slice(&g.0);
            Ok(())
        })
    }
    fn write_outcome(&mut self, o: &Outcome) -> Result<()> {
        self.bool(*o == Outcome::Commit);
        Ok(())
    }
    fn write_record(&mut self, r: &DecisionRecord) -> Result<()> {
        self.write_reservation(&r.reservation)?;
        self.u64(r.deadline_ms);
        self.u64(r.revision);
        self.opt(r.decision.as_ref(), Self::write_outcome)?;
        self.vec(&r.acknowledged, Self::write_participant)
    }
    pub(super) fn write_decision_request(&mut self, request: &DecisionRequest) -> Result<()> {
        match request {
            DecisionRequest::Reserve(r) => {
                self.u8(0);
                self.write_reservation(r)
            }
            DecisionRequest::Lookup(id) => {
                self.u8(1);
                self.write_id(id)
            }
            DecisionRequest::Decide {
                reservation,
                revision,
                outcome,
                votes,
            } => {
                self.u8(2);
                self.write_reservation(reservation)?;
                self.u64(*revision);
                self.write_outcome(outcome)?;
                self.vec(votes, Self::write_participant)
            }
            DecisionRequest::Ack {
                reservation,
                outcome,
                participant,
            } => {
                self.u8(3);
                self.write_reservation(reservation)?;
                self.write_outcome(outcome)?;
                self.write_participant(participant)
            }
            DecisionRequest::Unresolved { cursor, limit } => {
                self.u8(4);
                self.write_cursor(cursor)?;
                self.len_u32(*limit, "decision page")
            }
        }
    }
    pub(super) fn write_decision_reply(&mut self, reply: &DecisionReply) -> Result<()> {
        match reply {
            DecisionReply::Expired(r) => {
                self.u8(4);
                self.write_record(r)?;
            }
            DecisionReply::Absent => self.u8(0),
            DecisionReply::Rejected => self.u8(1),
            DecisionReply::Record(r) => {
                self.u8(2);
                self.write_record(r)?;
            }
            DecisionReply::Page { records, next } => {
                self.u8(3);
                self.vec(records, Self::write_record)?;
                self.opt(next.as_ref(), Self::write_cursor)?;
            }
        }
        Ok(())
    }
}

impl Reader<'_> {
    pub(super) fn read_id(&mut self) -> Result<DecisionId> {
        let bytes = self.take::<{ DecisionId::ENCODED_LEN }>()?;
        DecisionId::decode_from(&mut model::binary::ByteCursor::new(&bytes))
    }
    fn read_cursor(&mut self) -> Result<DecisionCursor> {
        Ok(DecisionCursor {
            bucket: self.u8()?,
            after: self.opt(Self::read_id)?,
        })
    }
    fn read_participant(&mut self) -> Result<Participant> {
        Ok(Participant {
            table: TableId(self.u64()?),
            partition: PartitionId(self.u64()?),
            action: TransactId(self.take()?),
        })
    }
    fn read_participants(&mut self) -> Result<Vec<Participant>> {
        self.vec(MAX_TRANSACT_WRITE_ITEMS, Self::read_participant)
    }
    fn read_reservation(&mut self) -> Result<Reservation> {
        let r = Reservation {
            id: self.read_id()?,
            digest: self.take()?,
            attempt: self.u64()?,
            participants: self.read_participants()?,
            groups: self.vec(MAX_TRANSACT_WRITE_ITEMS, |r| {
                Ok(crate::replication::ReplicaGroupId(r.take()?))
            })?,
        };
        r.validate()
            .map_err(|_| Error::corruption("invalid reservation"))?;
        Ok(r)
    }
    fn read_outcome(&mut self) -> Result<Outcome> {
        Ok(if self.bool()? {
            Outcome::Commit
        } else {
            Outcome::Abort
        })
    }
    fn read_record(&mut self) -> Result<DecisionRecord> {
        let r = DecisionRecord {
            reservation: self.read_reservation()?,
            deadline_ms: self.u64()?,
            revision: self.u64()?,
            decision: self.opt(Self::read_outcome)?,
            acknowledged: self.read_participants()?,
        };
        if r.deadline_ms == 0
            || r.revision != 1 + u64::from(r.decision.is_some()) + r.acknowledged.len() as u64
            || (r.decision.is_none() && !r.acknowledged.is_empty())
            || !r.acknowledged.windows(2).all(|p| p[0] < p[1])
            || r.acknowledged
                .iter()
                .any(|p| r.reservation.participants.binary_search(p).is_err())
        {
            return Err(Error::corruption("invalid decision state"));
        }
        Ok(r)
    }
    pub(super) fn read_decision_request(&mut self) -> Result<DecisionRequest> {
        Ok(match self.u8()? {
            0 => DecisionRequest::Reserve(self.read_reservation()?),
            1 => DecisionRequest::Lookup(self.read_id()?),
            2 => DecisionRequest::Decide {
                reservation: self.read_reservation()?,
                revision: self.u64()?,
                outcome: self.read_outcome()?,
                votes: self.read_participants()?,
            },
            3 => DecisionRequest::Ack {
                reservation: self.read_reservation()?,
                outcome: self.read_outcome()?,
                participant: self.read_participant()?,
            },
            4 => DecisionRequest::Unresolved {
                cursor: self.read_cursor()?,
                limit: self.u32()? as usize,
            },
            _ => return Err(Error::corruption("unknown decision request")),
        })
    }
    pub(super) fn read_decision_reply(&mut self) -> Result<DecisionReply> {
        Ok(match self.u8()? {
            4 => DecisionReply::Expired(self.read_record()?),
            0 => DecisionReply::Absent,
            1 => DecisionReply::Rejected,
            2 => DecisionReply::Record(self.read_record()?),
            3 => DecisionReply::Page {
                records: self.vec(MAX_DECISION_PAGE, Self::read_record)?,
                next: self.opt(Self::read_cursor)?,
            },
            _ => return Err(Error::corruption("unknown decision reply")),
        })
    }
}
