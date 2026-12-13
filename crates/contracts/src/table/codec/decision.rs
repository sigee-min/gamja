//! Decision rows and the internal Table RPC share the bounded Table wire primitives.
use super::{FrameKind, Reader, Writer, decode_framed, encode_framed};
use crate::table::{
    AttributeValue, Item, MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId, decision::*,
    platform_specs::TX_PENDING_ID,
};
use model::{Error, Result};

impl DecisionRecord {
    /// A full replacement removes the sparse LSI entry in the final acknowledgment CAS.
    pub fn decision_item(&self, encoded: Vec<u8>) -> Item {
        let id = self.reservation.id;
        let mut item = Item::from([
            ("bucket".into(), AttributeValue::B(vec![id.bucket()])),
            ("logical_id".into(), AttributeValue::B(id.key())),
            ("evidence".into(), AttributeValue::B(encoded)),
        ]);
        if !self.settled() {
            item.insert(TX_PENDING_ID.into(), AttributeValue::B(id.key()));
        }
        item
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        encode_framed(FrameKind::Decision, |w| w.write_record(self))
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        decode_framed(raw, FrameKind::Decision, |r| r.read_record())
    }
}

/// A validated row and the exact preimage needed for conditional updates.
/// The reservation is immutable for the lifetime of an attempt.
pub struct DecisionEvidence {
    record: DecisionRecord,
    raw: Vec<u8>,
    state_offset: usize,
}

impl DecisionEvidence {
    /// Validate the base key before using evidence for recovery or index backfill.
    pub fn from_item(mut item: Item) -> Result<Self> {
        let Some(AttributeValue::B(raw)) = item.remove("evidence") else {
            return Err(Error::corruption("missing decision evidence"));
        };
        let evidence = Self::decode(raw)?;
        let id = evidence.record().reservation.id;
        if !matches!(item.get("logical_id"), Some(AttributeValue::B(key))
        if key.strip_prefix(id.scope.as_slice()) == Some(id.transaction.0.as_slice()))
            || !matches!(item.get("bucket"), Some(AttributeValue::B(bucket)) if bucket.as_slice() == [id.bucket()])
        {
            return Err(Error::corruption("misaddressed decision"));
        }
        Ok(evidence)
    }

    pub fn decode(raw: Vec<u8>) -> Result<Self> {
        let (record, state_offset) = decode_framed(&raw, FrameKind::Decision, |r| {
            let reservation = r.read_reservation()?;
            let offset = raw.len() - r.buf.len();
            Ok((r.read_state(reservation)?, offset))
        })?;
        Ok(Self {
            record,
            raw,
            state_offset,
        })
    }

    pub fn record(&self) -> &DecisionRecord {
        &self.record
    }

    pub fn into_parts(self) -> (DecisionRecord, Vec<u8>) {
        (self.record, self.raw)
    }

    /// Only encode the changed state header and the newly inserted participant.
    /// Previously acknowledged participants retain their canonical wire order.
    pub fn acknowledge(
        &mut self,
        participant: Participant,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>> {
        if !self.record.record_ack(participant, now_ms)? {
            return Ok(None);
        }
        let index = self
            .record
            .acknowledged
            .binary_search(&participant)
            .map_err(|_| Error::corruption("missing staged acknowledgment"))?;
        let mut out = Vec::with_capacity(self.raw.len() + PARTICIPANT_BYTES);
        out.extend_from_slice(&self.raw[..self.state_offset]);
        let mut w = Writer {
            buf: &mut out,
            max_item_bytes: super::MAX_ITEM_BYTES,
        };
        w.write_state_header(&self.record)?;
        w.len_u32(self.record.acknowledged.len(), "acknowledgments")?;
        let start = w.buf.len();
        let at = start + index * PARTICIPANT_BYTES;
        w.buf.extend_from_slice(&self.raw[start..at]);
        w.write_participant(&participant)?;
        w.buf.extend_from_slice(&self.raw[at..]);
        Ok(Some(std::mem::replace(&mut self.raw, out)))
    }
}

const PARTICIPANT_BYTES: usize = 8 + 8 + 16;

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
        self.write_id(&r.id)?;
        self.buf.extend_from_slice(&r.digest);
        // Zero was never a valid attempt. An older decoder rejects the
        // extension instead of silently dropping the bound.
        if let Some(before) = r.commit_before_ms {
            self.u64(0);
            self.u64(before);
        }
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
    fn write_state_header(&mut self, r: &DecisionRecord) -> Result<()> {
        self.u64(r.deadline_ms);
        self.u64(r.revision);
        self.opt(r.decision.as_ref(), Self::write_outcome)
    }
    fn write_record(&mut self, r: &DecisionRecord) -> Result<()> {
        self.write_reservation(&r.reservation)?;
        self.write_state_header(r)?;
        self.vec(&r.acknowledged, Self::write_participant)
    }
    pub(super) fn write_decision_request(&mut self, request: &DecisionRequest) -> Result<()> {
        if !request.is_valid() {
            return Err(Error::InvalidArgument("invalid decision request".into()));
        }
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
        // Preflight the whole page before the first record grows the frame.
        match reply {
            DecisionReply::Record(r) | DecisionReply::Expired(r) => r.validate()?,
            DecisionReply::Page { records, next } => {
                if records.len() > MAX_DECISION_PAGE || next.is_some_and(|c| !c.is_valid()) {
                    return Err(Error::InvalidArgument("invalid decision page".into()));
                }
                for r in records {
                    r.validate()?;
                }
            }
            DecisionReply::Absent | DecisionReply::Rejected => {}
        }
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
        let cursor = DecisionCursor {
            bucket: self.u8()?,
            after: self.opt(Self::read_id)?,
        };
        if !cursor.is_valid() {
            return Err(Error::corruption("invalid decision cursor"));
        }
        Ok(cursor)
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
        let id = self.read_id()?;
        let digest = self.take()?;
        let attempt = self.u64()?;
        let (commit_before_ms, attempt) = if attempt == 0 {
            (Some(self.u64()?), self.u64()?)
        } else {
            (None, attempt)
        };
        Ok(Reservation {
            id,
            digest,
            attempt,
            commit_before_ms,
            participants: self.read_participants()?,
            groups: self.vec(MAX_TRANSACT_WRITE_ITEMS, |r| {
                Ok(crate::replication::ReplicaGroupId(r.take()?))
            })?,
        })
    }
    fn read_outcome(&mut self) -> Result<Outcome> {
        Ok(if self.bool()? {
            Outcome::Commit
        } else {
            Outcome::Abort
        })
    }
    fn read_record(&mut self) -> Result<DecisionRecord> {
        let reservation = self.read_reservation()?;
        self.read_state(reservation)
    }
    fn read_state(&mut self, reservation: Reservation) -> Result<DecisionRecord> {
        let r = DecisionRecord {
            reservation,
            deadline_ms: self.u64()?,
            revision: self.u64()?,
            decision: self.opt(Self::read_outcome)?,
            acknowledged: self.read_participants()?,
        };
        r.validate()
            .map_err(|_| Error::corruption("invalid decision state"))?;
        Ok(r)
    }
    pub(super) fn read_decision_request(&mut self) -> Result<DecisionRequest> {
        let request = match self.u8()? {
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
        };
        if !request.is_valid() {
            return Err(Error::corruption("invalid decision request"));
        }
        Ok(request)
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
