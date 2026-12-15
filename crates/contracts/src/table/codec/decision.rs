//! Decision rows and the internal Table RPC share the bounded Table wire primitives.
use super::{FrameKind, Reader, Writer, decode_framed, encode_framed};
use crate::table::{
    AttributeValue, Item, MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId, decision::*,
    platform_specs::TX_PENDING_ID,
};
use model::{Error, Result};

impl ProjectionClaim {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| w.write_claim(self))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_framed(bytes, FrameKind::Decision, |r| r.read_claim())
    }
}

impl BranchReservation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| w.write_branch(self))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_framed(bytes, FrameKind::Decision, |r| r.read_branch())
    }
}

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
    fn write_authority(&mut self, authority: &DecisionAuthority) -> Result<()> {
        self.buf.extend_from_slice(&authority.group.0);
        self.u64(authority.term.get());
        Ok(())
    }

    fn write_claim(&mut self, record: &ProjectionClaim) -> Result<()> {
        record.validate()?;
        self.u8(3);
        self.str(record.id.as_str())?;
        self.u64(record.revision);
        self.u64(record.incarnation);
        self.buf.extend_from_slice(&record.operation);
        self.buf.extend_from_slice(&record.fingerprint);
        self.write_placement(record.placement, record.phase)?;
        self.opt(record.origin.as_deref(), Self::write_branch)
    }
    fn write_placement(&mut self, placement: BranchPlacement, phase: BranchPhase) -> Result<()> {
        self.write_authority(&placement.participant)?;
        self.u32(placement.shard);
        self.u64(placement.epoch);
        self.u64(placement.revision);
        self.u8(match phase {
            BranchPhase::Inspect => 0,
            BranchPhase::Creating => 1,
            BranchPhase::Live => 2,
            BranchPhase::Deleting => 3,
            BranchPhase::Vacant => 4,
        });
        Ok(())
    }
    fn write_branch(&mut self, record: &BranchReservation) -> Result<()> {
        record.validate()?;
        self.u8(match (record.fork.is_some(), record.retirement.is_some()) {
            (false, false) => 1,
            (true, false) => 2,
            (false, true) => 4,
            (true, true) => 5,
        });
        self.str(&record.branch)?;
        self.u64(record.revision);
        self.u64(record.incarnation);
        self.buf.extend_from_slice(&record.operation);
        self.write_placement(record.placement, record.phase)?;
        if let Some(fork) = &record.fork {
            self.u64(fork.created_ms);
            self.u64(fork.schema);
            self.write_directory(&fork.directory)?;
        }
        if let Some(digest) = &record.retirement {
            self.buf.extend_from_slice(digest);
        }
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
            DecisionRequest::Branch { authority, request } => {
                self.u8(5);
                self.opt(authority.as_ref(), Self::write_authority)?;
                match request.as_ref() {
                    BranchDecision::ProjectionRead(id) => {
                        self.u8(3);
                        self.str(id.as_str())
                    }
                    BranchDecision::ProjectionCas { expected, next } => {
                        self.u8(4);
                        self.opt(expected.as_deref(), Self::write_claim)?;
                        self.write_claim(next)
                    }
                    BranchDecision::Probe {
                        hold,
                        epoch,
                        revision,
                    } => {
                        match hold.as_ref() {
                            InventoryHold::Branch(b) => {
                                self.u8(2);
                                self.write_branch(b)?;
                            }
                            InventoryHold::Projection(p) => {
                                self.u8(5);
                                self.write_claim(p)?;
                            }
                        }
                        self.u64(*epoch);
                        self.u64(*revision);
                        Ok(())
                    }
                    BranchDecision::Read(id) => {
                        self.u8(0);
                        self.str(id)
                    }
                    BranchDecision::CompareExchange { expected, next } => {
                        self.u8(1);
                        self.opt(expected.as_deref(), Self::write_branch)?;
                        self.write_branch(next)
                    }
                }
            }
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
            DecisionReply::BranchInventory { .. }
            | DecisionReply::Absent
            | DecisionReply::Rejected
            | DecisionReply::Projection(_)
            | DecisionReply::Branch(_) => {}
        }
        match reply {
            DecisionReply::Expired(r) => {
                self.u8(4);
                self.write_record(r)?;
            }
            DecisionReply::BranchInventory {
                authority,
                epoch,
                revision,
                evidence,
                location,
            } => {
                self.u8(6);
                self.write_authority(authority)?;
                self.u64(*epoch);
                self.u64(*revision);
                self.buf.extend_from_slice(evidence);
                self.opt(location.as_ref(), |w, s| {
                    w.u32(*s);
                    Ok(())
                })?;
            }
            DecisionReply::Projection(row) => {
                self.u8(7);
                self.opt(row.as_deref(), Self::write_claim)?;
            }
            DecisionReply::Branch(row) => {
                self.u8(5);
                self.opt(row.as_ref(), Self::write_branch)?;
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
    fn read_authority(&mut self) -> Result<DecisionAuthority> {
        Ok(DecisionAuthority {
            group: crate::replication::ReplicaGroupId(self.take()?),
            term: crate::replication::AuthorityTerm(self.u64()?),
        })
    }

    fn read_placement(&mut self) -> Result<BranchPlacement> {
        Ok(BranchPlacement {
            participant: self.read_authority()?,
            shard: self.u32()?,
            epoch: self.u64()?,
            revision: self.u64()?,
        })
    }
    fn read_phase(&mut self) -> Result<BranchPhase> {
        Ok(match self.u8()? {
            0 => BranchPhase::Inspect,
            1 => BranchPhase::Creating,
            2 => BranchPhase::Live,
            3 => BranchPhase::Deleting,
            4 => BranchPhase::Vacant,
            _ => return Err(Error::corruption("invalid branch reservation phase")),
        })
    }
    fn read_projection_id(&mut self) -> Result<crate::projection_id::ProjectionId> {
        crate::projection_id::ProjectionId::parse(
            self.str(crate::projection_id::MAX_PROJECTION_ID_BYTES)?,
        )
    }
    fn read_claim(&mut self) -> Result<ProjectionClaim> {
        if self.u8()? != 3 {
            return Err(Error::corruption("invalid projection claim version"));
        }
        let row = ProjectionClaim {
            id: self.read_projection_id()?,
            revision: self.u64()?,
            incarnation: self.u64()?,
            operation: self.take()?,
            fingerprint: self.take()?,
            placement: self.read_placement()?,
            phase: self.read_phase()?,
            origin: self.opt(Self::read_branch)?.map(Box::new),
        };
        row.validate()?;
        Ok(row)
    }
    fn read_branch(&mut self) -> Result<BranchReservation> {
        let version = self.u8()?;
        if !matches!(version, 1 | 2 | 4 | 5) {
            return Err(Error::corruption("invalid branch reservation version"));
        }
        let record = BranchReservation {
            branch: self.str(crate::validation::MAX_BRANCH_ID_BYTES)?,
            revision: self.u64()?,
            incarnation: self.u64()?,
            operation: self.take()?,
            placement: self.read_placement()?,
            phase: self.read_phase()?,
            fork: if matches!(version, 2 | 5) {
                Some(Box::new(TableForkBinding {
                    created_ms: self.u64()?,
                    schema: self.u64()?,
                    directory: self.read_directory()?,
                }))
            } else {
                None
            },
            retirement: if version >= 4 {
                Some(self.take()?)
            } else {
                None
            },
        };
        record
            .validate()
            .map_err(|_| Error::corruption("invalid branch reservation"))?;
        Ok(record)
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
            5 => DecisionRequest::Branch {
                authority: self.opt(Self::read_authority)?,
                request: Box::new(match self.u8()? {
                    0 => BranchDecision::Read(self.str(crate::validation::MAX_BRANCH_ID_BYTES)?),
                    1 => BranchDecision::CompareExchange {
                        expected: self.opt(Self::read_branch)?.map(Box::new),
                        next: self.read_branch()?,
                    },
                    3 => BranchDecision::ProjectionRead(self.read_projection_id()?),
                    4 => BranchDecision::ProjectionCas {
                        expected: self.opt(Self::read_claim)?.map(Box::new),
                        next: Box::new(self.read_claim()?),
                    },
                    2 => BranchDecision::Probe {
                        hold: Box::new(InventoryHold::Branch(self.read_branch()?)),
                        epoch: self.u64()?,
                        revision: self.u64()?,
                    },
                    5 => BranchDecision::Probe {
                        hold: Box::new(InventoryHold::Projection(self.read_claim()?)),
                        epoch: self.u64()?,
                        revision: self.u64()?,
                    },
                    _ => return Err(Error::corruption("unknown branch decision")),
                }),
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
            6 => DecisionReply::BranchInventory {
                authority: self.read_authority()?,
                epoch: self.u64()?,
                revision: self.u64()?,
                evidence: self.take()?,
                location: self.opt(|r| r.u32())?,
            },
            7 => DecisionReply::Projection(self.opt(Self::read_claim)?.map(Box::new)),
            5 => DecisionReply::Branch(self.opt(Self::read_branch)?),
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
