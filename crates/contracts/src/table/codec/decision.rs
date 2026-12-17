//! Decision rows and the internal Table RPC share the bounded Table wire primitives.
use super::{
    FrameKind, Reader, Writer,
    batch::WireSink,
    decode_framed, encode_framed,
    frame::{WireCodec, wire_enum, wire_struct, wire_tag_enum},
};
use crate::table::{
    AttributeValue, Item, MAX_TRANSACT_WRITE_ITEMS, decision::*, platform_specs::TX_PENDING_ID,
};
use model::{Error, Result};

impl ProjectionClaim {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| self.wire_encode(w))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_framed(bytes, FrameKind::Decision, Self::wire_decode)
    }
}

impl BranchReservation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| self.wire_encode(w))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_framed(bytes, FrameKind::Decision, Self::wire_decode)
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
        encode_framed(FrameKind::Decision, |w| self.wire_encode(w))
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        decode_framed(raw, FrameKind::Decision, Self::wire_decode)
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
            let reservation = Reservation::wire_decode(r)?;
            let offset = raw.len() - r.buf.len();
            Ok((read_state(r, reservation)?, offset))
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
        let mut w = Writer::into_sink(&mut out, super::MAX_ITEM_BYTES);
        write_state_header(&mut w, &self.record)?;
        w.len_u32(self.record.acknowledged.len(), "acknowledgments")?;
        let start = w.buf.len();
        let at = start + index * PARTICIPANT_BYTES;
        w.buf.extend_from_slice(&self.raw[start..at]);
        participant.wire_encode(&mut w)?;
        w.buf.extend_from_slice(&self.raw[at..]);
        Ok(Some(std::mem::replace(&mut self.raw, out)))
    }
}

const PARTICIPANT_BYTES: usize = 8 + 8 + 16;
const BRANCH_RESERVATION_VERSION: u8 = 3;

impl WireCodec for DecisionId {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.buf.append_wire(&self.scope);
        w.buf.append_wire(&self.transaction.0);
        if let Some(a) = self.authority {
            w.buf.append_wire(&a.group.0);
            w.u64(a.term.get());
        } else {
            w.buf.append_wire(&[0; 24]);
        }
        Ok(())
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let bytes = r.take::<{ Self::ENCODED_LEN }>()?;
        Self::decode_from(&mut model::binary::ByteCursor::new(&bytes))
    }
}

impl WireCodec for crate::projection_id::ProjectionId {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.str(self.as_str())
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        Self::parse(r.str(crate::projection_id::MAX_PROJECTION_ID_BYTES)?)
    }
}

wire_tag_enum!(BranchPhase, "invalid branch reservation phase" {
    0 => Inspect, 1 => Creating, 2 => Live, 3 => Deleting, 4 => Vacant,
});
wire_struct!(DecisionAuthority { group, term });
wire_struct!(BranchPlacement {
    participant,
    shard,
    epoch,
    revision
});
wire_struct!(TableForkBinding {
    created_ms,
    schema,
    directory
});
wire_struct!(Participant {
    table,
    partition,
    action
});

impl WireCodec for Outcome {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.bool(*self == Self::Commit);
        Ok(())
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(if r.bool()? { Self::Commit } else { Self::Abort })
    }
}

impl WireCodec for DecisionCursor {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.u8(self.bucket);
        self.after.wire_encode(w)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let cursor = Self {
            bucket: r.u8()?,
            after: WireCodec::wire_decode(r)?,
        };
        if !cursor.is_valid() {
            return Err(Error::corruption("invalid decision cursor"));
        }
        Ok(cursor)
    }
}

impl WireCodec for ProjectionClaim {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        self.validate()?;
        w.u8(3);
        self.id.wire_encode(w)?;
        w.u64(self.revision);
        w.u64(self.incarnation);
        self.operation.wire_encode(w)?;
        self.fingerprint.wire_encode(w)?;
        self.placement.wire_encode(w)?;
        self.phase.wire_encode(w)?;
        self.origin.wire_encode(w)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != 3 {
            return Err(Error::corruption("invalid projection claim version"));
        }
        let row = Self {
            id: WireCodec::wire_decode(r)?,
            revision: r.u64()?,
            incarnation: r.u64()?,
            operation: WireCodec::wire_decode(r)?,
            fingerprint: WireCodec::wire_decode(r)?,
            placement: WireCodec::wire_decode(r)?,
            phase: WireCodec::wire_decode(r)?,
            origin: WireCodec::wire_decode(r)?,
        };
        row.validate()?;
        Ok(row)
    }
}

impl WireCodec for BranchReservation {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        self.validate()?;
        w.u8(BRANCH_RESERVATION_VERSION);
        w.str(&self.branch)?;
        w.u64(self.revision);
        w.u64(self.incarnation);
        self.operation.wire_encode(w)?;
        self.placement.wire_encode(w)?;
        self.phase.wire_encode(w)?;
        self.fork.wire_encode(w)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != BRANCH_RESERVATION_VERSION {
            return Err(Error::corruption("invalid branch reservation version"));
        }
        let record = Self {
            branch: r.str(crate::validation::MAX_BRANCH_ID_BYTES)?,
            revision: r.u64()?,
            incarnation: r.u64()?,
            operation: WireCodec::wire_decode(r)?,
            placement: WireCodec::wire_decode(r)?,
            phase: WireCodec::wire_decode(r)?,
            fork: WireCodec::wire_decode(r)?,
        };
        record
            .validate()
            .map_err(|_| Error::corruption("invalid branch reservation"))?;
        Ok(record)
    }
}

impl WireCodec for Reservation {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        if self.attempt == 0 {
            return Err(Error::InvalidArgument("invalid decision attempt".into()));
        }
        self.id.wire_encode(w)?;
        self.digest.wire_encode(w)?;
        w.u64(self.attempt);
        self.commit_before_ms.wire_encode(w)?;
        w.vec(&self.participants, |w, p| p.wire_encode(w))?;
        w.vec(&self.groups, |w, g| g.wire_encode(w))
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let id = WireCodec::wire_decode(r)?;
        let digest = WireCodec::wire_decode(r)?;
        let attempt = r.u64()?;
        if attempt == 0 {
            return Err(Error::corruption("invalid decision reservation attempt"));
        }
        Ok(Self {
            id,
            digest,
            attempt,
            commit_before_ms: WireCodec::wire_decode(r)?,
            participants: r.vec(MAX_TRANSACT_WRITE_ITEMS, WireCodec::wire_decode)?,
            groups: r.vec(MAX_TRANSACT_WRITE_ITEMS, WireCodec::wire_decode)?,
        })
    }
}

fn write_state_header<B: WireSink>(w: &mut Writer<'_, B>, r: &DecisionRecord) -> Result<()> {
    w.u64(r.deadline_ms);
    w.u64(r.revision);
    r.decision.wire_encode(w)
}

fn read_state(r: &mut Reader<'_>, reservation: Reservation) -> Result<DecisionRecord> {
    let rec = DecisionRecord {
        reservation,
        deadline_ms: r.u64()?,
        revision: r.u64()?,
        decision: WireCodec::wire_decode(r)?,
        acknowledged: r.vec(MAX_TRANSACT_WRITE_ITEMS, WireCodec::wire_decode)?,
    };
    rec.validate()
        .map_err(|_| Error::corruption("invalid decision state"))?;
    Ok(rec)
}

impl WireCodec for DecisionRecord {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        self.reservation.wire_encode(w)?;
        write_state_header(w, self)?;
        w.vec(&self.acknowledged, |w, p| p.wire_encode(w))
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let reservation = Reservation::wire_decode(r)?;
        read_state(r, reservation)
    }
}

impl WireCodec for BranchDecision {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        match self {
            Self::Read(id) => {
                w.u8(0);
                w.str(id)
            }
            Self::CompareExchange { expected, next } => {
                w.u8(1);
                expected.wire_encode(w)?;
                next.wire_encode(w)
            }
            Self::Probe {
                hold,
                epoch,
                revision,
            } => {
                match hold.as_ref() {
                    InventoryHold::Branch(b) => {
                        w.u8(2);
                        b.wire_encode(w)?;
                    }
                    InventoryHold::Projection(p) => {
                        w.u8(5);
                        p.wire_encode(w)?;
                    }
                }
                w.u64(*epoch);
                w.u64(*revision);
                Ok(())
            }
            Self::ProjectionRead(id) => {
                w.u8(3);
                id.wire_encode(w)
            }
            Self::ProjectionCas { expected, next } => {
                w.u8(4);
                expected.wire_encode(w)?;
                next.wire_encode(w)
            }
        }
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.u8()? {
            0 => Self::Read(r.str(crate::validation::MAX_BRANCH_ID_BYTES)?),
            1 => Self::CompareExchange {
                expected: WireCodec::wire_decode(r)?,
                next: WireCodec::wire_decode(r)?,
            },
            2 => Self::Probe {
                hold: Box::new(InventoryHold::Branch(WireCodec::wire_decode(r)?)),
                epoch: r.u64()?,
                revision: r.u64()?,
            },
            3 => Self::ProjectionRead(WireCodec::wire_decode(r)?),
            4 => Self::ProjectionCas {
                expected: WireCodec::wire_decode(r)?,
                next: WireCodec::wire_decode(r)?,
            },
            5 => Self::Probe {
                hold: Box::new(InventoryHold::Projection(WireCodec::wire_decode(r)?)),
                epoch: r.u64()?,
                revision: r.u64()?,
            },
            _ => return Err(Error::corruption("unknown branch decision")),
        })
    }
}

wire_enum!(DecisionRequest, "unknown decision request" {
    0 => Reserve(r),
    1 => Lookup(id),
    2 => Decide { reservation, revision, outcome, votes: vec(MAX_TRANSACT_WRITE_ITEMS) },
    3 => Ack { reservation, outcome, participant },
    4 => Unresolved { cursor, limit: usize_u32 },
    5 => Branch { authority, request },
});

impl DecisionRequest {
    pub(super) fn encode_checked<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        if !self.is_valid() {
            return Err(Error::InvalidArgument("invalid decision request".into()));
        }
        self.wire_encode(w)
    }

    pub(super) fn decode_checked(r: &mut Reader<'_>) -> Result<Self> {
        let req = Self::wire_decode(r)?;
        if !req.is_valid() {
            return Err(Error::corruption("invalid decision request"));
        }
        Ok(req)
    }
}

wire_enum!(DecisionReply, "unknown decision reply" {
    0 => Absent,
    1 => Rejected,
    2 => Record(r),
    3 => Page { records: vec(MAX_DECISION_PAGE), next },
    4 => Expired(r),
    5 => Branch(row),
    6 => BranchInventory { authority, epoch, revision, evidence, location },
    7 => Projection(row),
});

impl DecisionReply {
    pub(super) fn encode_checked<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        match self {
            Self::Record(r) | Self::Expired(r) => r.validate()?,
            Self::Page { records, next } => {
                if records.len() > MAX_DECISION_PAGE || next.is_some_and(|c| !c.is_valid()) {
                    return Err(Error::InvalidArgument("invalid decision page".into()));
                }
                for r in records {
                    r.validate()?;
                }
            }
            Self::BranchInventory { .. }
            | Self::Absent
            | Self::Rejected
            | Self::Projection(_)
            | Self::Branch(_) => {}
        }
        self.wire_encode(w)
    }
}
