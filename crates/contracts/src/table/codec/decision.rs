//! Decision rows and the internal Table RPC share the bounded `binary_serde` Table wire primitives.
use super::{
    FrameKind, Reader, Writer,
    batch::WireSink,
    decode_framed, encode_framed,
    frame::{WireCodec, serde_wire_codec},
};
use crate::table::{
    AttributeValue, Item, MAX_TRANSACT_WRITE_ITEMS, decision::*, platform_specs::TX_PENDING_ID,
};
use model::{Error, Result};

const PARTICIPANT_BYTES: usize = 8 + 8 + 16;

impl ProjectionClaim {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| w.write_serde(self))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_framed(bytes, FrameKind::Decision, |r| r.read_serde())
    }
}

impl BranchReservation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_framed(FrameKind::Decision, |w| w.write_serde(self))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_framed(bytes, FrameKind::Decision, |r| r.read_serde())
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
        encode_framed(FrameKind::Decision, |w| w.write_serde(self))
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        decode_framed(raw, FrameKind::Decision, |r| {
            let rec: Self = r.read_serde()?;
            rec.validate()
                .map_err(|_| Error::corruption("invalid decision state"))?;
            Ok(rec)
        })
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
            let reservation: Reservation = r.read_serde()?;
            let offset = raw.len() - r.buf.len();
            let (deadline_ms, revision, decision, acknowledged): (
                u64,
                u64,
                Option<Outcome>,
                Vec<Participant>,
            ) = r.read_serde()?;
            if acknowledged.len() > MAX_TRANSACT_WRITE_ITEMS {
                return Err(Error::corruption("acknowledgment count exceeds bound"));
            }
            let rec = DecisionRecord {
                reservation,
                deadline_ms,
                revision,
                decision,
                acknowledged,
            };
            rec.validate()
                .map_err(|_| Error::corruption("invalid decision state"))?;
            Ok((rec, offset))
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
        w.write_serde(&(
            self.record.deadline_ms,
            self.record.revision,
            self.record.decision,
        ))?;
        w.len_u32(self.record.acknowledged.len(), "acknowledgments")?;
        let start = w.buf.len();
        let at = start + index * PARTICIPANT_BYTES;
        w.buf.extend_from_slice(&self.raw[start..at]);
        w.write_serde(&participant)?;
        w.buf.extend_from_slice(&self.raw[at..]);
        Ok(Some(std::mem::replace(&mut self.raw, out)))
    }
}

serde_wire_codec!(DecisionRequest);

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

impl WireCodec for DecisionReply {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.write_serde(self)
    }

    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let reply: Self = r.read_serde()?;
        match &reply {
            Self::Record(rec) | Self::Expired(rec) => rec
                .validate()
                .map_err(|_| Error::corruption("invalid decision record"))?,
            Self::Page { records, next } => {
                if records.len() > MAX_DECISION_PAGE || next.is_some_and(|c| !c.is_valid()) {
                    return Err(Error::corruption("invalid decision page"));
                }
                for rec in records {
                    rec.validate()
                        .map_err(|_| Error::corruption("invalid decision record"))?;
                }
            }
            Self::Absent
            | Self::Rejected
            | Self::Branch(_)
            | Self::BranchInventory { .. }
            | Self::Projection(_) => {}
        }
        Ok(reply)
    }
}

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
