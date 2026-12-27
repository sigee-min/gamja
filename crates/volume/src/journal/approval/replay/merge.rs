//! Dual-lane order-preserving merge stream, checkpoint cursor coding, and approval header helpers.

use super::{Decision, LogReadLimit, MAGIC, Payload};
use crate::journal::{Record, Shard, format::Cursor};
use crate::{Error, Result};

pub(super) struct Replay<'a> {
    shard: &'a Shard,
    checkpoint: u64,
    pub(super) cursor: Cursor,
    end: u64,
    pinned: std::collections::VecDeque<Record>,
}

impl<'a> Replay<'a> {
    pub(super) fn new(shard: &'a Shard, end: u64) -> Result<Self> {
        let state = shard.state()?;
        if !(state.checkpointed.sequence..=state.committed.sequence).contains(&end) {
            return Err(Error::Corruption(
                "approval cut outside durable prefix".into(),
            ));
        }
        Ok(Self {
            shard,
            checkpoint: state.checkpointed.sequence,
            cursor: state.checkpointed,
            end,
            pinned: Default::default(),
        })
    }

    pub(super) fn from_cursor(shard: &'a Shard, start: Cursor, end: u64) -> Result<Self> {
        let state = shard.state()?;
        if !(state.checkpointed.sequence..=state.committed.sequence).contains(&end)
            || !(state.checkpointed.sequence..=end).contains(&start.sequence)
        {
            return Err(Error::Corruption(
                "approval cursor outside durable prefix".into(),
            ));
        }
        if (start.sequence == state.checkpointed.sequence && start.tail != state.checkpointed.tail)
            || (start.sequence == state.committed.sequence && start.tail != state.committed.tail)
        {
            return Err(Error::Corruption(
                "approval cursor tail disagrees with lane boundary".into(),
            ));
        }
        Ok(Self {
            shard,
            checkpoint: state.checkpointed.sequence,
            cursor: start,
            end,
            pinned: Default::default(),
        })
    }

    pub(super) fn pin(&mut self, maximum: usize) -> Result<crate::budget::MemoryLease> {
        let count = maximum.min((self.end - self.cursor.sequence) as usize);
        let lease = self
            .shard
            .store
            .reserve_memory(count * (size_of::<Record>() + crate::journal::MAX_MUTATION_BYTES))?;
        self.pinned
            .try_reserve_exact(count)
            .map_err(|_| crate::budget::exhausted())?;
        for i in 1..=count {
            self.pinned
                .push_back(self.load(self.cursor.sequence + i as u64)?);
        }
        Ok(lease)
    }

    fn load(&self, seq: u64) -> Result<Record> {
        self.shard
            .record(seq, self.checkpoint)?
            .ok_or_else(|| Error::corruption("Store approval proof missing from recovered lane"))
    }

    fn read(&mut self) -> Result<Option<Record>> {
        if self.cursor.sequence == self.end {
            return Ok(None);
        }
        let seq = self.cursor.sequence + 1;
        let mut record = match self.pinned.pop_front() {
            Some(record) => record,
            None => self.load(seq)?,
        };
        // Advance the physical segment cursor using the original on-disk extent.
        self.cursor = self.shard.advance(self.cursor, record.extent())?;
        record.cut = self.cursor;
        Ok(Some(record))
    }
}

pub(super) fn merge(
    streams: &mut [Replay<'_>; 2],
    maximum: usize,
    mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>) -> Result<bool>,
) -> Result<(usize, u64, u64, [Cursor; 2])> {
    merge_from(streams, maximum.into(), 0, 0, 0, |p, r, d, _| {
        apply(p, r, d)
    })
}

pub(super) fn merge_from(
    streams: &mut [Replay<'_>; 2],
    limit: LogReadLimit,
    after_order: u64,
    start_order: u64,
    start_term: u64,
    mut apply: impl FnMut(Payload<'_>, &Record, Decision<'_>, [Cursor; 2]) -> Result<bool>,
) -> Result<(usize, u64, u64, [Cursor; 2])> {
    let mut ends = streams.each_ref().map(|stream| stream.cursor);
    let mut heads = [streams[0].read()?, streams[1].read()?];
    let mut count = 0;
    let mut last_order = start_order;
    let mut last_term = start_term;
    while count < limit.entries && last_order < limit.through {
        let Some(lane) = next_lane(&heads)? else {
            break;
        };
        let Some(record) = heads[lane].take() else {
            return Err(Error::Corruption("missing selected approval record".into()));
        };
        let decision = Decision::decode(&record)?;
        if decision.order > limit.through {
            break;
        }
        if last_order != 0 && last_order.checked_add(1) != Some(decision.order) {
            return Err(Error::Corruption(
                "noncontiguous Store approval order".into(),
            ));
        }
        if decision.term < last_term {
            return Err(Error::Corruption("Store approval term reversed".into()));
        }
        let order = decision.order;
        let term = decision.term;
        let payload = Payload {
            lane,
            shard: streams[lane].shard,
            extent: record.extent(),
            sequence: record.sequence(),
        };
        let mut cuts = ends;
        cuts[lane] = record.cut;
        if !apply(payload, &record, decision, cuts)? {
            break;
        }
        last_order = order;
        last_term = term;
        ends = cuts;
        drop(record);
        count += usize::from(order > after_order);
        if count < limit.entries && order < limit.through {
            heads[lane] = streams[lane].read()?;
        }
    }
    Ok((count, last_order, last_term, ends))
}

pub(super) fn stamp(
    dst: &mut [u8],
    order: u64,
    epoch: u64,
    term: u64,
    origin_incarnation: [u8; 16],
    origin_sequence: u64,
    quorum: bool,
) {
    dst[..4].copy_from_slice(MAGIC);
    dst[4..12].copy_from_slice(&order.to_be_bytes());
    dst[12..20].copy_from_slice(&epoch.to_be_bytes());
    dst[20..28].copy_from_slice(&term.to_be_bytes());
    dst[28..44].copy_from_slice(&origin_incarnation);
    dst[44..52].copy_from_slice(&origin_sequence.to_be_bytes());
    dst[52] = u8::from(quorum);
}

pub(super) fn derive_operation_id(incarnation: [u8; 16], sequence: u64, part: u8) -> u128 {
    let mut hash = blake3::Hasher::new();
    hash.update(b"gamja/journal/operation/v1");
    hash.update(&incarnation);
    hash.update(&sequence.to_be_bytes());
    if part != 0 {
        hash.update(&[part]);
    }
    let mut first16 = [0u8; 16];
    first16.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    u128::from_be_bytes(first16) >> 1
}

pub(super) const APPROVAL_CHECKPOINT_KEY_BYTES: usize = 32;

pub(super) fn checkpoint_key(lanes: &[Shard; 2]) -> [u8; APPROVAL_CHECKPOINT_KEY_BYTES] {
    let mut key = *b"\x80volume/approval-checkpoint/\x00\x00\x00\x00";
    let mut ids = lanes.each_ref().map(|lane| lane.identity.shard);
    ids.sort_unstable();
    key[28..30].copy_from_slice(&ids[0].to_be_bytes());
    key[30..].copy_from_slice(&ids[1].to_be_bytes());
    key
}

pub(super) const WINDOW: u64 = crate::journal::approval::WINDOW as u64;
pub(super) const FRONTIER_HEADER: usize = 3 * size_of::<u64>() + size_of::<u16>();
const _: () = assert!(
    WINDOW <= u16::MAX as u64
        && FRONTIER_HEADER + WINDOW as usize * (FRAME_BYTES + 32) <= crate::tree::MAX_VALUE_BYTES
);

/// One physical order identifies one approval receipt or a barrier.
#[derive(Default)]
pub(super) struct Frontier {
    pub order: u64,
    pub term: u64,
    pub retired: u64,
    pub pending: Vec<[u8; 32]>,
    // The source cannot replay more than its two physical proof lanes.
    // Destination-local records never displace these bindings.
    pub routes: std::collections::VecDeque<[u8; 32]>,
}
pub(super) const FRAME_BYTES: usize = 32;
impl Decision<'_> {
    pub(super) fn route_binding(&self) -> Result<[u8; 32]> {
        let (lane, sequence) = self
            .origin
            .ok_or_else(|| Error::corruption("destination stamp"))?;
        Ok(*blake3::Hasher::new()
            .update(&lane)
            .update(&sequence.to_be_bytes())
            .update(&self.epoch.to_be_bytes())
            .update(&self.term.to_be_bytes())
            .update(self.mutation)
            .finalize()
            .as_bytes())
    }
}
impl Frontier {
    pub fn read(value: Option<&[u8]>) -> Result<Self> {
        let Some(raw) = value else {
            return Ok(Self::default());
        };
        let mut r = model::binary::BinaryReader::new(raw, "approval frontier");
        let order = r.read_u64_be()?;
        let term = r.read_u64_be()?;
        let retired = r.read_u64_be()?;
        let routed = r.read_u16_be()? as usize;
        if order == 0
            || term == 0
            || retired > order
            || order - retired > WINDOW
            || routed as u64 > WINDOW.min(order)
            || r.remaining().len() != 32 * routed + FRAME_BYTES * (order - retired) as usize
        {
            return Err(Error::corruption("approval frontier bounds"));
        }
        let mut pending = Vec::with_capacity((order - retired) as usize);
        for _ in retired..order {
            pending.push(r.read_bytes()?);
        }
        Ok(Self {
            order,
            term,
            retired,
            pending,
            routes: (0..routed).map(|_| r.read_bytes()).collect::<Result<_>>()?,
        })
    }
    pub fn validate(&self, s: &crate::Snapshot) -> Result<()> {
        for (i, id) in self.pending.iter().enumerate() {
            if *id == [0; 32] {
                continue;
            }
            let k = super::ProjectionOrigin::storage_key(id);
            let v = s
                .get(&k)?
                .ok_or_else(|| Error::corruption("missing approval receipt"))?;
            super::ProjectionOrigin::validate_receipt(&k, &v, self.retired + 1 + i as u64)?;
        }
        Ok(())
    }
    pub fn write(
        &mut self,
        tx: &mut crate::Transaction<'_>,
        key: &[u8],
        allowance: crate::budget::WriteCost,
    ) -> Result<()> {
        if self.pending.len() as u64 > WINDOW
            || self.retired.checked_add(self.pending.len() as u64) != Some(self.order)
        {
            return Err(Error::corruption("noncontiguous approval frontier"));
        }
        let mut consumed = 0;
        let bytes =
            key.len() + FRONTIER_HEADER + 32 * self.routes.len() + FRAME_BYTES * self.pending.len();
        for id in &self.pending {
            let order = self.retired + 1;
            if *id != [0; 32] {
                let k = super::ProjectionOrigin::storage_key(id);
                let tail = crate::budget::WriteCost {
                    operations: 2,
                    bytes: bytes + k.len(),
                };
                if !(tx.write_cost() + tail).fits(allowance) {
                    break;
                }
                let Some(value) = tx.get_committed(&k)? else {
                    break;
                };
                super::ProjectionOrigin::validate_receipt(&k, &value, order)?;
                tx.delete(&k)?;
            }
            consumed += 1;
            self.retired += 1;
        }
        self.pending.drain(..consumed);
        let mut bytes = model::binary::BinaryWriter::with_capacity(
            FRONTIER_HEADER + 32 * self.routes.len() + FRAME_BYTES * self.pending.len(),
        );
        bytes.write_u64_be(self.order);
        bytes.write_u64_be(self.term);
        bytes.write_u64_be(self.retired);
        bytes.write_u16_be(self.routes.len() as u16);
        for frame in &self.pending {
            bytes.write_bytes(frame);
        }
        for digest in &self.routes {
            bytes.write_bytes(digest);
        }
        tx.put_if_changed(key, bytes.as_bytes())
    }
}
pub(super) fn decode_checkpoint_cursor(value: Option<&[u8]>) -> Result<(u64, u64)> {
    let f = Frontier::read(value)?;
    Ok((f.order, f.term))
}

fn next_lane(heads: &[Option<Record>; 2]) -> Result<Option<usize>> {
    match heads {
        [Some(left), Some(right)] => {
            let left = Decision::decode(left)?.order;
            let right = Decision::decode(right)?.order;
            if left == right {
                return Err(Error::Corruption("Store approval order repeated".into()));
            }
            Ok(Some(usize::from(left > right)))
        }
        [Some(_), None] => Ok(Some(0)),
        [None, Some(_)] => Ok(Some(1)),
        [None, None] => Ok(None),
    }
}
