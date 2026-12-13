//! One logical Block range and its sector integrity proofs.
use super::{MAX_BLOCK_IO_BYTES, SECTOR_BYTES, Scope, VolumeId};
use contracts::routing::ShardId;
use model::{Error, Result};
use volume::{
    Address,
    journal::approval::{Decision, Payload},
};

pub(super) const MAX_SECTORS: usize = MAX_BLOCK_IO_BYTES / SECTOR_BYTES;
const DIGEST_BYTES: usize = 12;
pub(super) const KIND: &[u8; 4] = &model::binary::Magic::PoolBlockApproval.as_4();
const RANGE_BYTES: usize = 36;
const REFERENCE: &[u8; 4] = &model::binary::Magic::PoolBlockApprovalRef.as_4();
pub(super) const REFERENCE_BYTES: usize = 4 + Address::ENCODED_BYTES + DIGEST_BYTES;

#[derive(Clone, Copy)]
pub(super) struct Range {
    pub shard: ShardId,
    pub volume: VolumeId,
    pub first: u64,
    pub count: usize,
}

impl Range {
    pub(super) fn end(self) -> u64 {
        self.first + self.count as u64
    }

    pub(super) fn encoded_len(self, data: bool) -> usize {
        RANGE_BYTES + if data { self.count * DIGEST_BYTES } else { 0 }
    }

    pub(super) fn encode(self, input: Option<&[u8]>, out: &mut [u8]) {
        out[..4].copy_from_slice(KIND);
        out[4..8].copy_from_slice(&self.shard.0.to_be_bytes());
        out[8..24].copy_from_slice(&self.volume.0);
        out[24..32].copy_from_slice(&self.first.to_be_bytes());
        out[32..36].copy_from_slice(&(self.count as u32).to_be_bytes());
        if let Some(input) = input {
            for (sector, slot) in input
                .as_chunks::<SECTOR_BYTES>()
                .0
                .iter()
                .zip(out[RANGE_BYTES..].as_chunks_mut::<DIGEST_BYTES>().0)
            {
                slot.copy_from_slice(&digest(sector));
            }
        }
    }
}

pub(super) struct Entry {
    pub order: u64,
    pub span: Range,
    pub address: Option<Address>,
    digests: [[u8; DIGEST_BYTES]; MAX_SECTORS],
}

impl Entry {
    pub fn decode(
        payload: &Payload<'_>,
        record: &volume::journal::Record,
        decision: Decision<'_>,
    ) -> Result<Self> {
        let mutation = decision.mutation;
        if mutation.len() < RANGE_BYTES || !mutation.starts_with(KIND) {
            return Err(corrupt());
        }
        let span = Range {
            shard: ShardId(model::binary::read_u32_be(&mutation[4..8])?),
            volume: VolumeId(model::binary::read_bytes::<16>(&mutation[8..24])?),
            first: model::binary::read_u64_be(&mutation[24..32])?,
            count: model::binary::read_u32_be(&mutation[32..36])? as usize,
        };
        if !(1..=MAX_SECTORS).contains(&span.count)
            || span
                .first
                .checked_add(span.count as u64)
                .is_none_or(|end| end > u64::MAX / SECTOR_BYTES as u64)
            || span.volume.validate().is_err()
        {
            return Err(corrupt());
        }
        let tail = &mutation[RANGE_BYTES..];
        let address = if tail.is_empty() && record.payload_bytes() == 0 {
            None
        } else if tail.len() == span.count * DIGEST_BYTES
            && record.payload_bytes() == (span.count * SECTOR_BYTES) as u64
        {
            Some(payload.segment_address(0, span.count * SECTOR_BYTES)?)
        } else {
            return Err(corrupt());
        };
        let mut digests = [[0; DIGEST_BYTES]; MAX_SECTORS];
        for (digest, stored) in digests.iter_mut().zip(tail.as_chunks::<DIGEST_BYTES>().0) {
            digest.copy_from_slice(stored);
        }
        Ok(Self {
            order: decision.order,
            span,
            address,
            digests,
        })
    }

    pub fn sector(&self, index: u64) -> Option<SectorReference> {
        let address = self.address?;
        let relative = (index - self.span.first) as usize;
        Some(SectorReference {
            address: Address {
                offset: address.offset + (relative * SECTOR_BYTES) as u32,
                ..address
            },
            digest: self.digests[relative],
        })
    }

    pub fn checkpoint(&self, tx: &mut volume::Transaction<'_>, pinned: bool) -> Result<()> {
        let scope = Scope::new(self.span.shard, self.span.volume)?;
        let write_gen = if pinned {
            crate::branch::allocate_main_generation(tx)?
        } else {
            0
        };
        for index in self.span.first..self.span.end() {
            let key = scope.sector(index);
            let sector = self.sector(index);
            if pinned {
                let change = if sector.is_some() {
                    branch::keys::HistoryChangeKind::Put
                } else {
                    branch::keys::HistoryChangeKind::Delete
                };
                crate::branch::record_main_preimage(tx, &key, write_gen, change)?;
            }
            if let Some(reference) = sector {
                tx.put(&key, &reference.encode())?;
            } else {
                tx.delete(&key)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(in crate::block) struct SectorReference {
    pub address: Address,
    digest: [u8; DIGEST_BYTES],
}

impl SectorReference {
    fn encode(self) -> [u8; REFERENCE_BYTES] {
        let mut value = [0; REFERENCE_BYTES];
        value[..4].copy_from_slice(REFERENCE);
        value[4..4 + Address::ENCODED_BYTES].copy_from_slice(&self.address.encode());
        value[4 + Address::ENCODED_BYTES..].copy_from_slice(&self.digest);
        value
    }

    pub fn decode(value: &[u8]) -> Result<Option<Self>> {
        if !value.starts_with(REFERENCE) || value.len() == SECTOR_BYTES {
            return Ok(None);
        }
        if value.len() != REFERENCE_BYTES {
            return Err(corrupt());
        }
        let address = Address::decode(&value[4..4 + Address::ENCODED_BYTES])?;
        let digest =
            model::binary::read_bytes::<DIGEST_BYTES>(&value[4 + Address::ENCODED_BYTES..])?;
        Ok(Some(Self { address, digest }))
    }

    pub fn read(self, view: &volume::Snapshot, out: &mut [u8]) -> Result<()> {
        self.read_with(|address, bytes| view.read_bytes(address, bytes), out)
    }

    pub fn read_with(
        self,
        read: impl FnOnce(Address, &mut [u8]) -> Result<()>,
        out: &mut [u8],
    ) -> Result<()> {
        read(self.address, out)?;
        if self.digest != digest(out) {
            return Err(corrupt());
        }
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> [u8; DIGEST_BYTES] {
    let hash = blake3::hash(bytes);
    let mut out = [0; DIGEST_BYTES];
    out.copy_from_slice(&hash.as_bytes()[..DIGEST_BYTES]);
    out
}

fn corrupt() -> Error {
    Error::Corruption("invalid Block approval range or sector".into())
}
