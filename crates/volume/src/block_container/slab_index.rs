//! Dual-slot 52 KiB BLAKE3-sealed `SlabSlotIndex` (`GJBIDX01`) for Region 1.
#![forbid(unsafe_code)]

use super::layout::SLAB_INDEX_SLOT_BYTES;
use crate::{Error, Result};
use contracts::slab::SlabRef;
use model::binary::{
    BLAKE3_TRAILER_LEN, BinaryReader, BinaryWriter, Magic, checked_u32_len, read_u32_be,
    seal_blake3_frame, verify_blake3_frame,
};
use std::collections::BTreeMap;

const SLAB_INDEX_VERSION: u32 = 1;
const ENTRY_BYTES: usize = SlabRef::BYTES + 1 + 4 + 8 + 8;
const INDEX_HEADER_BYTES: usize = 8 + 4 + 8 + 4 + 8; // magic(8) + ver(4) + gen(8) + count(4) + reserved(8)
pub const MAX_SLAB_INDEX_ENTRIES: usize =
    (SLAB_INDEX_SLOT_BYTES as usize - INDEX_HEADER_BYTES - BLAKE3_TRAILER_LEN) / ENTRY_BYTES;

/// Committed slot allocation metadata for one `(slab_id, shard_index)` shard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabSlotEntry {
    pub slot_index: u32,
    pub written_bytes: u64,
    pub modified_ms: u64,
}

/// Dual-slot 52 KiB BLAKE3-sealed Region 1 slab slot index (`Magic::VolumeSlabIndex`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlabSlotIndex {
    pub generation: u64,
    pub entries: BTreeMap<(SlabRef, u8), SlabSlotEntry>,
}

impl SlabSlotIndex {
    pub fn encode(&self) -> Result<Vec<u8>> {
        Self::encode_entries(
            self.generation,
            self.entries.len(),
            self.entries.iter().map(|(&k, &e)| (k, e)),
        )
    }

    pub(crate) fn encode_entries(
        generation: u64,
        count: usize,
        entries: impl IntoIterator<Item = ((SlabRef, u8), SlabSlotEntry)>,
    ) -> Result<Vec<u8>> {
        if generation == 0 {
            return Err(Error::InvalidArgument(
                "slab slot index generation must be non-zero".into(),
            ));
        }
        if count > MAX_SLAB_INDEX_ENTRIES {
            return Err(Error::ResourceExhausted(
                "slab slot index exceeds 52 KiB slot capacity".into(),
            ));
        }
        let slot_len = SLAB_INDEX_SLOT_BYTES as usize;
        let mut w = BinaryWriter::with_capacity(slot_len - BLAKE3_TRAILER_LEN);
        w.write_u32_be(SLAB_INDEX_VERSION);
        w.write_u64_be(generation);
        w.write_u32_be(checked_u32_len(count, "slab_slot_entries")?);
        w.write_u64_be(0); // reserved
        let mut written = 0usize;
        let mut prev_key: Option<(SlabRef, u8)> = None;
        for ((slab_id, shard_index), entry) in entries {
            let key = (slab_id, shard_index);
            if prev_key.is_some_and(|prev| key <= prev) {
                return Err(Error::InvalidArgument(
                    "slab slot index entries must be strictly ordered".into(),
                ));
            }
            prev_key = Some(key);
            w.write_bytes(&slab_id.to_bytes());
            w.write_u8(shard_index);
            w.write_u32_be(entry.slot_index);
            w.write_u64_be(entry.written_bytes);
            w.write_u64_be(entry.modified_ms);
            written += 1;
        }
        if written != count {
            return Err(Error::InvalidArgument(
                "slab slot index entry count mismatch".into(),
            ));
        }
        let body_cap = slot_len - Magic::VolumeSlabIndex.len() - BLAKE3_TRAILER_LEN;
        w.as_mut_vec().resize(body_cap, 0);
        Ok(seal_blake3_frame(
            Magic::VolumeSlabIndex.as_bytes(),
            w.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SLAB_INDEX_SLOT_BYTES as usize {
            return Err(Error::Corruption(
                "slab slot index must be exactly 52 KiB".into(),
            ));
        }
        let body = verify_blake3_frame(bytes, Magic::VolumeSlabIndex.as_bytes(), 24)?;
        let mut r = BinaryReader::new(body, "slab slot index");
        if read_u32_be(r.read_slice(4)?)? != SLAB_INDEX_VERSION {
            return Err(Error::Corruption(
                "unsupported slab slot index version".into(),
            ));
        }
        let generation = r.read_u64_be()?;
        let count = r.read_u32_be()? as usize;
        let reserved = r.read_u64_be()?;
        if generation == 0 || reserved != 0 || count > MAX_SLAB_INDEX_ENTRIES {
            return Err(Error::Corruption(
                "invalid slab slot index header invariants".into(),
            ));
        }
        let mut entries = BTreeMap::new();
        let mut prev_key: Option<(SlabRef, u8)> = None;
        for _ in 0..count {
            let slab_id = SlabRef::read(&mut r)?;
            let shard_index = r.read_u8()?;
            let entry = SlabSlotEntry {
                slot_index: r.read_u32_be()?,
                written_bytes: r.read_u64_be()?,
                modified_ms: r.read_u64_be()?,
            };
            let key = (slab_id, shard_index);
            if prev_key.is_some_and(|prev| key <= prev) {
                return Err(Error::Corruption(
                    "non-canonical or duplicate key in slab slot index".into(),
                ));
            }
            prev_key = Some(key);
            entries.insert(key, entry);
        }
        if r.remaining().iter().any(|&b| b != 0) {
            return Err(Error::Corruption(
                "nonzero reserved padding in slab slot index".into(),
            ));
        }
        Ok(Self {
            generation,
            entries,
        })
    }
}
