//! Durable identity of a slab allocation. Fragment frames bind the shard index and digest.

use super::SlabId;
use crate::{
    ops::{MAX_PROFILE_REQUIRED_TAGS, MAX_STORAGE_PROFILE_ID_BYTES},
    shared_ids::define_hex_id,
};
use model::{Error, Result, binary::BinaryReader};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::num::NonZeroU64;

/// Maximum shards of one stripe.
pub const MAX_SHARDS_PER_STRIPE: usize = 32;

/// Slab identities one answer of a holder lists at most.
pub const SLAB_LIST_PAGE: usize = 1024;

/// The largest segment header: fixed fields, one location of the most shards on the
/// longest node names, and one binding to the largest valid storage profile.
pub const MAX_SEGMENT_HEADER_BYTES: usize = 512
    + (MAX_SHARDS_PER_STRIPE + 1) * (1 + 16 + 2 + 256)
    + (MAX_PROFILE_REQUIRED_TAGS + 2) * 2 * (2 + MAX_STORAGE_PROFILE_ID_BYTES);

define_hex_id!(
    /// Minted once when a store is formatted and never issued again. A
    /// reformatted or replaced disk is another store; a configured disk name
    /// is only a label that resolves to one.
    StoreId,
    "store ID must be 32 lowercase hex digits and nonzero"
);

/// Which use of one slot. It rises on every reuse and is durable before
/// anything written under it can be published.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Generation(NonZeroU64);

impl Generation {
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    pub fn new(value: u64) -> Result<Self> {
        NonZeroU64::new(value)
            .map(Self)
            .ok_or_else(|| Error::corruption("zero slab generation"))
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// The generation of the next use of the same slot.
    pub fn next(self) -> Result<Self> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or_else(|| Error::corruption("slab generation exhausted"))
    }
}

/// One use of one slab slot of the store that allocated it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlabRef {
    pub store: StoreId,
    pub slot: SlabId,
    pub generation: Generation,
}

impl SlabRef {
    pub const BYTES: usize = 16 + 8 + 8;

    /// Names no bytes: the slab of an all-zero extent.
    pub const ZERO: Self = Self {
        store: StoreId([0; 16]),
        slot: SlabId::ZERO,
        generation: Generation::FIRST,
    };

    pub const fn is_zero(&self) -> bool {
        self.slot.is_zero()
    }

    /// Store, slot, generation, each big-endian.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        out[..16].copy_from_slice(&self.store.0);
        out[16..24].copy_from_slice(&self.slot.0.to_be_bytes());
        out[24..].copy_from_slice(&self.generation.get().to_be_bytes());
        out
    }

    /// The inverse of [`Self::to_bytes`]; [`Self::validate`] is the caller's,
    /// since an all-zero extent carries [`Self::ZERO`].
    pub fn from_bytes(raw: [u8; Self::BYTES]) -> Result<Self> {
        let mut reader = BinaryReader::new(&raw, "slab identity");
        Ok(Self {
            store: StoreId(reader.read_bytes()?),
            slot: SlabId(reader.read_u64_be()?),
            generation: Generation::new(reader.read_u64_be()?)?,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.store.0 == [0; 16] || self.slot.is_zero() {
            return Err(Error::corruption("invalid slab identity"));
        }
        Ok(())
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        out.extend_from_slice(&self.to_bytes());
        Ok(())
    }

    pub fn read(reader: &mut BinaryReader<'_>) -> Result<Self> {
        let slab = Self::from_bytes(reader.read_bytes()?)?;
        slab.validate()?;
        Ok(slab)
    }
}

/// Readable form for errors, logs and names: the whole identity.
impl fmt::Display for SlabRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}-{}-{}",
            self.store.to_hex(),
            self.slot.0,
            self.generation.get()
        )
    }
}
