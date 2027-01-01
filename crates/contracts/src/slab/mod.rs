//! Hexagonal `SlabFabric` storage port and compact binary `ExtentPtr` contract.
//!
//! Pure contracts only: zero dependency on `replication`, `erasure`, `pool`,
//! `volume`, or `placement`.

use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, Magic},
    io::Blake3Sink,
};
use serde::{Deserialize, Serialize};
use std::{fmt, io::Write};

pub mod acquisition;
pub mod forward;
pub mod guard;
mod identity;
mod port;
pub mod publication;
pub mod release_intent;
pub mod roots;

pub use guard::{ScopedSlabWrite, StagedExtents};
pub use identity::*;
pub use port::*;
pub use roots::{
    ExtentRootDomain, ExtentRootRegistry, ExtentRootSink, ExtentRootVisitor, TracedExtentRoot,
};

/// Maximum logical plaintext chunk size accepted for non-zero slab extents (`1 MiB`).
pub const MAX_CHUNK_BYTES: u32 = 1024 * 1024;

/// Maximum logical size of one `64 MiB` slab segment (`u32` offset space).
pub const SLAB_BYTES: u32 = 64 * 1024 * 1024;

/// Encoded byte length of a non-delta inline [`ExtentPtr`].
pub const PTR_INLINE_BYTES: usize = 85;

/// Encoded byte length of a `Depth-1` delta [`ExtentPtr`].
pub const PTR_DELTA_BYTES: usize = 162;

/// Monotonic slab segment identifier (`0` reserved for `ZERO_EXTENT`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SlabId(pub u64);

/// One borrowed shard stripe append operation shared across replication and slab RPC boundaries.
#[cfg(feature = "control")]
#[derive(Clone, Copy, Debug)]
pub struct SlabAppendItem<'a> {
    pub replica: crate::replication::ReplicaId,
    pub slab_id: SlabRef,
    pub shard_index: u8,
    pub segment_header: &'a [u8],
    pub stripe_header: &'a [u8],
    pub data: &'a [u8],
}

/// Object-safe shard I/O contract shared by replication and slab RPC boundaries.
#[cfg(feature = "control")]
pub trait SlabShardIo: Send + Sync {
    /// Atomically initialize the segment header on first write (when slot len == 0) and
    /// append self-describing `stripe_header` + `data`, returning the byte offset where `data` begins.
    fn append_stripe(
        &self,
        replica: crate::replication::ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64>;

    /// [`Self::append_stripe`] for a stripe the slab already holds elsewhere, as
    /// a repair or a member taking a fragment over writes it. A sealed slab takes
    /// these and no new stripe.
    fn copy_stripe(
        &self,
        replica: crate::replication::ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        self.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }

    /// Coalesced batch append of shard stripes, returning `data` byte offsets in input order.
    fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.append_stripe(
                item.replica,
                item.slab_id,
                item.shard_index,
                item.segment_header,
                item.stripe_header,
                item.data,
            )?);
        }
        Ok(out)
    }

    /// Direct `1-hop` exact byte-range read from `(replica, slab_id, shard_index)`.
    fn read_range(
        &self,
        replica: crate::replication::ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>>;

    /// Overwrite damaged shard bytes in-place at `offset` (`sync_data()`) after EC verification.
    fn repair_range(
        &self,
        replica: crate::replication::ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()>;
}

impl SlabId {
    /// Sentinel slab identifier for `ZERO_EXTENT`.
    pub const ZERO: Self = Self(0);

    pub const fn get(self) -> u64 {
        self.0
    }

    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl fmt::Display for SlabId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "slab-{}", self.0)
    }
}

/// Canonical zero-filled static buffer in `.bss` for zero-copy zero-extent reads & hashing (`SF-48`).
pub static ZERO_BYTES: [u8; MAX_CHUNK_BYTES as usize] = [0u8; MAX_CHUNK_BYTES as usize];

static ZERO_ID_4K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_16K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_64K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_256K: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();
static ZERO_ID_1M: std::sync::OnceLock<ContentId> = std::sync::OnceLock::new();

/// Content-addressed BLAKE3-256 digest of the raw plaintext chunk prior to compression.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ContentId(pub [u8; 32]);

impl ContentId {
    /// Canonical all-zero digest used by [`ExtentPtr::ZERO_EXTENT`].
    pub const ZERO: Self = Self([0u8; 32]);

    /// Compute the canonical BLAKE3-256 digest of a raw plaintext chunk.
    pub fn from_bytes(raw: &[u8]) -> Self {
        Self(ChunkId::from_bytes(raw).0)
    }

    /// Compute the BLAKE3-256 digest of `raw_len` zero bytes without heap allocation (`SF-48`).
    pub fn of_zeros(raw_len: u32) -> Self {
        let len = raw_len as usize;
        if len == 0 {
            return Self::ZERO;
        }
        let cached = match len {
            4096 => Some(&ZERO_ID_4K),
            16384 => Some(&ZERO_ID_16K),
            65536 => Some(&ZERO_ID_64K),
            262144 => Some(&ZERO_ID_256K),
            1_048_576 => Some(&ZERO_ID_1M),
            _ => None,
        };
        if let Some(slot) = cached {
            return *slot.get_or_init(|| Self::from_bytes(&ZERO_BYTES[..len]));
        }
        if len <= ZERO_BYTES.len() {
            return Self::from_bytes(&ZERO_BYTES[..len]);
        }
        let mut sink = Blake3Sink::new();
        let mut remaining = len;
        while remaining > 0 {
            let take = remaining.min(ZERO_BYTES.len());
            let _ = sink.write(&ZERO_BYTES[..take]);
            remaining -= take;
        }
        Self(sink.finalize_bytes())
    }

    pub const fn as_chunk_id(self) -> ChunkId {
        ChunkId(self.0)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        model::hex::encode(&self.0)
    }

    pub fn from_hex(input: &str) -> Result<Self> {
        let bytes = model::hex::decode_array_lower::<32>(
            input,
            "ContentId must be 64 lowercase hex digits",
        )?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for ContentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Payload encoding stored inside a slab stripe for an [`ExtentPtr`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Codec {
    Zero = 0,
    Raw = 1,
    Zstd = 2,
    Delta = 3,
}

impl Codec {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Zero),
            1 => Some(Self::Raw),
            2 => Some(Self::Zstd),
            3 => Some(Self::Delta),
            _ => None,
        }
    }
}

/// Restricted codec for a `Depth-1` delta base chunk (`Raw` or `Zstd` only).
///
/// Structurally forbids `Depth >= 2` delta chaining at the type level.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BaseCodec {
    Raw = 1,
    Zstd = 2,
}

impl BaseCodec {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Raw),
            2 => Some(Self::Zstd),
            _ => None,
        }
    }

    pub const fn as_codec(self) -> Codec {
        match self {
            Self::Raw => Codec::Raw,
            Self::Zstd => Codec::Zstd,
        }
    }
}

/// Immutable non-delta base chunk pointer referenced by a [`Codec::Delta`] extent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasePtr {
    pub content_id: ContentId,
    pub slab_id: SlabRef,
    pub byte_offset: u32,
    pub stored_len: u32,
    pub raw_len: u32,
    pub codec: BaseCodec,
}

impl BasePtr {
    /// Convert this base pointer into a standalone non-delta [`ExtentPtr`].
    pub const fn into_ptr(self) -> ExtentPtr {
        ExtentPtr {
            content_id: self.content_id,
            slab_id: self.slab_id,
            byte_offset: self.byte_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec: self.codec.as_codec(),
            delta_base: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_stored_extent(
            self.slab_id,
            self.byte_offset,
            self.stored_len,
            self.raw_len,
            self.codec == BaseCodec::Raw,
        )
    }
}

fn validate_stored_extent(
    slab_id: SlabRef,
    byte_offset: u32,
    stored_len: u32,
    raw_len: u32,
    is_raw: bool,
) -> Result<()> {
    if slab_id.is_zero()
        || raw_len == 0
        || raw_len > MAX_CHUNK_BYTES
        || stored_len == 0
        || stored_len > MAX_CHUNK_BYTES
        || (is_raw && stored_len != raw_len)
        || byte_offset
            .checked_add(stored_len)
            .is_none_or(|end| end > SLAB_BYTES)
    {
        return Err(Error::Corruption("invalid slab extent descriptor".into()));
    }
    Ok(())
}

fn write_extent_fields(
    out: &mut Vec<u8>,
    codec: u8,
    slab_id: SlabRef,
    byte_offset: u32,
    stored_len: u32,
    raw_len: u32,
    content_id: ContentId,
) {
    out.push(codec);
    out.extend_from_slice(&slab_id.to_bytes());
    out.extend_from_slice(&byte_offset.to_be_bytes());
    out.extend_from_slice(&stored_len.to_be_bytes());
    out.extend_from_slice(&raw_len.to_be_bytes());
    out.extend_from_slice(&content_id.0);
}

fn read_extent_fields(
    reader: &mut BinaryReader<'_>,
) -> Result<(u8, SlabRef, u32, u32, u32, ContentId)> {
    Ok((
        reader.read_u8()?,
        SlabRef::from_bytes(reader.read_bytes()?)?,
        reader.read_u32_be()?,
        reader.read_u32_be()?,
        reader.read_u32_be()?,
        ContentId(reader.read_bytes::<32>()?),
    ))
}

/// Compact content-addressed descriptor stored in metadata B+Trees instead of bulk bytes.
///
/// Non-delta extents (`Zero`, `Raw`, `Zstd`) encode into 85 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtentPtr {
    pub content_id: ContentId,
    pub slab_id: SlabRef,
    pub byte_offset: u32,
    pub stored_len: u32,
    pub raw_len: u32,
    pub codec: Codec,
    pub delta_base: Option<BasePtr>,
}

impl ExtentPtr {
    /// Canonical zero-byte sentinel for empty/all-zero ranges (`0` stored bytes).
    pub const ZERO_EXTENT: Self = Self {
        content_id: ContentId::ZERO,
        slab_id: SlabRef::ZERO,
        byte_offset: 0,
        stored_len: 0,
        raw_len: 0,
        codec: Codec::Zero,
        delta_base: None,
    };

    /// Construct a canonical all-zero extent descriptor for `raw_len` bytes (`0` stored bytes).
    pub fn zero(raw_len: u32) -> Self {
        if raw_len == 0 {
            return Self::ZERO_EXTENT;
        }
        Self {
            content_id: ContentId::of_zeros(raw_len),
            slab_id: SlabRef::ZERO,
            byte_offset: 0,
            stored_len: 0,
            raw_len,
            codec: Codec::Zero,
            delta_base: None,
        }
    }

    /// Exact binary encoded byte length of this [`ExtentPtr`].
    pub const fn encoded_len(&self) -> usize {
        if self.delta_base.is_some() {
            PTR_DELTA_BYTES
        } else {
            PTR_INLINE_BYTES
        }
    }

    /// Attempt to convert this extent into a [`BasePtr`]; returns `None` for `Zero` and `Delta`,
    /// enforcing `Depth == 1` structurally.
    pub const fn as_base(&self) -> Option<BasePtr> {
        let codec = match self.codec {
            Codec::Raw => BaseCodec::Raw,
            Codec::Zstd => BaseCodec::Zstd,
            Codec::Zero | Codec::Delta => return None,
        };
        Some(BasePtr {
            content_id: self.content_id,
            slab_id: self.slab_id,
            byte_offset: self.byte_offset,
            stored_len: self.stored_len,
            raw_len: self.raw_len,
            codec,
        })
    }

    /// Validate structural invariants of this descriptor.
    pub fn validate(&self) -> Result<()> {
        match self.codec {
            Codec::Zero => {
                if !self.slab_id.is_zero()
                    || self.byte_offset != 0
                    || self.stored_len != 0
                    || self.delta_base.is_some()
                    || (self.raw_len == 0 && self.content_id != ContentId::ZERO)
                {
                    return Err(Error::Corruption(
                        "Codec::Zero extent violates canonical invariants".into(),
                    ));
                }
            }
            Codec::Raw | Codec::Zstd => {
                if self.delta_base.is_some() {
                    return Err(Error::Corruption(
                        "non-delta extent cannot carry delta_base".into(),
                    ));
                }
                validate_stored_extent(
                    self.slab_id,
                    self.byte_offset,
                    self.stored_len,
                    self.raw_len,
                    self.codec == Codec::Raw,
                )?;
            }
            Codec::Delta => {
                validate_stored_extent(
                    self.slab_id,
                    self.byte_offset,
                    self.stored_len,
                    self.raw_len,
                    false,
                )?;
                self.delta_base
                    .as_ref()
                    .ok_or_else(|| Error::Corruption("Codec::Delta extent missing BasePtr".into()))?
                    .validate()?;
            }
        }
        Ok(())
    }

    /// Append this descriptor directly into `out` protected by `Magic::SlabExtentPtr` and a
    /// 4-byte BLAKE3 integrity tag, returning the number of bytes written (`0` intermediate allocs).
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<usize> {
        self.validate()?;
        let total_len = self.encoded_len();
        out.reserve(total_len);
        let start = out.len();
        out.extend_from_slice(&Magic::SlabExtentPtr.as_4());
        write_extent_fields(
            out,
            self.codec as u8,
            self.slab_id,
            self.byte_offset,
            self.stored_len,
            self.raw_len,
            self.content_id,
        );
        if let Some(base) = &self.delta_base {
            write_extent_fields(
                out,
                base.codec as u8,
                base.slab_id,
                base.byte_offset,
                base.stored_len,
                base.raw_len,
                base.content_id,
            );
        }
        let digest = ChunkId::from_bytes(&out[start..]);
        out.extend_from_slice(&digest.0[..4]);
        debug_assert_eq!(out.len() - start, total_len);
        Ok(total_len)
    }

    /// Encode this descriptor into its deterministic fixed-size binary representation
    /// protected by `Magic::SlabExtentPtr` and a 4-byte BLAKE3 integrity tag.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decode and verify an [`ExtentPtr`] fail-closed with [`Error::Corruption`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PTR_INLINE_BYTES && bytes.len() != PTR_DELTA_BYTES {
            return Err(Error::Corruption("invalid ExtentPtr byte length".into()));
        }
        let (body, tag) = bytes.split_at(bytes.len() - 4);
        if !model::crypto::ct_eq(tag, &ChunkId::from_bytes(body).0[..4]) {
            return Err(Error::Corruption(
                "ExtentPtr failed BLAKE3 integrity tag check".into(),
            ));
        }

        let mut reader = BinaryReader::new(body, "ExtentPtr");
        reader.expect_magic(&Magic::SlabExtentPtr.as_4())?;
        let (codec_raw, slab_id, byte_offset, stored_len, raw_len, content_id) =
            read_extent_fields(&mut reader)?;
        let codec = Codec::from_u8(codec_raw)
            .ok_or_else(|| Error::Corruption("unknown Codec in ExtentPtr".into()))?;
        let delta_base = match (codec, bytes.len()) {
            (Codec::Delta, PTR_DELTA_BYTES) => {
                let (base_codec_raw, slab_id, byte_offset, stored_len, raw_len, content_id) =
                    read_extent_fields(&mut reader)?;
                let codec = BaseCodec::from_u8(base_codec_raw)
                    .ok_or_else(|| Error::Corruption("invalid Depth-1 BasePtr codec".into()))?;
                Some(BasePtr {
                    content_id,
                    slab_id,
                    byte_offset,
                    stored_len,
                    raw_len,
                    codec,
                })
            }
            (Codec::Delta, _) | (_, PTR_DELTA_BYTES) => {
                return Err(Error::Corruption(
                    "ExtentPtr length does not match Codec".into(),
                ));
            }
            _ => None,
        };
        reader.finish()?;

        let ptr = Self {
            content_id,
            slab_id,
            byte_offset,
            stored_len,
            raw_len,
            codec,
            delta_base,
        };
        ptr.validate()?;
        Ok(ptr)
    }
}
