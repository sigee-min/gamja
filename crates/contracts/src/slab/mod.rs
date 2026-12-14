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
pub mod guard;
mod port;
pub mod publication;
pub mod release_intent;
pub mod roots;

pub use guard::{ScopedSlabWrite, StagedExtents};
pub use port::*;
pub use roots::{
    ExtentRootDomain, ExtentRootRegistry, ExtentRootSink, ExtentRootVisitor, TracedExtentRoot,
};

/// Maximum logical plaintext chunk size accepted for non-zero slab extents (`1 MiB`).
pub const MAX_CHUNK_BYTES: u32 = 1024 * 1024;

/// Maximum logical size of one `64 MiB` slab segment (`u32` offset space).
pub const SLAB_BYTES: u32 = 64 * 1024 * 1024;

/// Encoded byte length of a non-delta inline [`ExtentPtr`] (`<= 64` bytes).
pub const PTR_INLINE_BYTES: usize = 61;

/// Encoded byte length of a `Depth-1` delta [`ExtentPtr`].
pub const PTR_DELTA_BYTES: usize = 114;

/// Monotonic slab segment identifier (`0` reserved for `ZERO_EXTENT`).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct SlabId(pub u64);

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
    pub slab_id: SlabId,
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
        if self.slab_id.is_zero() {
            return Err(Error::Corruption(
                "delta base slab_id must be nonzero".into(),
            ));
        }
        if self.raw_len == 0 || self.raw_len > MAX_CHUNK_BYTES {
            return Err(Error::Corruption(
                "delta base raw_len out of valid bounds".into(),
            ));
        }
        if self.stored_len == 0 || self.stored_len > MAX_CHUNK_BYTES {
            return Err(Error::Corruption(
                "delta base stored_len out of valid bounds".into(),
            ));
        }
        if self.codec == BaseCodec::Raw && self.stored_len != self.raw_len {
            return Err(Error::Corruption(
                "delta base Raw codec requires stored_len == raw_len".into(),
            ));
        }
        if self
            .byte_offset
            .checked_add(self.stored_len)
            .is_none_or(|end| end > SLAB_BYTES)
        {
            return Err(Error::Corruption(
                "delta base range exceeds slab segment capacity".into(),
            ));
        }
        Ok(())
    }
}

/// Compact content-addressed descriptor stored in metadata B+Trees instead of bulk bytes.
///
/// Non-delta extents (`Zero`, `Raw`, `Zstd`) encode into 61 bytes (`<= 64` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtentPtr {
    pub content_id: ContentId,
    pub slab_id: SlabId,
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
        slab_id: SlabId::ZERO,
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
            slab_id: SlabId::ZERO,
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
                {
                    return Err(Error::Corruption(
                        "Codec::Zero extent has noncanonical slab location or base".into(),
                    ));
                }
                if self.raw_len == 0 && self.content_id != ContentId::ZERO {
                    return Err(Error::Corruption(
                        "zero-length ZERO_EXTENT must carry ContentId::ZERO".into(),
                    ));
                }
            }
            Codec::Raw => {
                if self.slab_id.is_zero()
                    || self.raw_len == 0
                    || self.raw_len > MAX_CHUNK_BYTES
                    || self.stored_len != self.raw_len
                    || self.delta_base.is_some()
                {
                    return Err(Error::Corruption(
                        "Codec::Raw extent violates length or delta invariants".into(),
                    ));
                }
                self.validate_range()?;
            }
            Codec::Zstd => {
                if self.slab_id.is_zero()
                    || self.raw_len == 0
                    || self.raw_len > MAX_CHUNK_BYTES
                    || self.stored_len == 0
                    || self.stored_len > MAX_CHUNK_BYTES
                    || self.delta_base.is_some()
                {
                    return Err(Error::Corruption(
                        "Codec::Zstd extent violates length or delta invariants".into(),
                    ));
                }
                self.validate_range()?;
            }
            Codec::Delta => {
                if self.slab_id.is_zero()
                    || self.raw_len == 0
                    || self.raw_len > MAX_CHUNK_BYTES
                    || self.stored_len == 0
                    || self.stored_len > MAX_CHUNK_BYTES
                {
                    return Err(Error::Corruption(
                        "Codec::Delta extent violates length bounds".into(),
                    ));
                }
                self.validate_range()?;
                let base = self.delta_base.as_ref().ok_or_else(|| {
                    Error::Corruption("Codec::Delta extent missing BasePtr".into())
                })?;
                base.validate()?;
            }
        }
        Ok(())
    }

    fn validate_range(&self) -> Result<()> {
        if self
            .byte_offset
            .checked_add(self.stored_len)
            .is_none_or(|end| end > SLAB_BYTES)
        {
            return Err(Error::Corruption(
                "ExtentPtr byte range exceeds slab segment capacity".into(),
            ));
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
        out.push(self.codec as u8);
        out.extend_from_slice(&self.slab_id.0.to_be_bytes());
        out.extend_from_slice(&self.byte_offset.to_be_bytes());
        out.extend_from_slice(&self.stored_len.to_be_bytes());
        out.extend_from_slice(&self.raw_len.to_be_bytes());
        out.extend_from_slice(&self.content_id.0);
        if let Some(base) = &self.delta_base {
            out.push(base.codec as u8);
            out.extend_from_slice(&base.slab_id.0.to_be_bytes());
            out.extend_from_slice(&base.byte_offset.to_be_bytes());
            out.extend_from_slice(&base.stored_len.to_be_bytes());
            out.extend_from_slice(&base.raw_len.to_be_bytes());
            out.extend_from_slice(&base.content_id.0);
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
        let split = bytes.len() - 4;
        let (body, tag) = bytes.split_at(split);
        let expected_tag = ChunkId::from_bytes(body);
        if !model::crypto::ct_eq(tag, &expected_tag.0[..4]) {
            return Err(Error::Corruption(
                "ExtentPtr failed BLAKE3 integrity tag check".into(),
            ));
        }

        let mut reader = BinaryReader::new(body, "ExtentPtr");
        reader.expect_magic(&Magic::SlabExtentPtr.as_4())?;
        let codec_raw = reader.read_u8()?;
        let codec = Codec::from_u8(codec_raw)
            .ok_or_else(|| Error::Corruption("unknown Codec in ExtentPtr".into()))?;
        let slab_id = SlabId(reader.read_u64_be()?);
        let byte_offset = reader.read_u32_be()?;
        let stored_len = reader.read_u32_be()?;
        let raw_len = reader.read_u32_be()?;
        let content_id = ContentId(reader.read_bytes::<32>()?);

        let delta_base = match (codec, bytes.len()) {
            (Codec::Delta, PTR_DELTA_BYTES) => {
                let base_codec_raw = reader.read_u8()?;
                let base_codec = BaseCodec::from_u8(base_codec_raw)
                    .ok_or_else(|| Error::Corruption("invalid Depth-1 BasePtr codec".into()))?;
                let base_slab_id = SlabId(reader.read_u64_be()?);
                let base_byte_offset = reader.read_u32_be()?;
                let base_stored_len = reader.read_u32_be()?;
                let base_raw_len = reader.read_u32_be()?;
                let base_content_id = ContentId(reader.read_bytes::<32>()?);
                Some(BasePtr {
                    content_id: base_content_id,
                    slab_id: base_slab_id,
                    byte_offset: base_byte_offset,
                    stored_len: base_stored_len,
                    raw_len: base_raw_len,
                    codec: base_codec,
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

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn extent_ptr_codec_contract_and_size_bounds() {
        let zero = ExtentPtr::ZERO_EXTENT;
        assert_eq!(zero.encode().unwrap().len(), PTR_INLINE_BYTES);
        const { assert!(PTR_INLINE_BYTES <= 64) };

        let zero_64k = ExtentPtr::zero(65_536);
        assert_eq!(
            zero_64k.content_id,
            ContentId::from_bytes(&vec![0u8; 65_536])
        );

        let raw_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"hello-slab"),
            slab_id: SlabId(7),
            byte_offset: 4096,
            stored_len: 10,
            raw_len: 10,
            codec: Codec::Raw,
            delta_base: None,
        };
        let zstd_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"compressed-slab"),
            slab_id: SlabId(9),
            byte_offset: 8192,
            stored_len: 512,
            raw_len: 4096,
            codec: Codec::Zstd,
            delta_base: None,
        };
        let base = zstd_ptr
            .as_base()
            .expect("Zstd extent must be usable as Depth-1 base");
        let delta_ptr = ExtentPtr {
            content_id: ContentId::from_bytes(b"delta-child"),
            slab_id: SlabId(10),
            byte_offset: 0,
            stored_len: 64,
            raw_len: 4096,
            codec: Codec::Delta,
            delta_base: Some(base),
        };
        // Depth-2 chaining is structurally impossible at the type level.
        assert!(delta_ptr.as_base().is_none());
        assert!(zero.as_base().is_none());

        for sample in [&zero, &zero_64k, &raw_ptr, &zstd_ptr, &delta_ptr] {
            assert_codec_contract(sample, ExtentPtr::encode, ExtentPtr::decode);
            assert_rejects_legacy_json(ExtentPtr::decode);
        }
    }
}
