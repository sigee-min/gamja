//! Zero-panic fixed-width integer readers, [`ByteCursor`], checked length casts,
//! [`Endian`] byte-order tag, and sealed BLAKE3 frame primitives.

use crate::{Error, Result};

/// Byte length of the trailing BLAKE3 checksum in a sealed frame.
pub const BLAKE3_TRAILER_LEN: usize = 32;

/// Convert a `usize` wire length to `u8`, failing closed with [`Error::InvalidArgument`] on overflow.
#[inline]
pub fn checked_u8_len(len: usize, field: &'static str) -> Result<u8> {
    u8::try_from(len).map_err(|_| {
        Error::invalid_input(field, format!("length {len} exceeds u8::MAX ({})", u8::MAX))
    })
}

/// Convert a `usize` wire length to `u16`, failing closed with [`Error::InvalidArgument`] on overflow.
#[inline]
pub fn checked_u16_len(len: usize, field: &'static str) -> Result<u16> {
    u16::try_from(len).map_err(|_| {
        Error::invalid_input(
            field,
            format!("length {len} exceeds u16::MAX ({})", u16::MAX),
        )
    })
}

/// Convert a `usize` wire length to `u32`, failing closed with [`Error::InvalidArgument`] on overflow.
#[inline]
pub fn checked_u32_len(len: usize, field: &'static str) -> Result<u32> {
    u32::try_from(len).map_err(|_| {
        Error::invalid_input(
            field,
            format!("length {len} exceeds u32::MAX ({})", u32::MAX),
        )
    })
}

/// Seal `magic || body` with a trailing 32-byte BLAKE3 checksum over `magic || body`.
pub fn seal_blake3_frame(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let Ok(frame) = seal_blake3_frame_with::<std::convert::Infallible>(magic, body.len(), |out| {
        out.extend_from_slice(body);
        Ok(())
    });
    frame
}

/// Build and seal a `magic || body || 32-byte BLAKE3` frame in a single allocation.
pub fn seal_blake3_frame_with<E>(
    magic: &[u8],
    body_len_hint: usize,
    write_body: impl FnOnce(&mut Vec<u8>) -> std::result::Result<(), E>,
) -> std::result::Result<Vec<u8>, E> {
    seal_blake3_frame_with_prefix(&[], magic, body_len_hint, write_body)
}

pub(super) fn seal_blake3_frame_with_prefix<E>(
    prefix: &[u8],
    magic: &[u8],
    body_len_hint: usize,
    write_body: impl FnOnce(&mut Vec<u8>) -> std::result::Result<(), E>,
) -> std::result::Result<Vec<u8>, E> {
    let mut out = Vec::with_capacity(
        prefix
            .len()
            .saturating_add(magic.len())
            .saturating_add(body_len_hint)
            .saturating_add(BLAKE3_TRAILER_LEN),
    );
    out.extend_from_slice(prefix);
    out.extend_from_slice(magic);
    write_body(&mut out)?;
    let digest = blake3::hash(&out[prefix.len()..]);
    out.extend_from_slice(digest.as_bytes());
    Ok(out)
}

/// Verify a `magic || body || 32-byte BLAKE3` frame and return the `body` slice after `magic`.
pub fn verify_blake3_frame<'a>(
    bytes: &'a [u8],
    magic: &[u8],
    min_body_len: usize,
) -> Result<&'a [u8]> {
    let min_len = magic
        .len()
        .checked_add(min_body_len)
        .and_then(|n| n.checked_add(BLAKE3_TRAILER_LEN))
        .ok_or_else(|| Error::corruption("sealed frame minimum length overflow"))?;
    if bytes.len() < min_len {
        return Err(Error::corruption("truncated sealed frame payload"));
    }
    if &bytes[..magic.len()] != magic {
        return Err(Error::corruption("invalid sealed frame magic header"));
    }
    let split = bytes.len() - BLAKE3_TRAILER_LEN;
    let (payload, trailer) = bytes.split_at(split);
    if blake3::hash(payload).as_bytes() != trailer {
        return Err(Error::corruption("sealed frame BLAKE3 checksum mismatch"));
    }
    Ok(&payload[magic.len()..])
}

/// Read an exact-length `[u8; N]` array from `bytes`, returning `Error::Corruption` on mismatch.
pub fn read_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| Error::corruption("unexpected byte slice length"))
}

/// Read a big-endian `u16` from an exact 2-byte slice.
pub fn read_u16_be(bytes: &[u8]) -> Result<u16> {
    read_bytes::<2>(bytes).map(u16::from_be_bytes)
}

/// Read a little-endian `u16` from an exact 2-byte slice.
pub fn read_u16_le(bytes: &[u8]) -> Result<u16> {
    read_bytes::<2>(bytes).map(u16::from_le_bytes)
}

/// Read a big-endian `u32` from an exact 4-byte slice.
pub fn read_u32_be(bytes: &[u8]) -> Result<u32> {
    read_bytes::<4>(bytes).map(u32::from_be_bytes)
}

/// Read a little-endian `u32` from an exact 4-byte slice.
pub fn read_u32_le(bytes: &[u8]) -> Result<u32> {
    read_bytes::<4>(bytes).map(u32::from_le_bytes)
}

/// Read a big-endian `u64` from an exact 8-byte slice.
pub fn read_u64_be(bytes: &[u8]) -> Result<u64> {
    read_bytes::<8>(bytes).map(u64::from_be_bytes)
}

/// Read a little-endian `u64` from an exact 8-byte slice.
pub fn read_u64_le(bytes: &[u8]) -> Result<u64> {
    read_bytes::<8>(bytes).map(u64::from_le_bytes)
}

/// Read a big-endian `u128` from an exact 16-byte slice.
pub fn read_u128_be(bytes: &[u8]) -> Result<u128> {
    read_bytes::<16>(bytes).map(u128::from_be_bytes)
}

/// Sequential zero-panic cursor over an immutable byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ByteCursor<'a> {
    bytes: &'a [u8],
}

impl<'a> ByteCursor<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub const fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Consume `len` bytes from the front of the cursor.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let Some((head, rest)) = self.bytes.split_at_checked(len) else {
            return Err(Error::corruption("truncated encoded payload"));
        };
        self.bytes = rest;
        Ok(head)
    }

    /// Consume an exact `N`-byte array from the front of the cursor.
    pub fn read_bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        read_bytes(self.read_slice(N)?)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        self.read_bytes::<1>().map(|[byte]| byte)
    }

    pub fn read_u16_be(&mut self) -> Result<u16> {
        self.read_bytes::<2>().map(u16::from_be_bytes)
    }

    pub fn read_u16_le(&mut self) -> Result<u16> {
        self.read_bytes::<2>().map(u16::from_le_bytes)
    }

    pub fn read_u32_be(&mut self) -> Result<u32> {
        self.read_bytes::<4>().map(u32::from_be_bytes)
    }

    pub fn read_u32_le(&mut self) -> Result<u32> {
        self.read_bytes::<4>().map(u32::from_le_bytes)
    }

    pub fn read_u64_be(&mut self) -> Result<u64> {
        self.read_bytes::<8>().map(u64::from_be_bytes)
    }

    pub fn read_u64_le(&mut self) -> Result<u64> {
        self.read_bytes::<8>().map(u64::from_le_bytes)
    }

    pub fn read_u128_be(&mut self) -> Result<u128> {
        self.read_bytes::<16>().map(u128::from_be_bytes)
    }

    pub fn read_str(&mut self, len: usize) -> Result<&'a str> {
        std::str::from_utf8(self.read_slice(len)?)
            .map_err(|_| Error::corruption("invalid UTF-8 payload"))
    }

    /// Verify that no trailing bytes remain in the cursor.
    pub fn finish(self) -> Result<()> {
        if !self.bytes.is_empty() {
            return Err(Error::corruption("trailing bytes in encoded payload"));
        }
        Ok(())
    }
}

/// Explicit byte order for checked binary codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    /// Network / big-endian byte order.
    Big,
    /// Little-endian byte order.
    Little,
}

/// Compute the exclusive lexicographical upper bound for all byte keys starting with `prefix`.
///
/// Returns `None` when `prefix` is empty or consists solely of `0xFF` bytes.
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let idx = prefix.iter().rposition(|&b| b != u8::MAX)?;
    let mut end = Vec::with_capacity(idx + 1);
    end.extend_from_slice(&prefix[..=idx]);
    end[idx] += 1;
    Some(end)
}
