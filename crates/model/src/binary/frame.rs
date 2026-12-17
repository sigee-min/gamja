//! Reusable BLAKE3-verified length-prefixed framed-log scan and tail-recovery primitives.

use super::{BLAKE3_TRAILER_LEN, checked_u32_len, read_bytes, read_u32_le};
use crate::{Error, Result};
use std::fs::File;

const MAGIC_FRAME_LEN_BYTES: usize = 4;

/// Policy for handling incomplete or corrupt trailing frames during framed-log recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TailPolicy {
    /// Non-final sealed segment: any truncated or corrupt frame is fatal corruption.
    Strict,
    /// Active tail segment: truncate incomplete or corrupt tail frames cleanly on reopen.
    Truncate,
}

impl TailPolicy {
    /// Select the recovery policy for segment `segment_index` out of `segment_count`.
    #[inline]
    pub const fn for_segment_position(segment_index: usize, segment_count: usize) -> Self {
        if segment_index + 1 == segment_count {
            Self::Truncate
        } else {
            Self::Strict
        }
    }

    /// Return `true` when incomplete or corrupt trailing bytes may be truncated on reopen.
    #[inline]
    pub const fn allows_torn_tail(self) -> bool {
        matches!(self, Self::Truncate)
    }
}

/// Outcome of scanning one frame slot during framed-log recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameScanStep<H = ()> {
    /// Verified frame header/payload located; advance the scan cursor to `next_offset`.
    Frame {
        header: H,
        body_offset: u64,
        body_len: usize,
        next_offset: u64,
    },
    /// Incomplete or corrupt trailing bytes encountered under [`TailPolicy::Truncate`].
    TruncateTail { offset: u64 },
}

/// Decide how to handle a truncated or corrupt frame at `offset` under `policy`.
///
/// Under [`TailPolicy::Truncate`], returns [`FrameScanStep::TruncateTail`].
/// Under [`TailPolicy::Strict`], fails closed with [`Error::Corruption`].
#[inline]
pub fn on_tail<H>(
    policy: TailPolicy,
    offset: u64,
    corruption_message: impl Into<String>,
) -> Result<FrameScanStep<H>> {
    match policy {
        TailPolicy::Truncate => Ok(FrameScanStep::TruncateTail { offset }),
        TailPolicy::Strict => Err(Error::Corruption(std::borrow::Cow::Owned(
            corruption_message.into(),
        ))),
    }
}

/// Truncate `file` to `new_len` and flush both file data and inode size metadata durably.
pub fn truncate(file: &File, new_len: u64) -> Result<()> {
    file.set_len(new_len)?;
    file.sync_all()?;
    Ok(())
}

/// Compute the 32-byte BLAKE3 checksum over `header_prefix || body`.
#[inline]
pub fn checksum(header_prefix: &[u8], body: &[u8]) -> [u8; BLAKE3_TRAILER_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(header_prefix);
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

/// Verify that `expected` equals the BLAKE3 checksum over `header_prefix || body`.
#[inline]
pub fn verify(header_prefix: &[u8], body: &[u8], expected: &[u8; BLAKE3_TRAILER_LEN]) -> bool {
    checksum(header_prefix, body) == *expected
}

/// Byte length of a `magic || body_len(u32 LE) || blake3(32)` frame header.
#[inline]
pub const fn header_len(magic_len: usize) -> usize {
    magic_len + MAGIC_FRAME_LEN_BYTES + BLAKE3_TRAILER_LEN
}

/// Encode a BLAKE3-verified `magic || body_len(u32 LE) || checksum(32) || body` frame.
pub fn encode(
    magic: &[u8],
    body: &[u8],
    max_body_len: usize,
    field: &'static str,
) -> Result<Vec<u8>> {
    if body.is_empty() || body.len() > max_body_len {
        return Err(Error::InvalidArgument(
            "framed log payload length outside permitted bound".into(),
        ));
    }
    let body_len = checked_u32_len(body.len(), field)?;
    let hdr_len = header_len(magic.len());
    let total_len = hdr_len
        .checked_add(body.len())
        .ok_or(Error::InvalidArgument(
            "framed log frame size overflow".into(),
        ))?;

    let mut frame = Vec::with_capacity(total_len);
    frame.extend_from_slice(magic);
    frame.extend_from_slice(&body_len.to_le_bytes());
    let sum = checksum(&frame, body);
    frame.extend_from_slice(&sum);
    frame.extend_from_slice(body);
    Ok(frame)
}

/// Scan and verify one `magic || body_len(u32 LE) || checksum(32) || body` frame from `raw[offset..]`.
///
/// Fails closed with [`Error::Corruption`] on offsets past the end of `raw`, non-magic data
/// (such as legacy JSON logs), or mid-file BLAKE3 mismatches. Defers torn-tail
/// header/body/checksum errors to [`on_tail`].
pub fn scan<'a>(
    raw: &'a [u8],
    offset: usize,
    magic: &[u8],
    max_body_len: usize,
    policy: TailPolicy,
) -> Result<FrameScanStep<&'a [u8]>> {
    let remaining = raw
        .len()
        .checked_sub(offset)
        .ok_or_else(|| Error::Corruption("framed log scan offset exceeds input length".into()))?;
    let hdr_len = header_len(magic.len());

    if remaining < magic.len() {
        if magic.starts_with(&raw[offset..]) {
            return on_tail(policy, offset as u64, "truncated framed log magic header");
        }
        return Err(Error::Corruption("invalid framed log magic".into()));
    }
    if &raw[offset..offset + magic.len()] != magic {
        return Err(Error::Corruption("invalid framed log magic".into()));
    }
    if remaining < hdr_len {
        return on_tail(policy, offset as u64, "truncated framed log header");
    }

    let len_start = offset + magic.len();
    let checksum_start = len_start + MAGIC_FRAME_LEN_BYTES;
    let body_len = read_u32_le(&raw[len_start..checksum_start])? as usize;
    let expected_checksum =
        read_bytes::<BLAKE3_TRAILER_LEN>(&raw[checksum_start..offset + hdr_len])?;
    if body_len == 0 || body_len > max_body_len {
        return Err(Error::Corruption(
            "invalid framed log body length in header".into(),
        ));
    }

    let frame_len = hdr_len
        .checked_add(body_len)
        .ok_or_else(|| Error::Corruption("framed log frame length overflow".into()))?;
    if frame_len > remaining {
        return on_tail(policy, offset as u64, "truncated framed log body");
    }

    let body_start = offset + hdr_len;
    let frame_end = offset + frame_len;
    let body = &raw[body_start..frame_end];
    if !verify(&raw[offset..checksum_start], body, &expected_checksum) {
        if frame_end == raw.len() {
            return on_tail(
                policy,
                offset as u64,
                "framed log tail BLAKE3 checksum mismatch",
            );
        }
        return Err(Error::Corruption(
            "framed log mid-file BLAKE3 checksum mismatch".into(),
        ));
    }

    Ok(FrameScanStep::Frame {
        header: body,
        body_offset: body_start as u64,
        body_len,
        next_offset: frame_end as u64,
    })
}

