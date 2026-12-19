//! Wire sinks, bounded byte input, codec configuration, markers, and Serde error bridge.

use bytes::Bytes;
use model::{Error, Result, binary::Endian};
use serde::{de, ser};
use std::fmt;

pub(super) const U8_SEQ_MARKER: &str = "\0gamja_u8_seq";
pub(super) const U32_STR_MARKER: &str = "\0gamja_u32_str";
pub(super) const U16_MAP_MARKER: &str = "\0gamja_u16_map";
pub(super) const STR_63_MARKER: &str = "\0gamja_str_63";

/// Output sink shared by byte-emitting encoders (`Vec<u8>`) and zero-allocation sizers (`usize`).
pub trait WireSink {
    fn append_wire(&mut self, bytes: &[u8]);
    #[inline]
    fn push_wire(&mut self, byte: u8) {
        self.append_wire(&[byte]);
    }
    fn reserve_wire(&mut self, _additional: usize) {}
}

impl WireSink for Vec<u8> {
    #[inline]
    fn append_wire(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
    #[inline]
    fn push_wire(&mut self, byte: u8) {
        self.push(byte);
    }
    #[inline]
    fn reserve_wire(&mut self, additional: usize) {
        self.reserve(additional);
    }
}

impl WireSink for usize {
    #[inline]
    fn append_wire(&mut self, bytes: &[u8]) {
        *self += bytes.len();
    }
    #[inline]
    fn push_wire(&mut self, _byte: u8) {
        *self += 1;
    }
}

/// Zero-copy contiguous or chunked byte input cursor.
#[derive(Clone, Copy)]
pub struct WireInput<'a> {
    pub(super) head: &'a [u8],
    chunks: &'a [Bytes],
    remaining: usize,
}

impl<'a> WireInput<'a> {
    pub const fn from_slice(head: &'a [u8]) -> Self {
        Self {
            head,
            chunks: &[],
            remaining: head.len(),
        }
    }

    pub fn from_chunks(chunks: &'a [Bytes]) -> Result<Self> {
        let remaining = chunks
            .iter()
            .try_fold(0usize, |n, chunk| n.checked_add(chunk.len()))
            .ok_or_else(|| Error::corruption("wire frame size overflow"))?;
        Ok(Self {
            head: &[],
            chunks,
            remaining,
        })
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.remaining
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.remaining == 0
    }

    #[inline]
    pub fn remaining_slice(&self) -> Option<&'a [u8]> {
        self.chunks.is_empty().then_some(self.head)
    }

    pub fn read_into(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            if self.head.is_empty() {
                let (chunk, tail) = self
                    .chunks
                    .split_first()
                    .ok_or_else(|| Error::corruption("truncated wire frame"))?;
                self.head = chunk;
                self.chunks = tail;
                continue;
            }
            let n = self.head.len().min(out.len());
            out[..n].copy_from_slice(&self.head[..n]);
            self.head = &self.head[n..];
            self.remaining -= n;
            out = &mut out[n..];
        }
        Ok(())
    }

    #[inline]
    pub fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        if let Some(head) = self.try_take_borrowed(N) {
            out.copy_from_slice(head);
        } else {
            self.read_into(&mut out)?;
        }
        Ok(out)
    }

    pub fn read_vec(&mut self, len: usize) -> Result<Vec<u8>> {
        if let Some(head) = self.try_take_borrowed(len) {
            return Ok(head.to_vec());
        }
        let mut out = vec![0; len];
        self.read_into(&mut out)?;
        Ok(out)
    }

    #[inline]
    pub(super) fn try_take_borrowed(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.head.split_at_checked(len)?;
        self.head = rest;
        self.remaining -= len;
        Some(head)
    }
}

impl<'a> From<&'a [u8]> for WireInput<'a> {
    fn from(head: &'a [u8]) -> Self {
        Self::from_slice(head)
    }
}

/// Length prefix width for strings, byte slices, sequences, and maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LenWidth {
    U8,
    U16,
    U32,
}

/// Wire layout and fail-closed safety bounds for one binary codec family.
#[derive(Clone, Copy, Debug)]
pub struct WireConfig {
    pub endian: Endian,
    pub str_len: LenWidth,
    pub seq_len: LenWidth,
    pub max_str_bytes: usize,
    pub max_bytes: usize,
    pub max_seq_len: usize,
    pub max_depth: usize,
    pub reject_non_finite_floats: bool,
    pub label: &'static str,
}

impl WireConfig {
    #[inline]
    pub(super) fn apply_marker(&mut self, name: &'static str) {
        match name {
            U8_SEQ_MARKER => self.seq_len = LenWidth::U8,
            U32_STR_MARKER => self.str_len = LenWidth::U32,
            U16_MAP_MARKER => self.seq_len = LenWidth::U16,
            STR_63_MARKER => self.max_str_bytes = 63,
            _ => {}
        }
    }
}

/// Serde error bridge preserving [`model::Error`] variants without stringifying.
#[derive(Debug)]
pub struct WireError(pub Box<Error>);

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for WireError {}
impl From<Error> for WireError {
    #[cold]
    #[inline(never)]
    fn from(err: Error) -> Self {
        Self(Box::new(err))
    }
}
impl ser::Error for WireError {
    #[cold]
    #[inline(never)]
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(Box::new(Error::InvalidArgument(msg.to_string().into())))
    }
}
impl de::Error for WireError {
    #[cold]
    #[inline(never)]
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(Box::new(Error::Corruption(msg.to_string().into())))
    }
}

pub(super) type WResult<T> = std::result::Result<T, WireError>;
