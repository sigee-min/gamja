//! Checked sequential binary writer with explicit endianness and bounded length prefixes.

use super::{Encode, Endian, checked_u8_len, checked_u16_len, checked_u32_len};
use crate::{Error, Result};

/// Checked sequential binary writer with explicit endianness and bounded length prefixes.
#[derive(Clone, Debug, Default)]
pub struct BinaryWriter {
    buf: Vec<u8>,
}

impl BinaryWriter {
    /// Create an empty writer.
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create an empty writer preallocated for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Wrap an existing buffer, appending subsequent writes to its tail.
    pub const fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf }
    }

    /// Borrow the bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Borrow the underlying byte buffer mutably for zero-copy inline sub-encoders.
    pub fn as_mut_vec(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when no bytes have been written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consume the writer and return the underlying byte buffer.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Append raw bytes verbatim.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Write a single byte.
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// Write a strict boolean byte (`0` for `false`, `1` for `true`).
    pub fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    /// Write a `u16` using explicit `endian` byte order.
    pub fn write_u16(&mut self, value: u16, endian: Endian) {
        match endian {
            Endian::Big => self.write_u16_be(value),
            Endian::Little => self.write_u16_le(value),
        }
    }

    /// Write a big-endian `u16`.
    pub fn write_u16_be(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u16`.
    pub fn write_u16_le(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a `u32` using explicit `endian` byte order.
    pub fn write_u32(&mut self, value: u32, endian: Endian) {
        match endian {
            Endian::Big => self.write_u32_be(value),
            Endian::Little => self.write_u32_le(value),
        }
    }

    /// Write a big-endian `u32`.
    pub fn write_u32_be(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u32`.
    pub fn write_u32_le(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a `u64` using explicit `endian` byte order.
    pub fn write_u64(&mut self, value: u64, endian: Endian) {
        match endian {
            Endian::Big => self.write_u64_be(value),
            Endian::Little => self.write_u64_le(value),
        }
    }

    /// Write a big-endian `u64`.
    pub fn write_u64_be(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u64`.
    pub fn write_u64_le(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a `u128` using explicit `endian` byte order.
    pub fn write_u128(&mut self, value: u128, endian: Endian) {
        match endian {
            Endian::Big => self.write_u128_be(value),
            Endian::Little => self.write_u128_le(value),
        }
    }

    /// Write a big-endian `u128`.
    pub fn write_u128_be(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u128`.
    pub fn write_u128_le(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn check_write_len(len: usize, max_len: usize, field: &'static str) -> Result<()> {
        if len > max_len {
            return Err(Error::invalid_input(
                field,
                format!("length {len} exceeds bound {max_len}"),
            ));
        }
        Ok(())
    }

    /// Write a bounded `u8` length after enforcing `len <= max_len` and [`checked_u8_len`].
    pub fn write_len_u8(&mut self, len: usize, max_len: usize, field: &'static str) -> Result<u8> {
        Self::check_write_len(len, max_len, field)?;
        let wire = checked_u8_len(len, field)?;
        self.write_u8(wire);
        Ok(wire)
    }

    /// Write a bounded `u16` length after enforcing `len <= max_len` and [`checked_u16_len`].
    pub fn write_len_u16(
        &mut self,
        len: usize,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<u16> {
        Self::check_write_len(len, max_len, field)?;
        let wire = checked_u16_len(len, field)?;
        self.write_u16(wire, endian);
        Ok(wire)
    }

    /// Write a bounded `u32` length after enforcing `len <= max_len` and [`checked_u32_len`].
    pub fn write_len_u32(
        &mut self,
        len: usize,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<u32> {
        Self::check_write_len(len, max_len, field)?;
        let wire = checked_u32_len(len, field)?;
        self.write_u32(wire, endian);
        Ok(wire)
    }

    /// Write a `u8`-length-prefixed byte slice bounded by `max_len`.
    pub fn write_bytes_u8(
        &mut self,
        bytes: &[u8],
        max_len: usize,
        field: &'static str,
    ) -> Result<()> {
        self.write_len_u8(bytes.len(), max_len, field)?;
        self.write_bytes(bytes);
        Ok(())
    }

    /// Write a `u16`-length-prefixed byte slice bounded by `max_len`.
    pub fn write_bytes_u16(
        &mut self,
        bytes: &[u8],
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_len_u16(bytes.len(), max_len, field, endian)?;
        self.write_bytes(bytes);
        Ok(())
    }

    /// Write a `u32`-length-prefixed byte slice bounded by `max_len`.
    pub fn write_bytes_u32(
        &mut self,
        bytes: &[u8],
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_len_u32(bytes.len(), max_len, field, endian)?;
        self.write_bytes(bytes);
        Ok(())
    }

    /// Write a `u16`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn write_str_u16(
        &mut self,
        value: &str,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_bytes_u16(value.as_bytes(), max_len, field, endian)
    }

    /// Write a `u32`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn write_str_u32(
        &mut self,
        value: &str,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_bytes_u32(value.as_bytes(), max_len, field, endian)
    }

    /// Write a strict `0`/`1`-tagged optional value (`0` for `None`, `1` + payload for `Some`).
    pub fn write_opt<T>(
        &mut self,
        value: Option<T>,
        encode: impl FnOnce(&mut Self, T) -> Result<()>,
    ) -> Result<()> {
        match value {
            None => {
                self.write_u8(0);
                Ok(())
            }
            Some(item) => {
                self.write_u8(1);
                encode(self, item)
            }
        }
    }

    /// Write an optional `u16`-length-prefixed UTF-8 string (`0` for `None`, `1` + string for `Some`).
    pub fn write_opt_str_u16(
        &mut self,
        value: Option<&str>,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_opt(value, |w, text| {
            w.write_str_u16(text, max_len, field, endian)
        })
    }

    /// Write an optional `u32`-length-prefixed UTF-8 string (`0` for `None`, `1` + string for `Some`).
    pub fn write_opt_str_u32(
        &mut self,
        value: Option<&str>,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_opt(value, |w, text| {
            w.write_str_u32(text, max_len, field, endian)
        })
    }

    /// Encode any [`Encode`] value into this writer.
    pub fn write<T: Encode + ?Sized>(&mut self, value: &T) -> Result<()> {
        value.encode(self)
    }
}
