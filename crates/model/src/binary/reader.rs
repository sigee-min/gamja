//! Checked sequential binary reader with explicit endianness, bounded lengths,
//! and contextual [`Error::Corruption`] diagnostics.

use super::{ByteCursor, Decode, Endian};
use crate::{Error, Result};

/// Checked sequential binary reader built on [`ByteCursor`] with explicit endianness,
/// bounded lengths, string/bytes bounds, and contextual [`Error::Corruption`] messages.
#[derive(Clone, Copy, Debug)]
pub struct BinaryReader<'a> {
    cursor: ByteCursor<'a>,
    label: &'static str,
}

impl<'a> BinaryReader<'a> {
    /// Create a reader over `bytes` tagged with `label` for corruption diagnostics.
    pub const fn new(bytes: &'a [u8], label: &'static str) -> Self {
        Self {
            cursor: ByteCursor::new(bytes),
            label,
        }
    }

    /// Borrow the unread suffix.
    pub const fn remaining(&self) -> &'a [u8] {
        self.cursor.remaining()
    }

    /// Number of unread bytes remaining.
    pub const fn len(&self) -> usize {
        self.cursor.len()
    }

    /// Returns `true` when all bytes have been consumed.
    pub const fn is_empty(&self) -> bool {
        self.cursor.is_empty()
    }

    fn corrupt(&self, detail: &str) -> Error {
        Error::Corruption(format!("corrupt {}: {detail}", self.label).into())
    }

    /// Consume `len` raw bytes, failing closed with [`Error::Corruption`] on truncation.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        self.cursor
            .read_slice(len)
            .map_err(|_| self.corrupt("truncated payload"))
    }

    /// Consume an exact `N`-byte array.
    pub fn read_bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.cursor
            .read_bytes::<N>()
            .map_err(|_| self.corrupt("truncated fixed-width field"))
    }

    /// Read and validate an exact magic byte prefix.
    pub fn expect_magic(&mut self, magic: &[u8]) -> Result<()> {
        let actual = self
            .cursor
            .read_slice(magic.len())
            .map_err(|_| self.corrupt("truncated magic header"))?;
        if actual != magic {
            return Err(self.corrupt("invalid magic header"));
        }
        Ok(())
    }

    /// Read and validate `magic`, then decode the trailing `u16` version in `endian` byte order.
    pub fn read_header(&mut self, magic: &[u8], endian: Endian) -> Result<u16> {
        self.expect_magic(magic)?;
        self.read_u16(endian)
    }

    /// Read a single byte.
    pub fn read_u8(&mut self) -> Result<u8> {
        self.cursor
            .read_u8()
            .map_err(|_| self.corrupt("truncated u8"))
    }

    /// Read a strict boolean byte (`0` => `false`, `1` => `true`; all other values fail closed).
    pub fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(Error::Corruption(
                format!("corrupt {}: invalid bool tag {other}", self.label).into(),
            )),
        }
    }

    /// Read a `u16` in explicit `endian` byte order.
    pub fn read_u16(&mut self, endian: Endian) -> Result<u16> {
        match endian {
            Endian::Big => self.read_u16_be(),
            Endian::Little => self.read_u16_le(),
        }
    }

    /// Read a big-endian `u16`.
    pub fn read_u16_be(&mut self) -> Result<u16> {
        self.cursor
            .read_u16_be()
            .map_err(|_| self.corrupt("truncated u16"))
    }

    /// Read a little-endian `u16`.
    pub fn read_u16_le(&mut self) -> Result<u16> {
        self.cursor
            .read_u16_le()
            .map_err(|_| self.corrupt("truncated u16"))
    }

    /// Read a `u32` in explicit `endian` byte order.
    pub fn read_u32(&mut self, endian: Endian) -> Result<u32> {
        match endian {
            Endian::Big => self.read_u32_be(),
            Endian::Little => self.read_u32_le(),
        }
    }

    /// Read a big-endian `u32`.
    pub fn read_u32_be(&mut self) -> Result<u32> {
        self.cursor
            .read_u32_be()
            .map_err(|_| self.corrupt("truncated u32"))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32_le(&mut self) -> Result<u32> {
        self.cursor
            .read_u32_le()
            .map_err(|_| self.corrupt("truncated u32"))
    }

    /// Read a `u64` in explicit `endian` byte order.
    pub fn read_u64(&mut self, endian: Endian) -> Result<u64> {
        match endian {
            Endian::Big => self.read_u64_be(),
            Endian::Little => self.read_u64_le(),
        }
    }

    /// Read a big-endian `u64`.
    pub fn read_u64_be(&mut self) -> Result<u64> {
        self.cursor
            .read_u64_be()
            .map_err(|_| self.corrupt("truncated u64"))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64_le(&mut self) -> Result<u64> {
        self.cursor
            .read_u64_le()
            .map_err(|_| self.corrupt("truncated u64"))
    }

    /// Read a big-endian `u128`.
    pub fn read_u128_be(&mut self) -> Result<u128> {
        self.cursor
            .read_u128_be()
            .map_err(|_| self.corrupt("truncated u128"))
    }

    /// Read a little-endian `u128`.
    pub fn read_u128_le(&mut self) -> Result<u128> {
        self.cursor
            .read_u128_le()
            .map_err(|_| self.corrupt("truncated u128"))
    }

    fn check_len(&self, len: usize, max_len: usize, field: &'static str) -> Result<usize> {
        if len > max_len {
            return Err(Error::Corruption(
                format!(
                    "corrupt {}: {field} length {len} exceeds bound {max_len}",
                    self.label
                )
                .into(),
            ));
        }
        Ok(len)
    }

    fn decode_utf8(&self, bytes: &'a [u8], field: &'static str) -> Result<&'a str> {
        std::str::from_utf8(bytes).map_err(|_| {
            Error::Corruption(format!("corrupt {}: invalid UTF-8 in {field}", self.label).into())
        })
    }

    /// Read a `u8` length and verify it does not exceed `max_len`.
    pub fn read_len_u8(&mut self, max_len: usize, field: &'static str) -> Result<usize> {
        let len = usize::from(self.read_u8()?);
        self.check_len(len, max_len, field)
    }

    /// Read a `u16` length and verify it does not exceed `max_len`.
    pub fn read_len_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<usize> {
        let len = usize::from(self.read_u16(endian)?);
        self.check_len(len, max_len, field)
    }

    /// Read a `u32` length and verify it fits in `usize` and does not exceed `max_len`.
    pub fn read_len_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<usize> {
        let raw = self.read_u32(endian)?;
        let len = usize::try_from(raw).map_err(|_| {
            Error::Corruption(
                format!(
                    "corrupt {}: {field} length {raw} exceeds platform usize",
                    self.label
                )
                .into(),
            )
        })?;
        self.check_len(len, max_len, field)
    }

    /// Read a `u8`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_bytes_u8(&mut self, max_len: usize, field: &'static str) -> Result<&'a [u8]> {
        let len = self.read_len_u8(max_len, field)?;
        self.read_slice(len)
    }

    /// Read a `u16`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_bytes_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a [u8]> {
        let len = self.read_len_u16(max_len, field, endian)?;
        self.read_slice(len)
    }

    /// Read a `u32`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_bytes_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a [u8]> {
        let len = self.read_len_u32(max_len, field, endian)?;
        self.read_slice(len)
    }

    /// Read a `u16`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn read_str_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a str> {
        let bytes = self.read_bytes_u16(max_len, field, endian)?;
        self.decode_utf8(bytes, field)
    }

    /// Read a `u32`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn read_str_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a str> {
        let bytes = self.read_bytes_u32(max_len, field, endian)?;
        self.decode_utf8(bytes, field)
    }

    /// Read a strict `0`/`1`-tagged optional value (`0` => `None`, `1` => `Some`).
    pub fn read_opt<T>(
        &mut self,
        field: &'static str,
        decode: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<Option<T>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => decode(self).map(Some),
            other => Err(Error::Corruption(
                format!(
                    "corrupt {}: invalid optional tag {other} for {field}",
                    self.label
                )
                .into(),
            )),
        }
    }

    /// Read an optional `u16`-length-prefixed UTF-8 string (`0` => `None`, `1` => `Some`).
    pub fn read_opt_str_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<Option<&'a str>> {
        self.read_opt(field, |r| r.read_str_u16(max_len, field, endian))
    }

    /// Read an optional `u32`-length-prefixed UTF-8 string (`0` => `None`, `1` => `Some`).
    pub fn read_opt_str_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<Option<&'a str>> {
        self.read_opt(field, |r| r.read_str_u32(max_len, field, endian))
    }

    /// Decode any [`Decode`] value from this reader.
    pub fn read<T: Decode>(&mut self) -> Result<T> {
        T::decode(self)
    }

    /// Verify that no unread trailing bytes remain.
    pub fn finish(self) -> Result<()> {
        self.cursor
            .finish()
            .map_err(|_| self.corrupt("trailing bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{BinaryWriter, Endian};
    use super::BinaryReader;
    use crate::Error;

    #[test]
    fn opt_str_u32_and_u16_contract() {
        let mut w = BinaryWriter::new();
        w.write_opt_str_u32(None, 4, "f", Endian::Big).unwrap();
        w.write_opt_str_u32(Some(""), 4, "f", Endian::Big).unwrap();
        w.write_opt_str_u32(Some("🥔"), 4, "f", Endian::Big)
            .unwrap();
        assert_eq!(w.as_bytes()[..6], [0, 1, 0, 0, 0, 0]);
        assert!(matches!(
            w.write_opt_str_u32(Some("a🥔"), 4, "f", Endian::Big),
            Err(Error::InvalidArgument(_))
        ));
        let mut r = BinaryReader::new(w.as_bytes(), "t");
        assert_eq!(r.read_opt_str_u32(4, "f", Endian::Big).unwrap(), None);
        assert_eq!(r.read_opt_str_u32(4, "f", Endian::Big).unwrap(), Some(""));
        assert_eq!(r.read_opt_str_u32(4, "f", Endian::Big).unwrap(), Some("🥔"));
        let bad: &[&[u8]] = &[
            &[],
            &[2],
            &[1],
            &[1, 0, 0, 0],
            &[1, 0, 0, 0, 2, b'a'],
            &[1, 0, 0, 0, 5],
            &[1, 0, 0, 0, 1, 0xFF],
        ];
        for bytes in bad {
            assert!(matches!(
                BinaryReader::new(bytes, "t").read_opt_str_u32(4, "f", Endian::Big),
                Err(Error::Corruption(_))
            ));
        }
        assert!(matches!(
            BinaryReader::new(&[2], "t").read_opt_str_u16(4, "f", Endian::Big),
            Err(Error::Corruption(_))
        ));
    }
}
