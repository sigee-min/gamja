//! Table wire framing, size checks and primitive reads and writes.

use super::{FrameInput, FrameKind, MAX_ITEM_BYTES, MAX_WIRE_FRAME_BYTES, TABLE_WIRE_MAGIC, batch};
use model::{Error, Result};

pub(super) fn encode_framed(
    kind: FrameKind,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    encode_framed_into(kind, &mut buf, f)?;
    Ok(buf)
}

pub(super) fn encode_framed_into(
    kind: FrameKind,
    out: &mut Vec<u8>,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    encode_framed_into_with_limits(kind, out, MAX_WIRE_FRAME_BYTES, MAX_ITEM_BYTES, f)
}

pub(super) fn encode_framed_into_with_limits(
    kind: FrameKind,
    out: &mut Vec<u8>,
    max_frame_bytes: usize,
    max_item_bytes: usize,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    let start = out.len();
    let mut w = Writer::new_into(out, kind, max_item_bytes);
    if let Err(err) = f(&mut w) {
        out.truncate(start);
        return Err(err);
    }
    if out.len() - start > max_frame_bytes {
        out.truncate(start);
        let msg: std::borrow::Cow<'static, str> = if max_frame_bytes == MAX_WIRE_FRAME_BYTES {
            "wire frame exceeds 8 MiB limit".into()
        } else {
            format!("wire frame exceeds {max_frame_bytes} byte limit").into()
        };
        return Err(Error::InvalidArgument(msg));
    }
    Ok(())
}

pub(super) fn decode_framed<T>(
    bytes: &[u8],
    expected_kind: FrameKind,
    f: impl FnOnce(&mut Reader<'_>) -> Result<T>,
) -> Result<T> {
    decode_framed_with_limits(
        bytes,
        expected_kind,
        MAX_WIRE_FRAME_BYTES,
        MAX_ITEM_BYTES,
        f,
    )
}

pub(super) fn decode_framed_with_limits<'a, T>(
    bytes: impl Into<FrameInput<'a>>,
    expected_kind: FrameKind,
    max_frame_bytes: usize,
    max_item_bytes: usize,
    f: impl FnOnce(&mut Reader<'_>) -> Result<T>,
) -> Result<T> {
    let mut r = Reader {
        buf: bytes.into(),
        max_item_bytes,
    };
    if r.buf.len() > max_frame_bytes || r.buf.len() < TABLE_WIRE_MAGIC.len() + 1 {
        return Err(Error::corruption("invalid table wire frame size"));
    }
    if &r.take::<6>()? != TABLE_WIRE_MAGIC {
        return Err(Error::corruption("invalid table wire magic"));
    }
    if r.u8()? != expected_kind as u8 {
        return Err(Error::corruption("unexpected table wire frame kind"));
    }
    let val = f(&mut r)?;
    if r.buf.len() != 0 {
        return Err(Error::corruption("trailing bytes in table wire frame"));
    }
    Ok(val)
}

pub(crate) struct Writer<'a, B = Vec<u8>> {
    pub(crate) buf: &'a mut B,
    pub(crate) max_item_bytes: usize,
}

impl<'a> Writer<'a> {
    fn new_into(buf: &'a mut Vec<u8>, kind: FrameKind, max_item_bytes: usize) -> Self {
        buf.reserve(8);
        buf.extend_from_slice(TABLE_WIRE_MAGIC);
        buf.push(kind as u8);
        Self {
            buf,
            max_item_bytes,
        }
    }
}

impl<B: batch::WireSink> Writer<'_, B> {
    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.append_wire(&[v]);
    }

    pub(crate) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.buf.append_wire(&v.to_be_bytes());
    }

    pub(crate) fn f32(&mut self, v: f32) -> Result<()> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "non-finite f32 in wire frame".into(),
            ));
        }
        self.buf.append_wire(&v.to_be_bytes());
        Ok(())
    }

    pub(crate) fn f64(&mut self, v: f64) -> Result<()> {
        if !v.is_finite() {
            return Err(Error::InvalidArgument(
                "non-finite f64 in wire frame".into(),
            ));
        }
        self.buf.append_wire(&v.to_be_bytes());
        Ok(())
    }

    pub(crate) fn len_u32(&mut self, len: usize, field: &'static str) -> Result<()> {
        let n = model::binary::checked_u32_len(len, field)?;
        self.u32(n);
        Ok(())
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) -> Result<()> {
        self.len_u32(b.len(), "table wire bytes")?;
        self.buf.append_wire(b);
        Ok(())
    }

    pub(crate) fn str(&mut self, s: &str) -> Result<()> {
        self.bytes(s.as_bytes())
    }

    pub(crate) fn opt<T: ?Sized>(
        &mut self,
        val: Option<&T>,
        f: impl FnOnce(&mut Self, &T) -> Result<()>,
    ) -> Result<()> {
        match val {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                f(self, v)?;
            }
        }
        Ok(())
    }

    pub(crate) fn vec<T>(
        &mut self,
        slice: &[T],
        mut f: impl FnMut(&mut Self, &T) -> Result<()>,
    ) -> Result<()> {
        let len = u32::try_from(slice.len())
            .map_err(|_| Error::InvalidArgument("vec exceeds u32".into()))?;
        self.u32(len);
        for item in slice {
            f(self, item)?;
        }
        Ok(())
    }
}

pub(crate) struct Reader<'a> {
    pub(super) buf: FrameInput<'a>,
    pub(crate) max_item_bytes: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut bytes = [0; N];
        self.buf.read_into(&mut bytes)?;
        Ok(bytes)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }

    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::corruption("invalid bool byte in table wire frame")),
        }
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(self.take()?))
    }

    pub(crate) fn f32(&mut self) -> Result<f32> {
        let val = f32::from_be_bytes(self.take()?);
        if !val.is_finite() {
            return Err(Error::corruption("non-finite f32 in table wire frame"));
        }
        Ok(val)
    }

    pub(crate) fn f64(&mut self) -> Result<f64> {
        let val = f64::from_be_bytes(self.take()?);
        if !val.is_finite() {
            return Err(Error::corruption("non-finite f64 in table wire frame"));
        }
        Ok(val)
    }

    pub(crate) fn bytes(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let len = self.u32()? as usize;
        if len > max_len || self.buf.len() < len {
            return Err(Error::corruption(
                "bounded byte slice exceeded or truncated",
            ));
        }
        self.buf.read_vec(len)
    }

    pub(crate) fn str(&mut self, max_len: usize) -> Result<String> {
        let raw = self.bytes(max_len)?;
        String::from_utf8(raw).map_err(|_| Error::corruption("invalid UTF-8 in table wire frame"))
    }

    pub(crate) fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            _ => Err(Error::corruption("invalid option tag in table wire frame")),
        }
    }

    pub(crate) fn vec<T>(
        &mut self,
        max_len: usize,
        mut f: impl FnMut(&mut Self) -> Result<T>,
    ) -> Result<Vec<T>> {
        let len = self.u32()? as usize;
        if len > max_len || len > self.buf.len() {
            return Err(Error::corruption(
                "vector count exceeds bound or remaining frame bytes",
            ));
        }
        let mut out = Vec::with_capacity(len.min(1024));
        for _ in 0..len {
            out.push(f(self)?);
        }
        Ok(out)
    }
}
