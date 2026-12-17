//! Table wire framing, bounded Reader/Writer primitives, and bidirectional `WireCodec` macros.

use super::{
    AttributeValue, FrameKind, MAX_ITEM_BYTES, MAX_WIRE_FRAME_BYTES, TABLE_WIRE_MAGIC, batch,
    decode_attribute_input,
};
use crate::{
    replication::AuthorityTerm,
    shared_ids::ReplicaGroupId,
    table::{PartitionId, TableId, TransactId},
};
use bytes::Bytes;
use model::{Error, Result};
use std::sync::Arc;

/// Decode a frame split across ordered extents without joining it into a second buffer.
pub fn decode_attribute_chunks_with_limit(
    chunks: &[Bytes],
    max_bytes: usize,
) -> Result<AttributeValue> {
    decode_attribute_input(FrameInput::from_chunks(chunks)?, max_bytes)
}

pub(super) struct FrameInput<'a> {
    head: &'a [u8],
    chunks: &'a [Bytes],
    remaining: usize,
}

impl<'a> FrameInput<'a> {
    pub(super) fn from_chunks(chunks: &'a [Bytes]) -> Result<Self> {
        let remaining = chunks
            .iter()
            .try_fold(0usize, |n, chunk| n.checked_add(chunk.len()))
            .ok_or_else(|| Error::corruption("table wire frame size overflow"))?;
        Ok(Self {
            head: &[],
            chunks,
            remaining,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.remaining
    }

    pub(super) fn read_into(&mut self, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            if self.head.is_empty() {
                let (chunk, tail) = self
                    .chunks
                    .split_first()
                    .ok_or_else(|| Error::corruption("truncated table wire frame"))?;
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

    pub(super) fn read_vec(&mut self, len: usize) -> Result<Vec<u8>> {
        if let Some((head, rest)) = self.head.split_at_checked(len) {
            self.head = rest;
            self.remaining -= len;
            return Ok(head.to_vec());
        }
        let mut out = vec![0; len];
        self.read_into(&mut out)?;
        Ok(out)
    }
}

impl<'a> From<&'a [u8]> for FrameInput<'a> {
    fn from(head: &'a [u8]) -> Self {
        Self {
            head,
            chunks: &[],
            remaining: head.len(),
        }
    }
}

pub(super) fn encode_framed(
    kind: FrameKind,
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(128);
    encode_framed_into_with_limits(kind, &mut buf, MAX_WIRE_FRAME_BYTES, MAX_ITEM_BYTES, f)?;
    Ok(buf)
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
        depth: 0,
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

impl<'a, B> Writer<'a, B> {
    pub(crate) fn into_sink(buf: &'a mut B, max_item_bytes: usize) -> Self {
        Self {
            buf,
            max_item_bytes,
        }
    }
}

impl<'a> Writer<'a> {
    fn new_into(buf: &'a mut Vec<u8>, kind: FrameKind, max_item_bytes: usize) -> Self {
        buf.reserve(8);
        buf.extend_from_slice(TABLE_WIRE_MAGIC);
        buf.push(kind as u8);
        Self::into_sink(buf, max_item_bytes)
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
    pub(crate) depth: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn with_depth<T>(
        &mut self,
        max: usize,
        err: &'static str,
        f: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if self.depth >= max {
            return Err(Error::corruption(err));
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }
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

/// Bidirectional deterministic wire layout for bounded `GJTB01` payloads.
pub(crate) trait WireCodec: Sized {
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()>;
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self>;
}

macro_rules! impl_prim_codec {
    ($( $ty:ty => $m:ident ),+ $(,)?) => {
        $( impl WireCodec for $ty {
            #[inline]
            fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
                w.$m(*self);
                Ok(())
            }
            #[inline]
            fn wire_decode(r: &mut Reader<'_>) -> Result<Self> { r.$m() }
        } )+
    };
}
impl_prim_codec!(u8 => u8, bool => bool, u16 => u16, u32 => u32, u64 => u64, i64 => i64);

impl WireCodec for f32 {
    #[inline]
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.f32(*self)
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        r.f32()
    }
}

impl WireCodec for f64 {
    #[inline]
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.f64(*self)
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        r.f64()
    }
}

impl<const N: usize> WireCodec for [u8; N] {
    #[inline]
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.buf.append_wire(self);
        Ok(())
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        r.take::<N>()
    }
}

macro_rules! impl_newtype_codec {
    ($( $ty:ty => $inner:ty ),+ $(,)?) => {
        $( impl WireCodec for $ty {
            #[inline]
            fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
                self.0.wire_encode(w)
            }
            #[inline]
            fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
                Ok(Self(<$inner>::wire_decode(r)?))
            }
        } )+
    };
}
impl_newtype_codec!(
    TableId => u64,
    PartitionId => u64,
    AuthorityTerm => u64,
    ReplicaGroupId => [u8; 16],
    TransactId => [u8; 16],
);

impl<T: WireCodec> WireCodec for Option<T> {
    #[inline]
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.opt(self.as_ref(), |w, v| v.wire_encode(w))
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        r.opt(T::wire_decode)
    }
}

impl<T: WireCodec> WireCodec for Box<T> {
    #[inline]
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        (**self).wire_encode(w)
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        T::wire_decode(r).map(Box::new)
    }
}

impl<T: WireCodec> WireCodec for Arc<T> {
    #[inline]
    fn wire_encode<B: batch::WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        (**self).wire_encode(w)
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        T::wire_decode(r).map(Arc::new)
    }
}

impl<A: WireCodec, B: WireCodec> WireCodec for (A, B) {
    #[inline]
    fn wire_encode<S: batch::WireSink>(&self, w: &mut Writer<'_, S>) -> Result<()> {
        self.0.wire_encode(w)?;
        self.1.wire_encode(w)
    }
    #[inline]
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        Ok((A::wire_decode(r)?, B::wire_decode(r)?))
    }
}

/// Declare a bidirectional `WireCodec` for a tag-only enum.
macro_rules! wire_tag_enum {
    ($ty:ty, $err:literal { $( $tag:literal => $variant:ident ),+ $(,)? }) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(
                &self,
                w: &mut $crate::table::codec::Writer<'_, B>,
            ) -> model::Result<()> {
                w.u8(match self { $( Self::$variant => $tag, )+ });
                Ok(())
            }
            fn wire_decode(r: &mut $crate::table::codec::Reader<'_>) -> model::Result<Self> {
                match r.u8()? {
                    $( $tag => Ok(Self::$variant), )+
                    _ => Err(model::Error::corruption($err)),
                }
            }
        }
    };
}

/// Shared field-level encoder/decoder dispatch used by [`wire_struct!`] and [`wire_enum!`].
macro_rules! wire_field {
    (@enc $w:ident, $v:expr; ) => {
        $crate::table::codec::frame::WireCodec::wire_encode($v, $w)?;
    };
    (@dec $r:ident; ) => {
        $crate::table::codec::frame::WireCodec::wire_decode($r)?
    };

    (@enc $w:ident, $v:expr; str($max:expr)) => {
        $w.str($v)?;
    };
    (@dec $r:ident; str($max:expr)) => {
        $r.str($max)?
    };

    (@enc $w:ident, $v:expr; opt_str($max:expr)) => {
        $w.opt($v.as_deref(), |w, s| w.str(s))?;
    };
    (@dec $r:ident; opt_str($max:expr)) => {
        $r.opt(|r| r.str($max))?
    };

    (@enc $w:ident, $v:expr; bytes($max:expr)) => {
        $w.bytes($v)?;
    };
    (@dec $r:ident; bytes($max:expr)) => {
        $r.bytes($max)?
    };

    (@enc $w:ident, $v:expr; opt_bytes($max:expr)) => {
        $w.opt($v.as_deref(), |w, b| w.bytes(b))?;
    };
    (@dec $r:ident; opt_bytes($max:expr)) => {
        $r.opt(|r| r.bytes($max))?
    };

    (@enc $w:ident, $v:expr; usize_u32) => {
        $w.u32(*$v as u32);
    };
    (@dec $r:ident; usize_u32) => {
        $r.u32()? as usize
    };

    (@enc $w:ident, $v:expr; opt_usize_u32) => {
        $w.opt($v.as_ref(), |w, &n| {
            w.u32(n as u32);
            Ok(())
        })?;
    };
    (@dec $r:ident; opt_usize_u32) => {
        $r.opt(|r| Ok(r.u32()? as usize))?
    };

    (@enc $w:ident, $v:expr; vec($max:expr)) => {
        $w.vec($v, |w, e| {
            $crate::table::codec::frame::WireCodec::wire_encode(e, w)
        })?;
    };
    (@dec $r:ident; vec($max:expr)) => {
        $r.vec($max, $crate::table::codec::frame::WireCodec::wire_decode)?
    };

    (@enc $w:ident, $v:expr; opt_vec($max:expr)) => {
        $w.opt($v.as_deref(), |w, s| {
            w.vec(s, |w, e| {
                $crate::table::codec::frame::WireCodec::wire_encode(e, w)
            })
        })?;
    };
    (@dec $r:ident; opt_vec($max:expr)) => {
        $r.opt(|r| r.vec($max, $crate::table::codec::frame::WireCodec::wire_decode))?
    };

    (@enc $w:ident, $v:expr; vec_str($max:expr, $smax:expr)) => {
        $w.vec($v, |w, s| w.str(s))?;
    };
    (@dec $r:ident; vec_str($max:expr, $smax:expr)) => {
        $r.vec($max, |r| r.str($smax))?
    };

    (@enc $w:ident, $v:expr; names_map) => {
        $w.write_names_map($v)?;
    };
    (@dec $r:ident; names_map) => {
        $r.read_names_map()?
    };

    (@enc $w:ident, $v:expr; item) => {
        $w.write_item($v)?;
    };
    (@dec $r:ident; item) => {
        $r.read_item()?
    };

    (@enc $w:ident, $v:expr; opt_item) => {
        $w.opt($v.as_ref(), $crate::table::codec::Writer::write_item)?;
    };
    (@dec $r:ident; opt_item) => {
        $r.opt($crate::table::codec::Reader::read_item)?
    };

    (@enc $w:ident, $v:expr; vec_item($max:expr)) => {
        $w.vec($v, $crate::table::codec::Writer::write_item)?;
    };
    (@dec $r:ident; vec_item($max:expr)) => {
        $r.vec($max, $crate::table::codec::Reader::read_item)?
    };

    (@enc $w:ident, $v:expr; query_cursor) => {
        $w.opt($v.as_ref(), |w, k| {
            $crate::table::codec::frame::WireCodec::wire_encode(k, w)
        })?;
    };
    (@dec $r:ident; query_cursor) => {
        $r.opt($crate::table::codec::Reader::read_query_cursor)?
    };

    (@enc $w:ident, $v:expr; custom($enc:expr, $dec:expr)) => {
        ($enc)($w, $v)?;
    };
    (@dec $r:ident; custom($enc:expr, $dec:expr)) => {
        ($dec)($r)?
    };
}

/// Declare a bidirectional `WireCodec` for a struct with exact field order and optional validation.
macro_rules! wire_struct {
    (
        $ty:ty $( [ $($hook:ident),+ ] )? {
            $( $field:ident $( : $kind:ident $( ( $($arg:expr),+ ) )? )? ),* $(,)?
        }
    ) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(
                &self,
                w: &mut $crate::table::codec::Writer<'_, B>,
            ) -> model::Result<()> {
                $( $( $crate::table::codec::frame::wire_struct!(@pre_enc $hook, self, w); )+ )?
                $( $crate::table::codec::frame::wire_field!(@enc w, &self.$field; $( $kind $( ( $($arg),+ ) )? )?); )*
                Ok(())
            }
            fn wire_decode(r: &mut $crate::table::codec::Reader<'_>) -> model::Result<Self> {
                let val = Self {
                    $( $field: $crate::table::codec::frame::wire_field!(@dec r; $( $kind $( ( $($arg),+ ) )? )?), )*
                };
                $( $( $crate::table::codec::frame::wire_struct!(@post_dec $hook, val, r); )+ )?
                Ok(val)
            }
        }
    };
    (@pre_enc validate, $s:ident, $w:ident) => { $s.validate()?; };
    (@post_dec validate, $v:ident, $r:ident) => { $v.validate()?; };
    (@pre_enc validate_limit, $s:ident, $w:ident) => { $s.validate_with_limit($w.max_item_bytes)?; };
    (@post_dec validate_limit, $v:ident, $r:ident) => { $v.validate_with_limit($r.max_item_bytes)?; };
    (@pre_enc decode_validate, $s:ident, $w:ident) => {};
    (@post_dec decode_validate, $v:ident, $r:ident) => { $v.validate()?; };
    (@pre_enc decode_validate_limit, $s:ident, $w:ident) => {};
    (@post_dec decode_validate_limit, $v:ident, $r:ident) => { $v.validate_with_limit($r.max_item_bytes)?; };
}

/// Declare a bidirectional `WireCodec` for a tagged enum with unit, tuple, or struct variants.
macro_rules! wire_enum {
    (
        $ty:ty, $err:literal $( [ $($hook:ident),+ ] )? {
            $(
                $tag:literal => $variant:ident
                $( ( $tvar:ident $( : $tkind:ident $( ( $($targ:expr),+ ) )? )? ) )?
                $( { $( $field:ident $( : $kind:ident $( ( $($arg:expr),+ ) )? )? ),* $(,)? } )?
            ),+ $(,)?
        }
    ) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(
                &self,
                w: &mut $crate::table::codec::Writer<'_, B>,
            ) -> model::Result<()> {
                $( $( $crate::table::codec::frame::wire_struct!(@pre_enc $hook, self, w); )+ )?
                match self {
                    $(
                        Self::$variant $( ($tvar) )? $( { $( $field ),* } )? => {
                            w.u8($tag);
                            $( $crate::table::codec::frame::wire_field!(@enc w, $tvar; $( $tkind $( ( $($targ),+ ) )? )?); )?
                            $( $( $crate::table::codec::frame::wire_field!(@enc w, $field; $( $kind $( ( $($arg),+ ) )? )?); )* )?
                        }
                    )+
                }
                Ok(())
            }
            fn wire_decode(r: &mut $crate::table::codec::Reader<'_>) -> model::Result<Self> {
                let val = match r.u8()? {
                    $(
                        $tag => Self::$variant
                            $( ( { let _ = stringify!($tvar); $crate::table::codec::frame::wire_field!(@dec r; $( $tkind $( ( $($targ),+ ) )? )?) } ) )?
                            $( { $( $field: $crate::table::codec::frame::wire_field!(@dec r; $( $kind $( ( $($arg),+ ) )? )?) ),* } )?,
                    )+
                    _ => return Err(model::Error::corruption($err)),
                };
                $( $( $crate::table::codec::frame::wire_struct!(@post_dec $hook, val, r); )+ )?
                Ok(val)
            }
        }
    };
}

pub(crate) use {wire_enum, wire_field, wire_struct, wire_tag_enum};
