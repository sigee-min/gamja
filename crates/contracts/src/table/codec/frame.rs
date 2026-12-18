//! Table wire framing, bounded Reader/Writer adapter for `schema.rs`, and `binary_serde` bridge.

use super::{
    AttributeValue, FrameKind, MAX_ITEM_BYTES, MAX_WIRE_FRAME_BYTES, TABLE_WIRE_MAGIC, batch,
    decode_attribute_input,
};
use crate::{
    binary_serde::{LenWidth, WireConfig, WireInput, WireSink, decode_prefix, encode_into},
    shared_ids::ReplicaGroupId,
    table::{PartitionId, TableId, item::MAX_COLLECTION_LEN},
};
use bytes::Bytes;
use model::{Error, Result, binary::Endian};
use serde::{Serialize, de::DeserializeOwned};

pub(super) type FrameInput<'a> = WireInput<'a>;

/// Decode a frame split across ordered extents without joining it into a second buffer.
pub fn decode_attribute_chunks_with_limit(
    chunks: &[Bytes],
    max_bytes: usize,
) -> Result<AttributeValue> {
    decode_attribute_input(FrameInput::from_chunks(chunks)?, max_bytes)
}

pub(crate) const fn table_wire_config(max_item_bytes: usize) -> WireConfig {
    WireConfig {
        endian: Endian::Big,
        str_len: LenWidth::U32,
        seq_len: LenWidth::U32,
        max_str_bytes: max_item_bytes,
        max_bytes: max_item_bytes,
        max_seq_len: MAX_COLLECTION_LEN,
        max_depth: 64,
        reject_non_finite_floats: true,
        label: "table wire frame",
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
    out.reserve(8);
    out.extend_from_slice(TABLE_WIRE_MAGIC);
    out.push(kind as u8);
    let mut w = Writer::into_sink(out, max_item_bytes);
    if let Err(err) = f(&mut w) {
        out.truncate(start);
        return Err(err);
    }
    if out.len() - start > max_frame_bytes {
        out.truncate(start);
        return Err(Error::InvalidArgument(
            if max_frame_bytes == MAX_WIRE_FRAME_BYTES {
                "wire frame exceeds 8 MiB limit".into()
            } else {
                format!("wire frame exceeds {max_frame_bytes} byte limit").into()
            },
        ));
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
    if !r.buf.is_empty() {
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

impl<B: WireSink> Writer<'_, B> {
    pub(crate) fn write_serde<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        encode_into(self.buf, value, table_wire_config(self.max_item_bytes))
    }
    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.append_wire(&[v]);
    }
    pub(crate) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.buf.append_wire(&v.to_be_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.buf.append_wire(&v.to_be_bytes());
    }
    pub(crate) fn f32(&mut self, v: f32) -> Result<()> {
        self.write_serde(&v)
    }
    pub(crate) fn len_u32(&mut self, len: usize, field: &'static str) -> Result<()> {
        self.u32(model::binary::checked_u32_len(len, field)?);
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
        self.len_u32(slice.len(), "vec")?;
        slice.iter().try_for_each(|item| f(self, item))
    }
}

pub(crate) struct Reader<'a> {
    pub(super) buf: FrameInput<'a>,
    pub(crate) max_item_bytes: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn read_serde<T: DeserializeOwned>(&mut self) -> Result<T> {
        decode_prefix(&mut self.buf, table_wire_config(self.max_item_bytes))
    }
    pub(crate) fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.buf.take::<N>()
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take::<1>()?[0])
    }
    pub(crate) fn bool(&mut self) -> Result<bool> {
        self.read_serde()
    }
    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.read_serde()
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        self.read_serde()
    }
    pub(crate) fn f32(&mut self) -> Result<f32> {
        self.read_serde()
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
        String::from_utf8(self.bytes(max_len)?)
            .map_err(|_| Error::corruption("invalid UTF-8 in table wire frame"))
    }
    pub(crate) fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<Option<T>> {
        match self.u8()? {
            0 => Ok(None),
            1 => f(self).map(Some),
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

/// Bridge canonical `Serialize + DeserializeOwned` types onto `binary_serde` with boundary validation.
macro_rules! serde_wire_codec {
    ($ty:ty $(, $hook:ident)?) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            #[inline]
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(
                &self,
                w: &mut $crate::table::codec::Writer<'_, B>,
            ) -> model::Result<()> {
                $( $crate::table::codec::frame::serde_wire_codec!(@enc $hook, self, w); )?
                w.write_serde(self)
            }
            #[inline]
            fn wire_decode(r: &mut $crate::table::codec::Reader<'_>) -> model::Result<Self> {
                let val: Self = r.read_serde()?;
                $( $crate::table::codec::frame::serde_wire_codec!(@dec $hook, val, r); )?
                Ok(val)
            }
        }
    };
    (@enc validate, $s:ident, $_w:ident) => { $s.validate()?; };
    (@dec validate, $v:ident, $_r:ident) => { $v.validate()?; };
    (@enc validate_limit, $s:ident, $w:ident) => { $s.validate_with_limit($w.max_item_bytes)?; };
    (@dec validate_limit, $v:ident, $r:ident) => { $v.validate_with_limit($r.max_item_bytes)?; };
    (@enc decode_validate_limit, $_s:ident, $_w:ident) => {};
    (@dec decode_validate_limit, $v:ident, $r:ident) => { $v.validate_with_limit($r.max_item_bytes)?; };
}

// Minimal primitive & macro surface retained for `table/codec/schema.rs` (owned by #2788).
serde_wire_codec!(u8);
serde_wire_codec!(bool);
serde_wire_codec!(u16);
serde_wire_codec!(u32);
serde_wire_codec!(u64);
serde_wire_codec!(f32);
serde_wire_codec!(TableId);
serde_wire_codec!(PartitionId);
serde_wire_codec!(ReplicaGroupId);
serde_wire_codec!((u32, f32));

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

macro_rules! wire_tag_enum {
    ($ty:ty, $err:literal { $( $tag:literal => $variant:ident ),+ $(,)? }) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(
                &self, w: &mut $crate::table::codec::Writer<'_, B>,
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
    (@enc $w:ident, $v:expr; vec($max:expr)) => {
        $w.vec($v, |w, e| {
            $crate::table::codec::frame::WireCodec::wire_encode(e, w)
        })?;
    };
    (@dec $r:ident; vec($max:expr)) => {
        $r.vec($max, $crate::table::codec::frame::WireCodec::wire_decode)?
    };
    (@enc $w:ident, $v:expr; vec_str($max:expr, $smax:expr)) => {
        $w.vec($v, |w, s| w.str(s))?;
    };
    (@dec $r:ident; vec_str($max:expr, $smax:expr)) => {
        $r.vec($max, |r| r.str($smax))?
    };
}

macro_rules! wire_struct {
    ($ty:ty $( [ $($hook:ident),+ ] )? { $( $field:ident $( : $kind:ident $( ( $($arg:expr),+ ) )? )? ),* $(,)? }) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(&self, w: &mut $crate::table::codec::Writer<'_, B>) -> model::Result<()> {
                $( $( $crate::table::codec::frame::wire_struct!(@pre $hook, self); )+ )?
                $( $crate::table::codec::frame::wire_field!(@enc w, &self.$field; $( $kind $( ( $($arg),+ ) )? )?); )*
                Ok(())
            }
            fn wire_decode(r: &mut $crate::table::codec::Reader<'_>) -> model::Result<Self> {
                let val = Self { $( $field: $crate::table::codec::frame::wire_field!(@dec r; $( $kind $( ( $($arg),+ ) )? )?), )* };
                $( $( $crate::table::codec::frame::wire_struct!(@post $hook, val); )+ )?
                Ok(val)
            }
        }
    };
    (@pre validate, $s:ident) => { $s.validate()?; };
    (@post validate, $v:ident) => { $v.validate()?; };
    (@pre decode_validate, $_s:ident) => {};
    (@post decode_validate, $v:ident) => { $v.validate()?; };
}

macro_rules! wire_enum {
    ($ty:ty, $err:literal { $( $tag:literal => $variant:ident $( ( $tvar:ident $( : $tkind:ident $( ( $($targ:expr),+ ) )? )? ) )? $( { $( $field:ident $( : $kind:ident $( ( $($arg:expr),+ ) )? )? ),* $(,)? } )? ),+ $(,)? }) => {
        impl $crate::table::codec::frame::WireCodec for $ty {
            fn wire_encode<B: $crate::table::codec::batch::WireSink>(&self, w: &mut $crate::table::codec::Writer<'_, B>) -> model::Result<()> {
                match self {
                    $( Self::$variant $( ($tvar) )? $( { $( $field ),* } )? => {
                        w.u8($tag);
                        $( $crate::table::codec::frame::wire_field!(@enc w, $tvar; $( $tkind $( ( $($targ),+ ) )? )?); )?
                        $( $( $crate::table::codec::frame::wire_field!(@enc w, $field; $( $kind $( ( $($arg),+ ) )? )?); )* )?
                    } )+
                }
                Ok(())
            }
            fn wire_decode(r: &mut $crate::table::codec::Reader<'_>) -> model::Result<Self> {
                match r.u8()? {
                    $( $tag => Ok(Self::$variant
                        $( ( { let _ = stringify!($tvar); $crate::table::codec::frame::wire_field!(@dec r; $( $tkind $( ( $($targ),+ ) )? )?) } ) )?
                        $( { $( $field: $crate::table::codec::frame::wire_field!(@dec r; $( $kind $( ( $($arg),+ ) )? )?) ),* } )?), )+
                    _ => Err(model::Error::corruption($err)),
                }
            }
        }
    };
}

pub(crate) use {serde_wire_codec, wire_enum, wire_field, wire_struct, wire_tag_enum};
