#![forbid(unsafe_code)]
//! Single-authority bounded Serde binary representation over `model::binary` primitives.
//!
//! Owns structural field order, endianness, bounded length prefixes, recursion depth,
//! duplicate map-key rejection, pre-allocation caps, and zero-allocation wire sizing.

use bytes::Bytes;
use model::{
    Error, Result,
    binary::{Endian, checked_u8_len, checked_u16_len, checked_u32_len},
};
use serde::{
    Deserialize, Serialize,
    de::{
        self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
        Visitor,
    },
    ser::{
        self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
        SerializeTupleStruct, SerializeTupleVariant,
    },
};
use std::{collections::HashSet, fmt};

const MAX_PREALLOC: usize = 1024;
const U8_SEQ_MARKER: &str = "\0gamja_u8_seq";
const U32_STR_MARKER: &str = "\0gamja_u32_str";
const U16_MAP_MARKER: &str = "\0gamja_u16_map";
const STR_63_MARKER: &str = "\0gamja_str_63";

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
    head: &'a [u8],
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
        if let Some((head, rest)) = self.head.split_at_checked(N) {
            out.copy_from_slice(head);
            self.head = rest;
            self.remaining -= N;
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
    fn try_take_borrowed(&mut self, len: usize) -> Option<&'a [u8]> {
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

type WResult<T> = std::result::Result<T, WireError>;

#[inline]
pub fn encode_into<S: WireSink, T: Serialize + ?Sized>(
    sink: &mut S,
    value: &T,
    config: WireConfig,
) -> Result<()> {
    value
        .serialize(&mut BinarySerializer { sink, config })
        .map_err(|e| *e.0)
}

pub fn encoded_len<T: Serialize + ?Sized>(value: &T, config: WireConfig) -> Result<usize> {
    let mut len = 0usize;
    encode_into(&mut len, value, config)?;
    Ok(len)
}

pub fn decode_exact<'a, T: Deserialize<'a>>(
    input: impl Into<WireInput<'a>>,
    config: WireConfig,
) -> Result<T> {
    let mut de = BinaryDeserializer::new(input.into(), config);
    let value = T::deserialize(&mut de).map_err(|e| *e.0)?;
    de.finish()?;
    Ok(value)
}

pub fn decode_prefix<'a, T: Deserialize<'a>>(
    input: &mut WireInput<'a>,
    config: WireConfig,
) -> Result<T> {
    let mut de = BinaryDeserializer::new(*input, config);
    let value = T::deserialize(&mut de).map_err(|e| *e.0)?;
    *input = de.input;
    Ok(value)
}

#[inline]
fn apply_marker(cfg: &mut WireConfig, name: &'static str) {
    match name {
        U8_SEQ_MARKER => cfg.seq_len = LenWidth::U8,
        U32_STR_MARKER => cfg.str_len = LenWidth::U32,
        U16_MAP_MARKER => cfg.seq_len = LenWidth::U16,
        STR_63_MARKER => cfg.max_str_bytes = 63,
        _ => {}
    }
}

/// Bounded positional binary [`serde::Serializer`].
pub struct BinarySerializer<'a, S: WireSink> {
    sink: &'a mut S,
    config: WireConfig,
}

impl<S: WireSink> BinarySerializer<'_, S> {
    #[inline]
    fn write_len(
        &mut self,
        len: usize,
        width: LenWidth,
        max: usize,
        field: &'static str,
    ) -> WResult<()> {
        if len > max {
            return Err(
                Error::invalid_input(field, format!("length {len} exceeds bound {max}")).into(),
            );
        }
        match width {
            LenWidth::U8 => self.sink.push_wire(checked_u8_len(len, field)?),
            LenWidth::U16 => {
                let n = checked_u16_len(len, field)?;
                let bytes = match self.config.endian {
                    Endian::Big => n.to_be_bytes(),
                    Endian::Little => n.to_le_bytes(),
                };
                self.sink.append_wire(&bytes);
            }
            LenWidth::U32 => {
                let n = checked_u32_len(len, field)?;
                let bytes = match self.config.endian {
                    Endian::Big => n.to_be_bytes(),
                    Endian::Little => n.to_le_bytes(),
                };
                self.sink.append_wire(&bytes);
            }
        }
        Ok(())
    }
}

macro_rules! ser_int {
    ($($fn:ident($ty:ty)),+ $(,)?) => {
        $(
            #[inline]
            fn $fn(self, v: $ty) -> WResult<()> {
                let bytes = match self.config.endian {
                    Endian::Big => v.to_be_bytes(),
                    Endian::Little => v.to_le_bytes(),
                };
                self.sink.append_wire(&bytes);
                Ok(())
            }
        )+
    };
}

impl<'a, 'b, S: WireSink> ser::Serializer for &'a mut BinarySerializer<'b, S> {
    type Ok = ();
    type Error = WireError;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = StructSerializer<'a, 'b, S>;
    type SerializeStructVariant = StructSerializer<'a, 'b, S>;

    #[inline]
    fn is_human_readable(&self) -> bool {
        false
    }
    #[inline]
    fn serialize_bool(self, v: bool) -> WResult<()> {
        self.sink.push_wire(u8::from(v));
        Ok(())
    }
    #[inline]
    fn serialize_i8(self, v: i8) -> WResult<()> {
        self.sink.push_wire(v as u8);
        Ok(())
    }
    #[inline]
    fn serialize_u8(self, v: u8) -> WResult<()> {
        self.sink.push_wire(v);
        Ok(())
    }
    ser_int!(
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_i128(i128),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_u128(u128),
    );
    #[inline]
    fn serialize_f32(self, v: f32) -> WResult<()> {
        if self.config.reject_non_finite_floats && !v.is_finite() {
            return Err(Error::InvalidArgument("non-finite f32 in wire frame".into()).into());
        }
        self.serialize_u32(v.to_bits())
    }
    #[inline]
    fn serialize_f64(self, v: f64) -> WResult<()> {
        if self.config.reject_non_finite_floats && !v.is_finite() {
            return Err(Error::InvalidArgument("non-finite f64 in wire frame".into()).into());
        }
        self.serialize_u64(v.to_bits())
    }
    fn serialize_char(self, v: char) -> WResult<()> {
        self.serialize_u32(v as u32)
    }
    #[inline]
    fn serialize_str(self, v: &str) -> WResult<()> {
        self.write_len(
            v.len(),
            self.config.str_len,
            self.config.max_str_bytes,
            "string",
        )?;
        self.sink.append_wire(v.as_bytes());
        Ok(())
    }
    #[inline]
    fn serialize_bytes(self, v: &[u8]) -> WResult<()> {
        self.write_len(v.len(), self.config.seq_len, self.config.max_bytes, "bytes")?;
        self.sink.append_wire(v);
        Ok(())
    }
    #[inline]
    fn serialize_none(self) -> WResult<()> {
        self.sink.push_wire(0);
        Ok(())
    }
    #[inline]
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> WResult<()> {
        self.sink.push_wire(1);
        value.serialize(self)
    }
    #[inline]
    fn serialize_unit(self) -> WResult<()> {
        Ok(())
    }
    #[inline]
    fn serialize_unit_struct(self, _: &'static str) -> WResult<()> {
        Ok(())
    }
    #[inline]
    fn serialize_unit_variant(self, _: &'static str, idx: u32, _: &'static str) -> WResult<()> {
        let tag = u8::try_from(idx)
            .map_err(|_| Error::InvalidArgument("enum variant tag exceeds u8".into()))?;
        self.sink.push_wire(tag);
        Ok(())
    }
    #[inline]
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        v: &T,
    ) -> WResult<()> {
        let prev = self.config;
        apply_marker(&mut self.config, name);
        let res = v.serialize(&mut *self);
        self.config = prev;
        res
    }
    #[inline]
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        n: &'static str,
        idx: u32,
        var: &'static str,
        v: &T,
    ) -> WResult<()> {
        self.serialize_unit_variant(n, idx, var)?;
        v.serialize(self)
    }
    #[inline]
    fn serialize_seq(self, len: Option<usize>) -> WResult<Self> {
        let len = len.ok_or_else(|| Error::InvalidArgument("sequence length required".into()))?;
        self.write_len(
            len,
            self.config.seq_len,
            self.config.max_seq_len,
            "sequence",
        )?;
        Ok(self)
    }
    #[inline]
    fn serialize_tuple(self, _: usize) -> WResult<Self> {
        Ok(self)
    }
    #[inline]
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> WResult<Self> {
        Ok(self)
    }
    #[inline]
    fn serialize_tuple_variant(
        self,
        n: &'static str,
        idx: u32,
        var: &'static str,
        _: usize,
    ) -> WResult<Self> {
        self.serialize_unit_variant(n, idx, var)?;
        Ok(self)
    }
    #[inline]
    fn serialize_map(self, len: Option<usize>) -> WResult<Self> {
        let len = len.ok_or_else(|| Error::InvalidArgument("map length required".into()))?;
        self.write_len(len, self.config.seq_len, self.config.max_seq_len, "map")?;
        Ok(self)
    }
    #[inline]
    fn serialize_struct(self, name: &'static str, _: usize) -> WResult<Self::SerializeStruct> {
        Ok(StructSerializer { ser: self, name })
    }
    #[inline]
    fn serialize_struct_variant(
        self,
        n: &'static str,
        idx: u32,
        var: &'static str,
        _: usize,
    ) -> WResult<Self::SerializeStructVariant> {
        self.serialize_unit_variant(n, idx, var)?;
        Ok(StructSerializer {
            ser: self,
            name: var,
        })
    }
}

macro_rules! impl_ser_elem {
    ($($tr:ident::$meth:ident),+ $(,)?) => {
        $(
            impl<S: WireSink> $tr for &mut BinarySerializer<'_, S> {
                type Ok = ();
                type Error = WireError;
                #[inline]
                fn $meth<T: ?Sized + Serialize>(&mut self, value: &T) -> WResult<()> { value.serialize(&mut **self) }
                #[inline]
                fn end(self) -> WResult<()> { Ok(()) }
            }
        )+
    };
}
impl_ser_elem!(
    SerializeSeq::serialize_element,
    SerializeTuple::serialize_element,
    SerializeTupleStruct::serialize_field,
    SerializeTupleVariant::serialize_field,
);

impl<S: WireSink> SerializeMap for &mut BinarySerializer<'_, S> {
    type Ok = ();
    type Error = WireError;
    #[inline]
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> WResult<()> {
        key.serialize(&mut **self)
    }
    #[inline]
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> WResult<()> {
        value.serialize(&mut **self)
    }
    #[inline]
    fn end(self) -> WResult<()> {
        Ok(())
    }
}

/// Canonical DTO fields with `skip_serializing_if = "Option::is_none"` for JSON
/// whose positional binary wire layout requires a `0u8` (`None`) tag.
#[inline]
fn is_positional_option_skip_field(struct_name: &'static str, field: &'static str) -> bool {
    matches!(
        (struct_name, field),
        ("TableBranchContext", "branch_name" | "as_of_ms")
            | ("Reservation", "commit_before_ms")
            | ("StreamGeneration", "closure_seq")
            | ("AutoRagJobRecord", "error")
            | ("AutoRagDocumentRecord", "source_etag")
            | (
                "AutoRagObjectEvent",
                "etag" | "content_type" | "payload" | "source_chunks"
            )
            | ("ReconcileReport", "brake_triggered")
            | ("ReplicationStatus", "last_reconcile")
            | ("ElasticMemoryStats", "rss_bytes")
            | ("DeviceTelemetry", "path" | "error")
            | ("HeartbeatQuorum", "group_id")
            | ("AgentStatus", "replication" | "metrics_addr" | "table")
            | (
                "AgentRecord",
                "metrics_addr"
                    | "last_status"
                    | "zone"
                    | "media_class"
                    | "tier_role"
                    | "primary_affinity"
            )
            | ("ReplicaGroupRecord", "erasure")
            | (
                "HeartbeatRequest",
                "zone" | "media_class" | "tier_role" | "primary_affinity"
            )
            | ("HeartbeatResponse", "desired_state")
            | ("ClusterMapEpoch", "decision_group")
            | (
                "NodeDescriptor",
                "metrics_addr"
                    | "zone"
                    | "media_class"
                    | "tier_role"
                    | "primary_affinity"
                    | "group_id"
            )
            | (
                "HeartbeatItem",
                "descriptor" | "quorum" | "reconcile_report"
            )
            | (
                "TreeNodeAssignment",
                "parent_node_id" | "fallback_parent_node_id"
            )
    )
}

pub struct StructSerializer<'a, 'b, S: WireSink> {
    ser: &'a mut BinarySerializer<'b, S>,
    name: &'static str,
}

macro_rules! impl_ser_struct {
    ($($tr:ident),+ $(,)?) => {
        $(
            impl<S: WireSink> $tr for StructSerializer<'_, '_, S> {
                type Ok = ();
                type Error = WireError;
                #[inline]
                fn serialize_field<T: ?Sized + Serialize>(&mut self, _: &'static str, v: &T) -> WResult<()> { v.serialize(&mut *self.ser) }
                #[inline]
                fn skip_field(&mut self, key: &'static str) -> WResult<()> {
                    if is_positional_option_skip_field(self.name, key) {
                        self.ser.sink.push_wire(0);
                        Ok(())
                    } else {
                        Err(Error::InvalidArgument(
                            format!(
                                "unsupported skip_serializing_if field {}.{} in positional binary codec",
                                self.name, key
                            )
                            .into(),
                        )
                        .into())
                    }
                }
                #[inline]
                fn end(self) -> WResult<()> { Ok(()) }
            }
        )+
    };
}
impl_ser_struct!(SerializeStruct, SerializeStructVariant);

/// Bounded positional binary [`serde::Deserializer`].
pub struct BinaryDeserializer<'a> {
    input: WireInput<'a>,
    config: WireConfig,
    depth: usize,
}

impl<'a> BinaryDeserializer<'a> {
    pub const fn new(input: WireInput<'a>, config: WireConfig) -> Self {
        Self {
            input,
            config,
            depth: 0,
        }
    }

    pub fn finish(self) -> Result<()> {
        if !self.input.is_empty() {
            return Err(Error::Corruption(
                format!("corrupt {}: trailing bytes", self.config.label).into(),
            ));
        }
        Ok(())
    }

    fn corrupt(&self, detail: &str) -> WireError {
        Error::Corruption(format!("corrupt {}: {detail}", self.config.label).into()).into()
    }

    #[inline]
    fn with_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> WResult<T>) -> WResult<T> {
        if self.depth >= self.config.max_depth {
            return Err(self.corrupt("recursion depth exceeded"));
        }
        self.depth += 1;
        let res = f(self);
        self.depth -= 1;
        res
    }

    #[inline]
    fn read_u8(&mut self) -> WResult<u8> {
        Ok(self.input.take::<1>()?[0])
    }

    #[inline]
    fn read_int<T, const N: usize>(
        &mut self,
        be: fn([u8; N]) -> T,
        le: fn([u8; N]) -> T,
    ) -> WResult<T> {
        let b = self.input.take::<N>()?;
        Ok(match self.config.endian {
            Endian::Big => be(b),
            Endian::Little => le(b),
        })
    }

    fn read_len(&mut self, width: LenWidth, max: usize, field: &'static str) -> WResult<usize> {
        let len = match width {
            LenWidth::U8 => usize::from(self.read_u8()?),
            LenWidth::U16 => usize::from(self.read_int(u16::from_be_bytes, u16::from_le_bytes)?),
            LenWidth::U32 => {
                usize::try_from(self.read_int(u32::from_be_bytes, u32::from_le_bytes)?)
                    .map_err(|_| self.corrupt("u32 length exceeds usize"))?
            }
        };
        if len > max || len > self.input.len() {
            return Err(Error::Corruption(
                format!(
                    "corrupt {}: {field} length {len} exceeds bound {max} or remaining bytes {}",
                    self.config.label,
                    self.input.len()
                )
                .into(),
            )
            .into());
        }
        Ok(len)
    }
}

macro_rules! de_int {
    ($($fn:ident => $vis:ident($ty:ty)),+ $(,)?) => {
        $(
            #[inline]
            fn $fn<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
                visitor.$vis(self.read_int(<$ty>::from_be_bytes, <$ty>::from_le_bytes)?)
            }
        )+
    };
}

impl<'de> de::Deserializer<'de> for &mut BinaryDeserializer<'de> {
    type Error = WireError;

    #[inline]
    fn is_human_readable(&self) -> bool {
        false
    }
    fn deserialize_any<V: Visitor<'de>>(self, _: V) -> WResult<V::Value> {
        Err(self.corrupt("self-describing deserialize_any unsupported"))
    }
    #[inline]
    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        match self.read_u8()? {
            0 => visitor.visit_bool(false),
            1 => visitor.visit_bool(true),
            _ => Err(self.corrupt("invalid bool tag")),
        }
    }
    #[inline]
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        visitor.visit_i8(self.read_u8()? as i8)
    }
    #[inline]
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        visitor.visit_u8(self.read_u8()?)
    }
    de_int!(
        deserialize_i16 => visit_i16(i16), deserialize_i32 => visit_i32(i32),
        deserialize_i64 => visit_i64(i64), deserialize_i128 => visit_i128(i128),
        deserialize_u16 => visit_u16(u16), deserialize_u32 => visit_u32(u32),
        deserialize_u64 => visit_u64(u64), deserialize_u128 => visit_u128(u128),
    );
    #[inline]
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let val = f32::from_bits(self.read_int(u32::from_be_bytes, u32::from_le_bytes)?);
        if self.config.reject_non_finite_floats && !val.is_finite() {
            return Err(self.corrupt("non-finite f32"));
        }
        visitor.visit_f32(val)
    }
    #[inline]
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let val = f64::from_bits(self.read_int(u64::from_be_bytes, u64::from_le_bytes)?);
        if self.config.reject_non_finite_floats && !val.is_finite() {
            return Err(self.corrupt("non-finite f64"));
        }
        visitor.visit_f64(val)
    }
    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let ch = char::from_u32(self.read_int(u32::from_be_bytes, u32::from_le_bytes)?)
            .ok_or_else(|| self.corrupt("invalid char"))?;
        visitor.visit_char(ch)
    }
    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let len = self.read_len(self.config.str_len, self.config.max_str_bytes, "string")?;
        if let Some(slice) = self.input.try_take_borrowed(len) {
            let s = std::str::from_utf8(slice).map_err(|_| self.corrupt("invalid UTF-8"))?;
            return visitor.visit_borrowed_str(s);
        }
        let s = String::from_utf8(self.input.read_vec(len)?)
            .map_err(|_| self.corrupt("invalid UTF-8"))?;
        visitor.visit_string(s)
    }
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        self.deserialize_str(visitor)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let len = self.read_len(self.config.seq_len, self.config.max_bytes, "bytes")?;
        if let Some(slice) = self.input.try_take_borrowed(len) {
            return visitor.visit_borrowed_bytes(slice);
        }
        visitor.visit_byte_buf(self.input.read_vec(len)?)
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        self.deserialize_bytes(visitor)
    }
    #[inline]
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        match self.read_u8()? {
            0 => visitor.visit_none(),
            1 => visitor.visit_some(self),
            _ => Err(self.corrupt("invalid option tag")),
        }
    }
    #[inline]
    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        visitor.visit_unit()
    }
    #[inline]
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> WResult<V::Value> {
        visitor.visit_unit()
    }
    #[inline]
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> WResult<V::Value> {
        let prev = self.config;
        apply_marker(&mut self.config, name);
        let res = visitor.visit_newtype_struct(&mut *self);
        self.config = prev;
        res
    }
    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let len = self.read_len(self.config.seq_len, self.config.max_seq_len, "sequence")?;
        self.with_depth(|de| visitor.visit_seq(BoundedSeq { de, remaining: len }))
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> WResult<V::Value> {
        visitor.visit_seq(BoundedSeq {
            de: self,
            remaining: len,
        })
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        len: usize,
        visitor: V,
    ) -> WResult<V::Value> {
        self.deserialize_tuple(len, visitor)
    }
    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
        let len = self.read_len(self.config.seq_len, self.config.max_seq_len, "map")?;
        self.with_depth(|de| {
            visitor.visit_map(BoundedMap {
                de,
                remaining: len,
                seen: SeenKeys::Inline([&[]; 8], 0),
            })
        })
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> WResult<V::Value> {
        self.deserialize_tuple(fields.len(), visitor)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> WResult<V::Value> {
        visitor.visit_enum(self)
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, _: V) -> WResult<V::Value> {
        Err(self.corrupt("identifier unsupported in positional binary codec"))
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, _: V) -> WResult<V::Value> {
        Err(self.corrupt("ignored_any unsupported in positional binary codec"))
    }
}

struct BoundedSeq<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
}

impl<'de> SeqAccess<'de> for BoundedSeq<'_, 'de> {
    type Error = WireError;
    #[inline]
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> WResult<Option<T::Value>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }
    #[inline]
    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining.min(MAX_PREALLOC))
    }
}

enum SeenKeys<'de> {
    Inline([&'de [u8]; 8], usize),
    Borrowed(HashSet<&'de [u8]>),
    Owned(HashSet<Vec<u8>>),
}

impl<'de> SeenKeys<'de> {
    #[inline]
    fn insert_borrowed(&mut self, key: &'de [u8]) -> bool {
        match self {
            Self::Inline(buf, len) => {
                if buf[..*len].contains(&key) {
                    return false;
                }
                if *len < buf.len() {
                    buf[*len] = key;
                    *len += 1;
                    return true;
                }
                let mut set = HashSet::with_capacity(16);
                set.extend(buf.iter().copied());
                let ok = set.insert(key);
                *self = Self::Borrowed(set);
                ok
            }
            Self::Borrowed(set) => set.insert(key),
            Self::Owned(set) => set.insert(key.to_vec()),
        }
    }

    fn insert_owned(&mut self, key: Vec<u8>) -> bool {
        match self {
            Self::Inline(buf, len) => {
                let mut set: HashSet<Vec<u8>> = buf[..*len].iter().map(|s| s.to_vec()).collect();
                let ok = set.insert(key);
                *self = Self::Owned(set);
                ok
            }
            Self::Borrowed(prev) => {
                let mut set: HashSet<Vec<u8>> = prev.drain().map(|s| s.to_vec()).collect();
                let ok = set.insert(key);
                *self = Self::Owned(set);
                ok
            }
            Self::Owned(set) => set.insert(key),
        }
    }
}

struct BoundedMap<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
    seen: SeenKeys<'de>,
}

impl<'de> MapAccess<'de> for BoundedMap<'_, 'de> {
    type Error = WireError;
    #[inline]
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> WResult<Option<K::Value>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        let before = self.de.input;
        let key = seed.deserialize(&mut *self.de)?;
        let key_len = before.len() - self.de.input.len();
        let unique = if let Some(slice) = before.head.get(..key_len) {
            self.seen.insert_borrowed(slice)
        } else {
            let mut cursor = before;
            self.seen.insert_owned(cursor.read_vec(key_len)?)
        };
        if !unique {
            return Err(self.de.corrupt("duplicate map key"));
        }
        Ok(Some(key))
    }
    #[inline]
    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> WResult<V::Value> {
        seed.deserialize(&mut *self.de)
    }
    #[inline]
    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining.min(MAX_PREALLOC))
    }
}

impl<'de> EnumAccess<'de> for &mut BinaryDeserializer<'de> {
    type Error = WireError;
    type Variant = Self;
    #[inline]
    fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> WResult<(V::Value, Self)> {
        let tag = u32::from(self.read_u8()?);
        let val = seed.deserialize(IntoDeserializer::<WireError>::into_deserializer(tag))?;
        Ok((val, self))
    }
}

impl<'de> VariantAccess<'de> for &mut BinaryDeserializer<'de> {
    type Error = WireError;
    #[inline]
    fn unit_variant(self) -> WResult<()> {
        Ok(())
    }
    #[inline]
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> WResult<T::Value> {
        seed.deserialize(self)
    }
    #[inline]
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> WResult<V::Value> {
        de::Deserializer::deserialize_tuple(self, len, visitor)
    }
    #[inline]
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> WResult<V::Value> {
        de::Deserializer::deserialize_tuple(self, fields.len(), visitor)
    }
}

// -- Reusable `#[serde(with = ...)]` field adapters (human-readable JSON passthrough) --

pub mod usize_u32 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
    pub fn serialize<S: Serializer>(v: &usize, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            u32::try_from(*v)
                .map_err(|_| ser::Error::custom("usize exceeds u32"))?
                .serialize(s)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
        if d.is_human_readable() {
            usize::deserialize(d)
        } else {
            usize::try_from(u32::deserialize(d)?)
                .map_err(|_| de::Error::custom("u32 exceeds usize"))
        }
    }
}

pub mod opt_usize_u32 {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
    pub fn serialize<S: Serializer>(v: &Option<usize>, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            v.map(|n| u32::try_from(n).map_err(|_| ser::Error::custom("usize exceeds u32")))
                .transpose()?
                .serialize(s)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<usize>, D::Error> {
        if d.is_human_readable() {
            Option::<usize>::deserialize(d)
        } else {
            Option::<u32>::deserialize(d)?
                .map(|n| usize::try_from(n).map_err(|_| de::Error::custom("u32 exceeds usize")))
                .transpose()
        }
    }
}

macro_rules! marker_adapter {
    ($mod_name:ident, $marker:ident, $ser_ty:ty, $de_ty:ty $(, $gen:ident)?) => {
        pub mod $mod_name {
            use super::$marker;
            use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
            pub fn serialize<$($gen: Serialize,)? S: Serializer>(v: &$ser_ty, s: S) -> Result<S::Ok, S::Error> {
                if s.is_human_readable() { v.serialize(s) } else { s.serialize_newtype_struct($marker, v) }
            }
            pub fn deserialize<'de, $($gen: Deserialize<'de>,)? D: Deserializer<'de>>(d: D) -> Result<$de_ty, D::Error> {
                if d.is_human_readable() {
                    return <$de_ty>::deserialize(d);
                }
                struct V$(<$gen>(std::marker::PhantomData<$gen>))?;
                impl<'de $(, $gen: Deserialize<'de>)?> de::Visitor<'de> for V$(<$gen>)? {
                    type Value = $de_ty;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(stringify!($mod_name)) }
                    fn visit_newtype_struct<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { <$de_ty>::deserialize(d) }
                }
                d.deserialize_newtype_struct($marker, V$((std::marker::PhantomData::<$gen>))?)
            }
        }
    };
}
marker_adapter!(vec_u8_len, U8_SEQ_MARKER, Vec<T>, Vec<T>, T);
marker_adapter!(str_u32, U32_STR_MARKER, str, String);
marker_adapter!(opt_str_u32, U32_STR_MARKER, Option<String>, Option<String>);
marker_adapter!(str_63, STR_63_MARKER, str, String);

pub mod raw_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            s.serialize_bytes(v)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        if d.is_human_readable() {
            return Vec::<u8>::deserialize(d);
        }
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("byte buffer")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
        }
        d.deserialize_byte_buf(V)
    }
}

#[derive(Serialize)]
struct RawBytesRef<'a>(#[serde(with = "raw_bytes")] &'a [u8]);
#[derive(Deserialize)]
struct RawBytesOwned(#[serde(with = "raw_bytes")] Vec<u8>);

pub mod vec_raw_bytes {
    use super::{RawBytesOwned, RawBytesRef};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            s.collect_seq(v.iter().map(|b| RawBytesRef(b)))
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        deserialize_bounded(d, usize::MAX, usize::MAX)
    }
    pub fn deserialize_bounded<'de, D: Deserializer<'de>>(
        d: D,
        max_items: usize,
        max_total_bytes: usize,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        if d.is_human_readable() {
            return Vec::<Vec<u8>>::deserialize(d);
        }
        struct V(usize, usize);
        impl<'de> de::Visitor<'de> for V {
            type Value = Vec<Vec<u8>>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded seq of byte buffers")
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.size_hint().is_some_and(|n| n > self.0) {
                    return Err(de::Error::custom("byte sequence count exceeds bound"));
                }
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.0));
                let mut total = 0usize;
                while let Some(RawBytesOwned(b)) = seq.next_element()? {
                    if out.len() >= self.0 {
                        return Err(de::Error::custom("byte sequence count exceeds bound"));
                    }
                    total = total.saturating_add(b.len());
                    if total > self.1 {
                        return Err(de::Error::custom(
                            "aggregate byte sequence size exceeds bound",
                        ));
                    }
                    out.push(b);
                }
                Ok(out)
            }
        }
        d.deserialize_seq(V(max_items, max_total_bytes))
    }
}

pub mod opt_raw_bytes {
    use super::{RawBytesOwned, RawBytesRef};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            v.as_deref().map(RawBytesRef).serialize(s)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        if d.is_human_readable() {
            Option::<Vec<u8>>::deserialize(d)
        } else {
            Ok(Option::<RawBytesOwned>::deserialize(d)?.map(|o| o.0))
        }
    }
}

pub mod canonical_map_u16 {
    use super::U16_MAP_MARKER;
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
    use std::collections::BTreeMap;
    pub fn serialize<S: Serializer>(
        map: &BTreeMap<String, String>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            map.serialize(s)
        } else {
            s.serialize_newtype_struct(U16_MAP_MARKER, map)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<String, String>, D::Error> {
        if d.is_human_readable() {
            return BTreeMap::<String, String>::deserialize(d);
        }
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = BTreeMap<String, String>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("canonical u16 map")
            }
            fn visit_newtype_struct<D: Deserializer<'de>>(
                self,
                d: D,
            ) -> Result<Self::Value, D::Error> {
                d.deserialize_map(self)
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> Result<Self::Value, A::Error> {
                let mut map = BTreeMap::new();
                let mut prev: Option<String> = None;
                while let Some((k, v)) = a.next_entry::<String, String>()? {
                    if prev.as_ref().is_some_and(|p| k <= *p) {
                        return Err(de::Error::custom("non-canonical or duplicate map key"));
                    }
                    prev = Some(k.clone());
                    map.insert(k, v);
                }
                Ok(map)
            }
        }
        d.deserialize_newtype_struct(U16_MAP_MARKER, V)
    }
}
