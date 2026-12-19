//! Bounded positional binary [`serde::Serializer`] and encoding guard.

use super::wire::{LenWidth, WResult, WireConfig, WireError, WireSink};
use model::{
    Error, Result,
    binary::{Endian, checked_u8_len, checked_u16_len, checked_u32_len},
};
use serde::{
    Serialize,
    ser::{
        self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
        SerializeTupleStruct, SerializeTupleVariant,
    },
};
use std::cell::Cell;

thread_local! {
    static IN_BINARY_ENCODE: Cell<usize> = const { Cell::new(0) };
}

struct EncodeGuard;

impl Drop for EncodeGuard {
    #[inline]
    fn drop(&mut self) {
        IN_BINARY_ENCODE.with(|depth| depth.set(depth.get() - 1));
    }
}

/// Serde `skip_serializing_if` predicate for positional `Option<T>` fields.
///
/// Omits `None` in human-readable formats (such as JSON) while preserving the
/// explicit `0u8` (`None`) tag during [`encode_into`] so [`BinarySerializer`]
/// rejects any unregistered `skip_serializing_if` universally.
#[inline]
pub fn skip_none_in_human_readable<T>(value: &Option<T>) -> bool {
    value.is_none() && IN_BINARY_ENCODE.with(|depth| depth.get() == 0)
}

#[inline]
pub fn encode_into<S: WireSink, T: Serialize + ?Sized>(
    sink: &mut S,
    value: &T,
    config: WireConfig,
) -> Result<()> {
    IN_BINARY_ENCODE.with(|depth| depth.set(depth.get() + 1));
    let _guard = EncodeGuard;
    value
        .serialize(&mut BinarySerializer { sink, config })
        .map_err(|e| *e.0)
}

pub fn encoded_len<T: Serialize + ?Sized>(value: &T, config: WireConfig) -> Result<usize> {
    let mut len = 0usize;
    encode_into(&mut len, value, config)?;
    Ok(len)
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
            LenWidth::U16 => ser::Serializer::serialize_u16(self, checked_u16_len(len, field)?)?,
            LenWidth::U32 => ser::Serializer::serialize_u32(self, checked_u32_len(len, field)?)?,
        }
        Ok(())
    }

    #[inline]
    fn write_counted(&mut self, len: Option<usize>, field: &'static str) -> WResult<()> {
        let len =
            len.ok_or_else(|| Error::InvalidArgument(format!("{field} length required").into()))?;
        self.write_len(len, self.config.seq_len, self.config.max_seq_len, field)
    }
}

macro_rules! ser_int {
    ($($fn:ident($ty:ty)),+ $(,)?) => {$(
        #[inline]
        fn $fn(self, v: $ty) -> WResult<()> {
            let bytes = match self.config.endian {
                Endian::Big => v.to_be_bytes(),
                Endian::Little => v.to_le_bytes(),
            };
            self.sink.append_wire(&bytes);
            Ok(())
        }
    )+};
}

macro_rules! ser_float {
    ($($fn:ident($ty:ty, $ser:ident, $msg:literal)),+ $(,)?) => {$(
        #[inline]
        fn $fn(self, v: $ty) -> WResult<()> {
            if self.config.reject_non_finite_floats && !v.is_finite() {
                return Err(Error::InvalidArgument($msg.into()).into());
            }
            self.$ser(v.to_bits())
        }
    )+};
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
    ser_float!(
        serialize_f32(f32, serialize_u32, "non-finite f32 in wire frame"),
        serialize_f64(f64, serialize_u64, "non-finite f64 in wire frame"),
    );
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
        self.config.apply_marker(name);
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
        self.write_counted(len, "sequence")?;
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
        self.write_counted(len, "map")?;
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
    ($($tr:ident { $($meth:ident),+ }),+ $(,)?) => {$(
        impl<S: WireSink> $tr for &mut BinarySerializer<'_, S> {
            type Ok = ();
            type Error = WireError;
            $(#[inline]
            fn $meth<T: ?Sized + Serialize>(&mut self, value: &T) -> WResult<()> { value.serialize(&mut **self) })+
            #[inline]
            fn end(self) -> WResult<()> { Ok(()) }
        }
    )+};
}
impl_ser_elem!(
    SerializeSeq { serialize_element },
    SerializeTuple { serialize_element },
    SerializeTupleStruct { serialize_field },
    SerializeTupleVariant { serialize_field },
    SerializeMap {
        serialize_key,
        serialize_value
    },
);

pub struct StructSerializer<'a, 'b, S: WireSink> {
    ser: &'a mut BinarySerializer<'b, S>,
    name: &'static str,
}

macro_rules! impl_ser_struct {
    ($($tr:ident),+ $(,)?) => {$(
        impl<S: WireSink> $tr for StructSerializer<'_, '_, S> {
            type Ok = ();
            type Error = WireError;
            #[inline]
            fn serialize_field<T: ?Sized + Serialize>(&mut self, _: &'static str, v: &T) -> WResult<()> { v.serialize(&mut *self.ser) }
            #[inline]
            fn skip_field(&mut self, key: &'static str) -> WResult<()> {
                Err(Error::InvalidArgument(format!(
                    "unsupported skip_serializing_if field {}.{} in positional binary codec",
                    self.name, key
                ).into()).into())
            }
            #[inline]
            fn end(self) -> WResult<()> { Ok(()) }
        }
    )+};
}
impl_ser_struct!(SerializeStruct, SerializeStructVariant);
