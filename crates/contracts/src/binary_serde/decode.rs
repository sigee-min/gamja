//! Bounded positional binary [`serde::Deserializer`] and duplicate-key tracker.

use super::wire::{LenWidth, WResult, WireConfig, WireError, WireInput};
use model::{Error, Result, binary::Endian};
use serde::{
    Deserialize,
    de::{
        self, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess,
        Visitor,
    },
};
use std::collections::HashSet;

const MAX_PREALLOC: usize = 1024;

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
    ($($fn:ident => $vis:ident($ty:ty)),+ $(,)?) => {$(
        #[inline]
        fn $fn<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
            visitor.$vis(self.read_int(<$ty>::from_be_bytes, <$ty>::from_le_bytes)?)
        }
    )+};
}

macro_rules! de_float {
    ($($fn:ident => $vis:ident($ty:ty, $bits:ty, $msg:literal)),+ $(,)?) => {$(
        #[inline]
        fn $fn<V: Visitor<'de>>(self, visitor: V) -> WResult<V::Value> {
            let val = <$ty>::from_bits(self.read_int(<$bits>::from_be_bytes, <$bits>::from_le_bytes)?);
            if self.config.reject_non_finite_floats && !val.is_finite() {
                return Err(self.corrupt($msg));
            }
            visitor.$vis(val)
        }
    )+};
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
    de_float!(
        deserialize_f32 => visit_f32(f32, u32, "non-finite f32"),
        deserialize_f64 => visit_f64(f64, u64, "non-finite f64"),
    );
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
        self.config.apply_marker(name);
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
        let mut set: HashSet<Vec<u8>> = match self {
            Self::Inline(buf, len) => buf[..*len].iter().map(|s| s.to_vec()).collect(),
            Self::Borrowed(prev) => prev.drain().map(|s| s.to_vec()).collect(),
            Self::Owned(set) => return set.insert(key),
        };
        let ok = set.insert(key);
        *self = Self::Owned(set);
        ok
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
