//! Reusable `#[serde(with = ...)]` field adapters with human-readable JSON passthrough.

use super::wire::{STR_63_MARKER, U8_SEQ_MARKER, U16_MAP_MARKER, U32_STR_MARKER};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use std::collections::BTreeMap;

fn usize_to_u32<E: ser::Error>(v: usize) -> Result<u32, E> {
    u32::try_from(v).map_err(|_| ser::Error::custom("usize exceeds u32"))
}

fn u32_to_usize<E: de::Error>(v: u32) -> Result<usize, E> {
    usize::try_from(v).map_err(|_| de::Error::custom("u32 exceeds usize"))
}

pub mod usize_u32 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &usize, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            usize_to_u32(*v)?.serialize(s)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
        if d.is_human_readable() {
            usize::deserialize(d)
        } else {
            u32_to_usize(u32::deserialize(d)?)
        }
    }
}

pub mod opt_usize_u32 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Option<usize>, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            v.serialize(s)
        } else {
            v.map(usize_to_u32).transpose()?.serialize(s)
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<usize>, D::Error> {
        if d.is_human_readable() {
            Option::<usize>::deserialize(d)
        } else {
            Option::<u32>::deserialize(d)?.map(u32_to_usize).transpose()
        }
    }
}

macro_rules! marker_adapter {
    ($mod_name:ident, $marker:ident, $ser_ty:ty, $de_ty:ty $(, $gen:ident)?) => {
        pub mod $mod_name {
            use super::*;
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
    use super::*;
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
pub struct RawBytesRef<'a>(#[serde(with = "raw_bytes")] pub &'a [u8]);
#[derive(Deserialize)]
pub struct RawBytesOwned(#[serde(with = "raw_bytes")] pub Vec<u8>);

pub mod vec_raw_bytes {
    use super::*;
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
    use super::*;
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
    use super::*;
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
