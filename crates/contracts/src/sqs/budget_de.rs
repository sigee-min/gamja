//! Budget-enforcing `serde::Deserializer` wrapper for SQS `GJSQ01` JSON payloads.
//!
//! Bounds owned heap allocations during deserialization—including `Vec<String>` and
//! `Vec<Vec<u8>>` slot arrays, `Vec` doubling spare capacity, `BTreeMap` node slack,
//! and owned `String` buffers—so attribute-heavy replies cannot exceed their admitted
//! memory budget.

use super::types::{SqsMessage, SqsMessageAttributeValue};
use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use std::{collections::BTreeMap, fmt, mem::size_of};

pub(super) struct DecodeBudget {
    used: usize,
    limit: usize,
}

impl DecodeBudget {
    pub(super) const fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    pub(super) const fn used(&self) -> usize {
        self.used
    }

    fn refund(&mut self, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
    }

    fn charge<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
        let next = self.used.saturating_add(bytes);
        if next > self.limit {
            return Err(E::custom(format!(
                "decoded SQS RPC payload exceeds {} byte memory budget",
                self.limit
            )));
        }
        self.used = next;
        Ok(())
    }
}

/// Deserialize `T` from JSON `payload` while enforcing `max_decoded_bytes` on owned allocations.
pub(super) fn from_json_slice_budgeted<'de, T: Deserialize<'de>>(
    payload: &'de [u8],
    max_decoded_bytes: usize,
) -> Result<(T, usize), serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(payload);
    let mut budget = DecodeBudget::new(max_decoded_bytes);
    let mut root_slot = 0usize;
    let value = T::deserialize(BudgetedDeserializer {
        inner: &mut de,
        budget: &mut budget,
        slot_out: &mut root_slot,
    })?;
    de.end()?;
    Ok((value, budget.used()))
}

fn struct_slot_size(name: &'static str, fields: &'static [&'static str]) -> usize {
    match name {
        "SqsMessage" => size_of::<SqsMessage>(),
        "SqsMessageAttributeValue" => size_of::<SqsMessageAttributeValue>(),
        _ => fields.len().max(1).saturating_mul(size_of::<String>()),
    }
}

struct BudgetedDeserializer<'a, D> {
    inner: D,
    budget: &'a mut DecodeBudget,
    slot_out: &'a mut usize,
}

impl<'a, D> BudgetedDeserializer<'a, D> {
    /// The only visitor construction; each caller applies its slot rule first.
    fn budgeted<V>(
        self,
        inner: V,
        charge_strings: bool,
        is_struct: bool,
    ) -> (D, BudgetedVisitor<'a, V>) {
        let visitor = BudgetedVisitor {
            inner,
            budget: self.budget,
            charge_strings,
            is_struct,
            slot_out: self.slot_out,
        };
        (self.inner, visitor)
    }
}

macro_rules! forward_primitive {
    ($($method:ident => $ty:ty),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                *self.slot_out = size_of::<$ty>().max(1);
                self.inner.$method(visitor)
            }
        )*
    };
}

impl<'de, 'a, D: Deserializer<'de>> Deserializer<'de> for BudgetedDeserializer<'a, D> {
    type Error = D::Error;

    forward_primitive!(
        deserialize_bool => bool,
        deserialize_i8 => i8,
        deserialize_i16 => i16,
        deserialize_i32 => i32,
        deserialize_i64 => i64,
        deserialize_u8 => u8,
        deserialize_u16 => u16,
        deserialize_u32 => u32,
        deserialize_u64 => u64,
        deserialize_f32 => f32,
        deserialize_f64 => f64,
        deserialize_char => char,
        deserialize_unit => (),
        deserialize_identifier => usize,
        deserialize_ignored_any => u8,
    );

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<String>();
        let (inner, visitor) = self.budgeted(visitor, true, false);
        inner.deserialize_any(visitor)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<String>();
        let (inner, visitor) = self.budgeted(visitor, true, false);
        inner.deserialize_str(visitor)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<String>();
        let (inner, visitor) = self.budgeted(visitor, true, false);
        inner.deserialize_string(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<Vec<u8>>();
        let (inner, visitor) = self.budgeted(visitor, true, false);
        inner.deserialize_bytes(visitor)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<Vec<u8>>();
        let (inner, visitor) = self.budgeted(visitor, true, false);
        inner.deserialize_byte_buf(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<Option<String>>();
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_option(visitor)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.slot_out = 1;
        self.inner.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_newtype_struct(name, visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<Vec<u8>>();
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_seq(visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.slot_out = len.max(1).saturating_mul(size_of::<usize>());
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_tuple(len, visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.slot_out = len.max(1).saturating_mul(size_of::<usize>());
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_tuple_struct(name, len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<BTreeMap<String, String>>();
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_map(visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.slot_out = struct_slot_size(name, fields);
        let (inner, visitor) = self.budgeted(visitor, false, true);
        inner.deserialize_struct(name, fields, visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        *self.slot_out = size_of::<String>();
        let (inner, visitor) = self.budgeted(visitor, false, false);
        inner.deserialize_enum(name, variants, visitor)
    }
}

struct BudgetedVisitor<'a, V> {
    inner: V,
    budget: &'a mut DecodeBudget,
    charge_strings: bool,
    is_struct: bool,
    slot_out: &'a mut usize,
}

impl<V> BudgetedVisitor<'_, V> {
    /// Charges a string or byte payload when enabled, then yields the wrapped visitor.
    fn charge<E: de::Error>(self, bytes: usize) -> Result<V, E> {
        if self.charge_strings {
            self.budget.charge(bytes)?;
        }
        Ok(self.inner)
    }
}

impl<'de, V: Visitor<'de>> Visitor<'de> for BudgetedVisitor<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(f)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_unit()
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.visit_some(BudgetedDeserializer {
            inner: deserializer,
            budget: self.budget,
            slot_out: self.slot_out,
        })
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.inner.visit_newtype_struct(BudgetedDeserializer {
            inner: deserializer,
            budget: self.budget,
            slot_out: self.slot_out,
        })
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.charge(v.len())?.visit_str(v)
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        self.charge(v.len())?.visit_borrowed_str(v)
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.charge(v.capacity().max(v.len()))?.visit_string(v)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        self.charge(v.len())?.visit_bytes(v)
    }

    fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        self.charge(v.len())?.visit_borrowed_bytes(v)
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.charge(v.capacity().max(v.len()))?.visit_byte_buf(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_seq(BudgetedSeqAccess {
            inner: seq,
            budget: self.budget,
            len: 0,
            cap: 0,
            slot_size: 0,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_map(BudgetedMapAccess {
            inner: map,
            budget: self.budget,
            is_struct: self.is_struct,
            last_key_slot: 0,
        })
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_enum(BudgetedEnumAccess {
            inner: data,
            budget: self.budget,
        })
    }
}

struct BudgetedSeqAccess<'a, A> {
    inner: A,
    budget: &'a mut DecodeBudget,
    len: usize,
    cap: usize,
    slot_size: usize,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for BudgetedSeqAccess<'_, A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let precharged = if self.slot_size > 0 && self.len == self.cap {
            let next_cap = self.cap.saturating_mul(2);
            let bytes = next_cap
                .saturating_sub(self.cap)
                .saturating_mul(self.slot_size);
            self.budget.charge(bytes)?;
            Some((next_cap, bytes))
        } else {
            None
        };
        let mut elem_slot = 0usize;
        let out = self.inner.next_element_seed(BudgetedSeed {
            inner: seed,
            budget: self.budget,
            slot_out: &mut elem_slot,
        })?;
        if out.is_some() {
            if let Some((next_cap, _)) = precharged {
                self.cap = next_cap;
            }
            if self.len == 0 {
                let slot = elem_slot.max(1);
                let init_cap: usize = if slot == 1 { 8 } else { 4 };
                self.budget.charge(init_cap.saturating_mul(slot))?;
                self.slot_size = slot;
                self.cap = init_cap;
            }
            self.len += 1;
        } else if let Some((_, bytes)) = precharged {
            self.budget.refund(bytes);
        }
        Ok(out)
    }
}

struct BudgetedMapAccess<'a, A> {
    inner: A,
    budget: &'a mut DecodeBudget,
    is_struct: bool,
    last_key_slot: usize,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for BudgetedMapAccess<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let mut key_slot = 0usize;
        let out = self.inner.next_key_seed(BudgetedSeed {
            inner: seed,
            budget: self.budget,
            slot_out: &mut key_slot,
        })?;
        self.last_key_slot = key_slot;
        Ok(out)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let mut val_slot = 0usize;
        let out = self.inner.next_value_seed(BudgetedSeed {
            inner: seed,
            budget: self.budget,
            slot_out: &mut val_slot,
        })?;
        if !self.is_struct {
            let entry_bytes = self
                .last_key_slot
                .saturating_add(val_slot)
                .saturating_add(32)
                .saturating_mul(2);
            self.budget.charge(entry_bytes)?;
        }
        Ok(out)
    }
}

struct BudgetedEnumAccess<'a, A> {
    inner: A,
    budget: &'a mut DecodeBudget,
}

impl<'de, 'a, A: EnumAccess<'de>> EnumAccess<'de> for BudgetedEnumAccess<'a, A> {
    type Error = A::Error;
    type Variant = BudgetedVariantAccess<'a, A::Variant>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let mut slot = 0usize;
        let (val, variant) = self.inner.variant_seed(BudgetedSeed {
            inner: seed,
            budget: self.budget,
            slot_out: &mut slot,
        })?;
        Ok((
            val,
            BudgetedVariantAccess {
                inner: variant,
                budget: self.budget,
            },
        ))
    }
}

struct BudgetedVariantAccess<'a, A> {
    inner: A,
    budget: &'a mut DecodeBudget,
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for BudgetedVariantAccess<'_, A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        let mut slot = 0usize;
        self.inner.newtype_variant_seed(BudgetedSeed {
            inner: seed,
            budget: self.budget,
            slot_out: &mut slot,
        })
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let mut slot = 0usize;
        let (inner, visitor) = BudgetedDeserializer {
            inner: self.inner,
            budget: self.budget,
            slot_out: &mut slot,
        }
        .budgeted(visitor, false, false);
        inner.tuple_variant(len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let mut slot = 0usize;
        let (inner, visitor) = BudgetedDeserializer {
            inner: self.inner,
            budget: self.budget,
            slot_out: &mut slot,
        }
        .budgeted(visitor, false, true);
        inner.struct_variant(fields, visitor)
    }
}

struct BudgetedSeed<'a, T> {
    inner: T,
    budget: &'a mut DecodeBudget,
    slot_out: &'a mut usize,
}

impl<'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for BudgetedSeed<'_, T> {
    type Value = T::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.deserialize(BudgetedDeserializer {
            inner: deserializer,
            budget: self.budget,
            slot_out: self.slot_out,
        })
    }
}
