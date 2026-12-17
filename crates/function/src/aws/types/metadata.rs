//! Enforce metadata limits while decoding the potentially much larger code body.
use super::Architecture;
use crate::aws::validation as limits;
use serde::{
    Deserialize, Deserializer,
    de::{DeserializeSeed, EnumAccess, Error, MapAccess, VariantAccess, Visitor},
};
use serde_json::value::RawValue;
use std::{borrow::Cow, collections::BTreeMap, fmt};

type Fields = BTreeMap<String, String>;

pub(super) fn architectures<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<Option<Vec<Architecture>>, D::Error> {
    Option::<[Architecture; 1]>::deserialize(de).map(|items| items.map(Vec::from))
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Tags(#[serde(deserialize_with = "read_tags")] Fields);

fn read_tags<'de, D: Deserializer<'de>>(de: D) -> Result<Fields, D::Error> {
    de.deserialize_map(Metadata::Tags)
}

pub(super) fn tags<'de, D: Deserializer<'de>>(de: D) -> Result<Option<Fields>, D::Error> {
    Option::<Tags>::deserialize(de).map(|tags| tags.map(|t| t.0))
}

pub(super) fn variables<'de, D: Deserializer<'de>>(de: D) -> Result<Fields, D::Error> {
    de.deserialize_map(Metadata::Variables)
}

// Borrow unescaped JSON strings until the entry fits the budget.
#[derive(Deserialize)]
#[serde(transparent)]
struct Text<'a>(#[serde(borrow)] Cow<'a, str>);

// A Unicode scalar uses at most two JSON UTF-16 escapes. A decoded UTF-8
// byte costs at most one escape. Include both quotes in the wire ceiling.
const ESCAPE_BYTES: usize = 6;
const SCALAR_BYTES: usize = 2 * ESCAPE_BYTES;

fn decode<'a, E: Error>(
    raw: &'a RawValue,
    limit: usize,
    error: fn() -> crate::FunctionError,
) -> Result<Cow<'a, str>, E> {
    if raw.get().len() > limit + 2 {
        return Err(E::custom(error()));
    }
    let Text(text) = serde_json::from_str(raw.get()).map_err(E::custom)?;
    Ok(text)
}

// serde_json checks for a quote before deserializing an enum tag, both
// for a bare string and for the first key of an externally tagged object.
// Thus RawValue only ever scans a string, never an arbitrary nested value.
struct StringToken;

impl<'de> DeserializeSeed<'de> for StringToken {
    type Value = &'de RawValue;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_enum("metadata string", &[], self)
    }
}

impl<'de> Visitor<'de> for StringToken {
    type Value = &'de RawValue;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a metadata string")
    }

    fn visit_enum<A: EnumAccess<'de>>(self, access: A) -> Result<Self::Value, A::Error> {
        let (raw, variant) = access.variant::<&RawValue>()?;
        // Only objects supply a payload. Probe without consuming it, since
        // unit_variant would also accept an object with a null payload.
        if variant.newtype_variant::<PayloadPresent>().is_ok() {
            return Err(A::Error::custom("expected a metadata string"));
        }
        Ok(raw)
    }
}

struct PayloadPresent;

impl<'de> Deserialize<'de> for PayloadPresent {
    fn deserialize<D: Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        Ok(Self)
    }
}

enum Metadata {
    Tags,
    Variables,
}

impl<'de> Visitor<'de> for Metadata {
    type Value = Fields;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map of strings")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
        let mut fields = Fields::new();
        let mut bytes = 0;
        // Borrow the raw token from the request slice. Asking serde_json for
        // text directly would grow its unescape scratch before validation.
        while let Some(raw) = map.next_key::<&RawValue>()? {
            let key = match self {
                Self::Tags => {
                    limits::validate_tag_count(fields.len() + 1).map_err(A::Error::custom)?;
                    let key = decode(
                        raw,
                        limits::TAG_KEY_CHARS * SCALAR_BYTES,
                        limits::invalid_tag,
                    )?;
                    limits::validate_tag_key(&key).map_err(A::Error::custom)?;
                    key
                }
                Self::Variables => {
                    let key = decode(
                        raw,
                        (limits::MAX_ENVIRONMENT_BYTES - bytes) * ESCAPE_BYTES,
                        limits::environment_too_large,
                    )?;
                    bytes = limits::validate_variable_key(bytes, &key).map_err(A::Error::custom)?;
                    key
                }
            };
            if fields.contains_key(key.as_ref()) {
                return Err(A::Error::custom("duplicate metadata key"));
            }
            let raw = map.next_value_seed(StringToken)?;
            let value = match self {
                Self::Tags => {
                    let value = decode(
                        raw,
                        limits::TAG_VALUE_CHARS * SCALAR_BYTES,
                        limits::invalid_tag,
                    )?;
                    limits::validate_tag_value(&value).map_err(A::Error::custom)?;
                    value
                }
                Self::Variables => {
                    let value = decode(
                        raw,
                        (limits::MAX_ENVIRONMENT_BYTES - bytes) * ESCAPE_BYTES,
                        limits::environment_too_large,
                    )?;
                    bytes =
                        limits::validate_variable_value(bytes, &value).map_err(A::Error::custom)?;
                    value
                }
            };
            fields.insert(key.into_owned(), value.into_owned());
        }
        Ok(fields)
    }
}
