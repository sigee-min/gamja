//! Enforce metadata limits while decoding the potentially much larger code body.
use super::Architecture;
use crate::aws::validation::{validate_tag, validate_tag_count, validate_variable};
use serde::{
    Deserialize, Deserializer,
    de::{Error, MapAccess, Visitor},
};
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
        while let Some(Text(key)) = map.next_key()? {
            if matches!(self, Self::Tags) {
                validate_tag_count(fields.len() + 1).map_err(A::Error::custom)?;
            }
            if fields.contains_key(key.as_ref()) {
                return Err(A::Error::custom("duplicate metadata key"));
            }
            let Text(value) = map.next_value()?;
            match self {
                Self::Tags => validate_tag(&key, &value).map_err(A::Error::custom)?,
                Self::Variables => {
                    bytes = validate_variable(bytes, &key, &value).map_err(A::Error::custom)?;
                }
            }
            fields.insert(key.into_owned(), value.into_owned());
        }
        Ok(fields)
    }
}
