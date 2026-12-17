//! OIDC claims extraction, AWS session tags, and configured claim-to-tag / claim-capture helpers.

use super::verify::Claims;
use model::{Error, Result};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

enum ClaimValues<'a> {
    Empty,
    One(Option<Cow<'a, str>>),
    Strings(std::slice::Iter<'a, String>),
    JsonArray {
        iter: std::slice::Iter<'a, Value>,
        remaining: usize,
    },
}

impl<'a> Iterator for ClaimValues<'a> {
    type Item = Cow<'a, str>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(slot) => slot.take(),
            Self::Strings(iter) => iter.next().map(|s| Cow::Borrowed(s.as_str())),
            Self::JsonArray { iter, remaining } => {
                if *remaining == 0 {
                    return None;
                }
                for value in iter.by_ref() {
                    if let Some(s) = value.as_str() {
                        *remaining -= 1;
                        return Some(Cow::Borrowed(s));
                    }
                }
                None
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Empty => (0, Some(0)),
            Self::One(slot) => {
                let len = usize::from(slot.is_some());
                (len, Some(len))
            }
            Self::Strings(iter) => iter.size_hint(),
            Self::JsonArray { iter, remaining } => (0, Some(iter.len().min(*remaining))),
        }
    }
}

fn claim_values<'a>(claims: &'a Claims, key: &str) -> ClaimValues<'a> {
    match key {
        "groups" => ClaimValues::Strings(claims.groups.iter()),
        "roles" => ClaimValues::Strings(claims.roles.iter()),
        "sub" => ClaimValues::One(Some(Cow::Borrowed(claims.sub.as_str()))),
        "iss" => ClaimValues::One(Some(Cow::Borrowed(claims.iss.as_str()))),
        "aud" => ClaimValues::Strings(claims.aud.values().iter()),
        _ => match claims.extra.get(key) {
            Some(Value::String(s)) => ClaimValues::One(Some(Cow::Borrowed(s.as_str()))),
            Some(Value::Bool(b)) => {
                ClaimValues::One(Some(Cow::Borrowed(if *b { "true" } else { "false" })))
            }
            Some(Value::Number(n)) => ClaimValues::One(Some(Cow::Owned(n.to_string()))),
            Some(Value::Array(arr)) => ClaimValues::JsonArray {
                iter: arr.iter(),
                remaining: contracts::authz::MAX_CLAIM_VALUES_PER_KEY,
            },
            _ => ClaimValues::Empty,
        },
    }
}

pub(super) fn claim_strings(claims: &Claims, key: &str) -> Vec<String> {
    claim_values(claims, key).map(Cow::into_owned).collect()
}

fn first_claim_string(claims: &Claims, key: &str) -> Option<String> {
    claim_values(claims, key).next().map(Cow::into_owned)
}

pub(super) fn capture_configured_claims(
    claim_capture: &[String],
    claims: &Claims,
    captured: &mut BTreeMap<String, Vec<String>>,
) {
    for key in claim_capture {
        if captured.len() >= contracts::authz::MAX_PRINCIPAL_CLAIMS {
            break;
        }
        if captured.contains_key(key) {
            continue;
        }
        let vals = claim_strings(claims, key);
        if !vals.is_empty() {
            captured.insert(key.clone(), vals);
        }
    }
}

pub(super) fn extract_aws_oidc_tags(
    extra: &BTreeMap<String, Value>,
) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let mut tags = BTreeMap::new();
    let mut transitive = Vec::new();
    let Some(raw) = extra.get("https://aws.amazon.com/tags") else {
        return Ok((tags, transitive));
    };
    let obj = raw.as_object().ok_or_else(|| {
        Error::InvalidArgument("OIDC https://aws.amazon.com/tags must be an object".into())
    })?;
    if let Some(ptags) = obj.get("principal_tags") {
        let map = ptags
            .as_object()
            .ok_or_else(|| Error::InvalidArgument("principal_tags must be an object".into()))?;
        for (k, v) in map {
            let val = match v {
                Value::String(s) => s.clone(),
                Value::Array(arr) => arr
                    .first()
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| {
                        Error::InvalidArgument(
                            "principal_tags array entries must be strings".into(),
                        )
                    })?
                    .to_owned(),
                _ => {
                    return Err(Error::InvalidArgument(
                        "principal_tags values must be strings".into(),
                    ));
                }
            };
            if tags.len() >= contracts::authz::MAX_PRINCIPAL_TAGS {
                return Err(Error::InvalidArgument(
                    "OIDC principal_tags exceed maximum".into(),
                ));
            }
            tags.insert(k.clone(), val);
        }
    }
    if let Some(tkeys) = obj.get("transitive_tag_keys") {
        let arr = tkeys
            .as_array()
            .ok_or_else(|| Error::InvalidArgument("transitive_tag_keys must be an array".into()))?;
        for item in arr {
            let key = item.as_str().ok_or_else(|| {
                Error::InvalidArgument("transitive_tag_keys entries must be strings".into())
            })?;
            if transitive.len() >= contracts::authz::MAX_PRINCIPAL_TAGS {
                return Err(Error::InvalidArgument(
                    "OIDC transitive_tag_keys exceed maximum".into(),
                ));
            }
            transitive.push(key.to_owned());
        }
    }
    Ok((tags, transitive))
}

pub(super) fn apply_claim_to_tag(
    claim_to_tag: &BTreeMap<String, String>,
    claims: &Claims,
    tags: &mut BTreeMap<String, String>,
) {
    for (claim_key, tag_key) in claim_to_tag {
        if tags.contains_key(tag_key) {
            continue;
        }
        if tags.len() >= contracts::authz::MAX_PRINCIPAL_TAGS {
            break;
        }
        if let Some(first) = first_claim_string(claims, claim_key) {
            tags.insert(tag_key.clone(), first);
        }
    }
}

pub(super) fn extract_source_identity(extra: &BTreeMap<String, Value>) -> Result<Option<String>> {
    match extra.get("https://aws.amazon.com/source_identity") {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::InvalidArgument(
            "https://aws.amazon.com/source_identity must be a string".into(),
        )),
    }
}

