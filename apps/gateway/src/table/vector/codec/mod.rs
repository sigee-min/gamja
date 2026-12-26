//! JSON request decoders and response encoders for Dense, Hybrid, and Multi-Vector search.

mod request;
mod response;

pub(super) use request::{
    decode_hybrid_query_req, decode_multivec_query_req, decode_vector_query_req, embedding_input,
};
pub(super) use response::{encode_hybrid_resp, encode_multivec_resp, encode_vector_query_resp};

use crate::table::{
    error::DynamoError,
    mapper::{opt_bool, opt_str},
};
use contracts::table::{PayloadPredicate, PayloadValue};
use serde_json::{Map, Value};

pub(super) fn decode_payload_predicate(
    val: &Value,
    depth: usize,
) -> Result<PayloadPredicate, DynamoError> {
    if depth >= contracts::table::MAX_PAYLOAD_PREDICATE_DEPTH {
        return Err(DynamoError::validation(
            "payload predicate exceeds max nesting depth of 16",
        ));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("PayloadFilter must be a JSON object"))?;
    if obj.len() != 1 {
        return Err(DynamoError::validation(
            "PayloadFilter object must contain exactly one operator tag",
        ));
    }
    let Some((tag, inner)) = obj.iter().next() else {
        return Err(DynamoError::validation("PayloadFilter must not be empty"));
    };
    let filter = |op: &str| -> Result<_, DynamoError> {
        let m = inner.as_object().ok_or_else(|| {
            DynamoError::validation(format!("Payload {op} body must be an object"))
        })?;
        let attribute = opt_str(m, &["attribute", "Attribute"])?
            .ok_or_else(|| DynamoError::validation(format!("Payload {op} requires attribute")))?;
        Ok((m, attribute))
    };
    let tag_filter = |op: &str| -> Result<_, DynamoError> {
        let (m, attribute) = filter(op)?;
        let arr = m
            .get("tags")
            .or_else(|| m.get("Tags"))
            .and_then(Value::as_array)
            .ok_or_else(|| DynamoError::validation(format!("Payload {op} requires tags array")))?;
        let tags = arr
            .iter()
            .map(|t| {
                t.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| DynamoError::validation("payload tags must be strings"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((attribute, tags))
    };
    match tag.to_ascii_lowercase().as_str() {
        "eq" => {
            let (m, attribute) = filter("Eq")?;
            let v = m
                .get("value")
                .or_else(|| m.get("Value"))
                .ok_or_else(|| DynamoError::validation("Payload Eq requires value"))?;
            Ok(PayloadPredicate::Eq {
                attribute,
                value: decode_payload_value(v)?,
            })
        }
        "in" => {
            let (m, attribute) = filter("In")?;
            let arr = m
                .get("values")
                .or_else(|| m.get("Values"))
                .and_then(Value::as_array)
                .ok_or_else(|| DynamoError::validation("Payload In requires values array"))?;
            let values = arr
                .iter()
                .map(decode_payload_value)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PayloadPredicate::In { attribute, values })
        }
        tag @ ("range" | "rangebounds" | "range_bounds") => {
            let op = if tag == "range" {
                "Range"
            } else {
                "RangeBounds"
            };
            let (m, attribute) = filter(op)?;
            let min = opt_f64(m, &["min", "Min"])?;
            let max = opt_f64(m, &["max", "Max"])?;
            if tag == "range" {
                return Ok(PayloadPredicate::Range {
                    attribute,
                    min,
                    max,
                });
            }
            let required = |key, alias| {
                opt_bool(m, &[key, alias])?.ok_or_else(|| {
                    DynamoError::validation(format!("Payload RangeBounds requires {key}"))
                })
            };
            Ok(PayloadPredicate::RangeBounds {
                attribute,
                min,
                min_inclusive: required("min_inclusive", "MinInclusive")?,
                max,
                max_inclusive: required("max_inclusive", "MaxInclusive")?,
            })
        }
        "booleq" | "bool_eq" => {
            let (m, attribute) = filter("BoolEq")?;
            let value = m
                .get("value")
                .or_else(|| m.get("Value"))
                .and_then(Value::as_bool)
                .ok_or_else(|| DynamoError::validation("Payload BoolEq requires boolean value"))?;
            Ok(PayloadPredicate::BoolEq { attribute, value })
        }
        "tagcontainsany" | "tag_contains_any" => {
            let (attribute, tags) = tag_filter("TagContainsAny")?;
            Ok(PayloadPredicate::TagContainsAny { attribute, tags })
        }
        "tagcontainsall" | "tag_contains_all" => {
            let (attribute, tags) = tag_filter("TagContainsAll")?;
            Ok(PayloadPredicate::TagContainsAll { attribute, tags })
        }
        "and" => Ok(PayloadPredicate::And(decode_predicate_list(
            inner, "And", depth,
        )?)),
        "or" => Ok(PayloadPredicate::Or(decode_predicate_list(
            inner, "Or", depth,
        )?)),
        other => Err(DynamoError::validation(format!(
            "unsupported PayloadFilter operator '{other}'"
        ))),
    }
}

fn decode_predicate_list(
    inner: &Value,
    op: &str,
    depth: usize,
) -> Result<Vec<PayloadPredicate>, DynamoError> {
    let arr = inner
        .as_array()
        .ok_or_else(|| DynamoError::validation(format!("Payload {op} must be an array")))?;
    arr.iter()
        .map(|p| decode_payload_predicate(p, depth + 1))
        .collect()
}

fn opt_f64(obj: &Map<String, Value>, keys: &[&str]) -> Result<Option<f64>, DynamoError> {
    for k in keys {
        if let Some(v) = obj.get(*k)
            && !v.is_null()
        {
            return v
                .as_f64()
                .map(Some)
                .ok_or_else(|| DynamoError::validation("payload range bound must be a number"));
        }
    }
    Ok(None)
}

fn decode_payload_value(val: &Value) -> Result<PayloadValue, DynamoError> {
    if let Some(s) = val.as_str() {
        return Ok(PayloadValue::Keyword(s.to_owned()));
    }
    if let Some(b) = val.as_bool() {
        return Ok(PayloadValue::Bool(b));
    }
    if let Some(i) = val.as_i64() {
        return Ok(PayloadValue::Int(i));
    }
    if let Some(f) = val.as_f64() {
        return Ok(PayloadValue::Float(f));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| DynamoError::validation("invalid PayloadValue"))?;
    if let Some(v) = obj
        .get("Keyword")
        .or_else(|| obj.get("keyword"))
        .and_then(Value::as_str)
    {
        return Ok(PayloadValue::Keyword(v.to_owned()));
    }
    if let Some(v) = obj
        .get("Int")
        .or_else(|| obj.get("int"))
        .and_then(Value::as_i64)
    {
        return Ok(PayloadValue::Int(v));
    }
    if let Some(v) = obj
        .get("Float")
        .or_else(|| obj.get("float"))
        .and_then(Value::as_f64)
    {
        return Ok(PayloadValue::Float(v));
    }
    if let Some(v) = obj
        .get("Bool")
        .or_else(|| obj.get("bool"))
        .and_then(Value::as_bool)
    {
        return Ok(PayloadValue::Bool(v));
    }
    Err(DynamoError::validation("unsupported PayloadValue"))
}
