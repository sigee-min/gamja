//! JSON request decoders and response encoders for Dense, Hybrid, and Multi-Vector search.

mod request;
mod response;

pub(super) use request::{
    decode_hybrid_query_req, decode_multivec_query_req, decode_vector_query_req,
};
pub(super) use response::{encode_hybrid_resp, encode_multivec_resp, encode_vector_query_resp};

use crate::table::error::DynamoError;
use contracts::table::{PayloadPredicate, PayloadValue};
use serde_json::{Map, Value};

pub(super) fn get_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
}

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
    match tag.to_ascii_lowercase().as_str() {
        "eq" => {
            let m = as_filter_obj(inner, "Eq")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "Eq")?.to_owned();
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
            let m = as_filter_obj(inner, "In")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "In")?.to_owned();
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
        "range" => {
            let m = as_filter_obj(inner, "Range")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "Range")?.to_owned();
            let min = opt_f64(m, &["min", "Min"])?;
            let max = opt_f64(m, &["max", "Max"])?;
            Ok(PayloadPredicate::Range {
                attribute,
                min,
                max,
            })
        }
        "booleq" | "bool_eq" => {
            let m = as_filter_obj(inner, "BoolEq")?;
            let attribute = req_filter_str(m, &["attribute", "Attribute"], "BoolEq")?.to_owned();
            let value = m
                .get("value")
                .or_else(|| m.get("Value"))
                .and_then(Value::as_bool)
                .ok_or_else(|| DynamoError::validation("Payload BoolEq requires boolean value"))?;
            Ok(PayloadPredicate::BoolEq { attribute, value })
        }
        "tagcontainsany" | "tag_contains_any" => {
            let m = as_filter_obj(inner, "TagContainsAny")?;
            let attribute =
                req_filter_str(m, &["attribute", "Attribute"], "TagContainsAny")?.to_owned();
            let arr = m
                .get("tags")
                .or_else(|| m.get("Tags"))
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    DynamoError::validation("Payload TagContainsAny requires tags array")
                })?;
            let tags = arr
                .iter()
                .map(|t| {
                    t.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| DynamoError::validation("payload tags must be strings"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(PayloadPredicate::TagContainsAny { attribute, tags })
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

fn as_filter_obj<'a>(val: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    val.as_object()
        .ok_or_else(|| DynamoError::validation(format!("Payload {op} body must be an object")))
}

fn req_filter_str<'a>(
    obj: &'a Map<String, Value>,
    keys: &[&str],
    op: &str,
) -> Result<&'a str, DynamoError> {
    get_str(obj, keys)
        .ok_or_else(|| DynamoError::validation(format!("Payload {op} requires attribute")))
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
