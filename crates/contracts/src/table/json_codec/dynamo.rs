//! DynamoDB JSON 1.0 codec for `AttributeValue`, `Item`, and `TableKey`.

use crate::table::{
    AttributeValue, Item, KeySchema, MAX_ATTRIBUTE_DEPTH, MAX_ITEM_BYTES, MAX_MULTI_VECTOR_DIM,
    MAX_MULTI_VECTOR_TOKENS, MAX_SPARSE_TERMS, MAX_VECTOR_DIMENSION, ReturnValues, TableKey,
    ensure, invalid,
    item::{add_bytes, check_collection_len, check_item_len, validate_item_attr_name},
    validate_item,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;

// Charge the logical item size before copying each part of the JSON value.
struct ByteBudget {
    used: usize,
    limit: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        add_bytes(&mut self.used, bytes, self.limit)
    }
}

/// Decode a DynamoDB JSON 1.0 `AttributeValue` object (`{"S": ...}`, `{"N": ...}`, `{"V": [...]}`, etc.).
pub fn decode_attr_value(val: &Value) -> Result<AttributeValue> {
    let decoded = decode_attr_inner(val, 0, &mut ByteBudget::new(MAX_ITEM_BYTES))?;
    decoded.validate()?;
    Ok(decoded)
}

fn decode_attr_inner(val: &Value, depth: usize, budget: &mut ByteBudget) -> Result<AttributeValue> {
    ensure(
        depth < MAX_ATTRIBUTE_DEPTH,
        "AttributeValue exceeds maximum nesting depth of 32",
    )?;
    let obj = val
        .as_object()
        .ok_or_else(|| invalid("AttributeValue must be a JSON object"))?;
    let (tag, inner) = match obj.iter().next() {
        Some(pair) if obj.len() == 1 => pair,
        _ => {
            return Err(invalid(
                "AttributeValue object must contain exactly one type tag",
            ));
        }
    };
    let decoded = match tag.as_str() {
        "S" | "N" => {
            let text = inner.as_str().ok_or_else(|| {
                Error::InvalidArgument(format!("AttributeValue {tag} must be a string").into())
            })?;
            budget.charge(text.len())?;
            if tag == "S" {
                AttributeValue::S(text.to_owned())
            } else {
                AttributeValue::N(text.to_owned())
            }
        }
        "B" => {
            let b64 = inner
                .as_str()
                .ok_or_else(|| invalid("AttributeValue B must be base64 string"))?;
            AttributeValue::B(decode_binary(b64, "AttributeValue B", budget)?)
        }
        "BOOL" => {
            budget.charge(1)?;
            AttributeValue::Bool(
                inner
                    .as_bool()
                    .ok_or_else(|| invalid("AttributeValue BOOL must be boolean"))?,
            )
        }
        "NULL" => {
            budget.charge(1)?;
            ensure(
                inner.as_bool() == Some(true),
                "AttributeValue NULL must be true",
            )?;
            AttributeValue::Null
        }
        "L" => {
            let arr = inner
                .as_array()
                .ok_or_else(|| invalid("AttributeValue L must be an array"))?;
            check_collection_len(arr.len())?;
            budget.charge(4)?;
            AttributeValue::L(
                arr.iter()
                    .map(|e| decode_attr_inner(e, depth + 1, budget))
                    .collect::<Result<_>>()?,
            )
        }
        "M" => {
            let map = inner
                .as_object()
                .ok_or_else(|| invalid("AttributeValue M must be an object"))?;
            check_collection_len(map.len())?;
            budget.charge(4)?;
            AttributeValue::M(decode_fields(map, depth + 1, budget)?)
        }
        "SS" => AttributeValue::Ss(decode_string_array(inner, "SS", budget)?),
        "NS" => AttributeValue::Ns(decode_string_array(inner, "NS", budget)?),
        "BS" => {
            let arr = inner
                .as_array()
                .ok_or_else(|| invalid("AttributeValue BS must be an array"))?;
            check_collection_len(arr.len())?;
            AttributeValue::Bs(
                arr.iter()
                    .map(|e| {
                        let s = e.as_str().ok_or_else(|| {
                            invalid("AttributeValue BS elements must be base64 strings")
                        })?;
                        decode_binary(s, "BS", budget)
                    })
                    .collect::<Result<_>>()?,
            )
        }
        "V" => AttributeValue::V(decode_f32_slice_bounded(
            inner,
            MAX_VECTOR_DIMENSION as usize,
            "vector",
            budget,
        )?),
        "SV" => AttributeValue::SparseVector(decode_sparse_vector_bounded(inner, budget)?),
        "MV" => AttributeValue::MultiVector(decode_multi_vector_bounded(inner, budget)?),
        other => {
            return Err(Error::InvalidArgument(
                format!("unsupported AttributeValue type tag '{other}'").into(),
            ));
        }
    };
    Ok(decoded)
}

fn decode_binary(encoded: &str, label: &str, budget: &mut ByteBudget) -> Result<Vec<u8>> {
    let invalid_base64 = || Error::InvalidArgument(format!("invalid base64 in {label}").into());
    if !encoded.len().is_multiple_of(4) {
        return Err(invalid_base64());
    }
    // STANDARD requires padding, so the final quartet gives the exact decoded length.
    let padding = if encoded.ends_with("==") {
        2
    } else {
        usize::from(encoded.ends_with('='))
    };
    budget.charge(base64::decoded_len_estimate(encoded.len()) - padding)?;
    STANDARD.decode(encoded).map_err(|_| invalid_base64())
}

fn decode_string_array(val: &Value, tag: &str, budget: &mut ByteBudget) -> Result<Vec<String>> {
    let arr = val.as_array().ok_or_else(|| {
        Error::InvalidArgument(format!("AttributeValue {tag} must be an array").into())
    })?;
    check_collection_len(arr.len())?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let s = elem.as_str().ok_or_else(|| {
            Error::InvalidArgument(format!("AttributeValue {tag} elements must be strings").into())
        })?;
        budget.charge(s.len())?;
        out.push(s.to_owned());
    }
    Ok(out)
}

pub fn decode_f32_vector(val: &Value) -> Result<Vec<f32>> {
    decode_f32_slice_bounded(
        val,
        MAX_VECTOR_DIMENSION as usize,
        "vector",
        &mut ByteBudget::new(usize::MAX),
    )
}

fn decode_f32_slice_bounded(
    val: &Value,
    max_dim: usize,
    label: &str,
    budget: &mut ByteBudget,
) -> Result<Vec<f32>> {
    let arr = val.as_array().ok_or_else(|| {
        Error::InvalidArgument(format!("{label} must be a JSON array of numbers").into())
    })?;
    if arr.is_empty() || arr.len() > max_dim {
        return Err(Error::InvalidArgument(
            format!("{label} dimension must be within 1..={max_dim}").into(),
        ));
    }
    budget.charge(arr.len() * size_of::<f32>())?;
    let mut out = Vec::with_capacity(arr.len());
    for elem in arr {
        let f = elem.as_f64().ok_or_else(|| {
            Error::InvalidArgument(format!("{label} elements must be numbers").into())
        })? as f32;
        if !f.is_finite() {
            return Err(Error::InvalidArgument(
                format!("{label} elements must be finite").into(),
            ));
        }
        out.push(f);
    }
    Ok(out)
}

/// Decode sparse vector from `[[term_id, weight], ...]` or `{"term_id": weight}`.
pub fn decode_sparse_vector(val: &Value) -> Result<Vec<(u32, f32)>> {
    decode_sparse_vector_bounded(val, &mut ByteBudget::new(usize::MAX))
}

fn parse_sparse_weight(raw: &Value) -> Result<f32> {
    let w = raw
        .as_f64()
        .ok_or_else(|| invalid("sparse vector weight must be a number"))? as f32;
    ensure(
        w.is_finite() && w > 0.0,
        "sparse vector weights must be finite and > 0.0",
    )?;
    Ok(w)
}

fn decode_sparse_vector_bounded(val: &Value, budget: &mut ByteBudget) -> Result<Vec<(u32, f32)>> {
    let charge = |len: usize, budget: &mut ByteBudget| -> Result<()> {
        ensure(
            len <= MAX_SPARSE_TERMS,
            "sparse vector exceeds maximum of 16384 terms",
        )?;
        budget.charge(4 + len * (size_of::<u32>() + size_of::<f32>()))
    };
    if let Some(arr) = val.as_array() {
        charge(arr.len(), budget)?;
        return arr
            .iter()
            .map(|pair| {
                let elems = pair
                    .as_array()
                    .ok_or_else(|| invalid("sparse vector entry must be [term_id, weight]"))?;
                ensure(
                    elems.len() == 2,
                    "sparse vector entry must have exactly 2 elements [term_id, weight]",
                )?;
                let raw_id = elems[0]
                    .as_u64()
                    .ok_or_else(|| invalid("sparse vector term_id must be an unsigned integer"))?;
                let id = u32::try_from(raw_id)
                    .map_err(|_| invalid("sparse vector term_id exceeds u32"))?;
                Ok((id, parse_sparse_weight(&elems[1])?))
            })
            .collect();
    }
    if let Some(obj) = val.as_object() {
        charge(obj.len(), budget)?;
        let mut out: Vec<_> = obj
            .iter()
            .map(|(k, w)| {
                let id: u32 = k
                    .parse()
                    .map_err(|_| invalid("sparse vector object key must be a u32 term_id"))?;
                Ok((id, parse_sparse_weight(w)?))
            })
            .collect::<Result<_>>()?;
        out.sort_by_key(|&(id, _)| id);
        return Ok(out);
    }
    Err(invalid(
        "sparse vector must be [[term_id, weight], ...] or {\"term_id\": weight}",
    ))
}

/// Decode multi-vector token matrix `[[f32, ...], ...]`.
pub fn decode_multi_vector(val: &Value) -> Result<Vec<Vec<f32>>> {
    decode_multi_vector_bounded(val, &mut ByteBudget::new(usize::MAX))
}

fn decode_multi_vector_bounded(val: &Value, budget: &mut ByteBudget) -> Result<Vec<Vec<f32>>> {
    let arr = val.as_array().ok_or_else(|| {
        Error::InvalidArgument("multi-vector must be a JSON array of vectors".into())
    })?;
    if arr.is_empty() || arr.len() > MAX_MULTI_VECTOR_TOKENS {
        return Err(Error::InvalidArgument(
            "multi-vector token count must be within 1..=2048".into(),
        ));
    }
    budget.charge(4)?;
    let mut out = Vec::with_capacity(arr.len());
    for tok in arr {
        out.push(decode_f32_slice_bounded(
            tok,
            MAX_MULTI_VECTOR_DIM,
            "multi-vector token",
            budget,
        )?);
    }
    Ok(out)
}

fn encode_f32_slice(vec: &[f32]) -> Value {
    let nums = vec.iter().map(|&f| Value::from(f64::from(f))).collect();
    Value::Array(nums)
}

/// Validate an `AttributeValue` and encode it to DynamoDB JSON 1.0.
pub fn encode_attr_value(val: &AttributeValue) -> Result<Value> {
    val.validate()?;
    Ok(encode_validated_attr(val))
}

// The public encoders validate the entire tree before building JSON, so
// converting a vector element to a JSON float always preserves its value.
fn encode_validated_attr(val: &AttributeValue) -> Value {
    let (tag, inner) = match val {
        AttributeValue::S(s) => ("S", Value::String(s.clone())),
        AttributeValue::N(n) => ("N", Value::String(n.clone())),
        AttributeValue::B(b) => ("B", Value::String(STANDARD.encode(b))),
        AttributeValue::Bool(b) => ("BOOL", Value::Bool(*b)),
        AttributeValue::Null => ("NULL", Value::Bool(true)),
        AttributeValue::L(list) => (
            "L",
            Value::Array(list.iter().map(encode_validated_attr).collect()),
        ),
        AttributeValue::M(map) => ("M", Value::Object(encode_validated_item(map))),
        AttributeValue::Ss(ss) => (
            "SS",
            Value::Array(ss.iter().cloned().map(Value::String).collect()),
        ),
        AttributeValue::Ns(ns) => (
            "NS",
            Value::Array(ns.iter().cloned().map(Value::String).collect()),
        ),
        AttributeValue::Bs(bs) => (
            "BS",
            Value::Array(
                bs.iter()
                    .map(|b| Value::String(STANDARD.encode(b)))
                    .collect(),
            ),
        ),
        AttributeValue::V(vec) => ("V", encode_f32_slice(vec)),
        AttributeValue::SparseVector(terms) => (
            "SV",
            Value::Array(
                terms
                    .iter()
                    .map(|&(id, w)| {
                        Value::Array(vec![
                            Value::Number(Number::from(id)),
                            Value::from(f64::from(w)),
                        ])
                    })
                    .collect(),
            ),
        ),
        AttributeValue::MultiVector(tokens) => (
            "MV",
            Value::Array(tokens.iter().map(|t| encode_f32_slice(t)).collect()),
        ),
    };
    Value::Object(Map::from_iter([(tag.to_owned(), inner)]))
}

pub fn decode_item(val: &Value) -> Result<Item> {
    let obj = val
        .as_object()
        .ok_or_else(|| Error::InvalidArgument("Item must be a JSON object".into()))?;
    check_item_len(obj.len())?;
    let item = decode_fields(obj, 0, &mut ByteBudget::new(MAX_ITEM_BYTES))?;
    validate_item(&item)?;
    Ok(item)
}

fn decode_fields(map: &Map<String, Value>, depth: usize, budget: &mut ByteBudget) -> Result<Item> {
    let mut out = BTreeMap::new();
    for (name, value) in map {
        validate_item_attr_name(name)?;
        budget.charge(name.len())?;
        let value = decode_attr_inner(value, depth, budget)?;
        out.insert(name.clone(), value);
    }
    Ok(out)
}

/// Validate an item and encode it to a DynamoDB JSON 1.0 object.
pub fn encode_item(item: &Item) -> Result<Map<String, Value>> {
    validate_item(item)?;
    Ok(encode_validated_item(item))
}

fn encode_validated_item(item: &Item) -> Map<String, Value> {
    let mut out = Map::with_capacity(item.len());
    for (k, v) in item {
        out.insert(k.clone(), encode_validated_attr(v));
    }
    out
}

pub fn decode_key(val: &Value, schema: &KeySchema) -> Result<TableKey> {
    let item = decode_item(val)?;
    let expected_len = if schema.sort_key.is_some() { 2 } else { 1 };
    if item.len() != expected_len {
        return Err(Error::InvalidArgument(
            "Key attributes must match table KeySchema".into(),
        ));
    }
    TableKey::from_item(&item, schema)
}

pub fn encode_key(key: &TableKey, schema: &KeySchema) -> Map<String, Value> {
    let mut map = Map::with_capacity(2);
    map.insert(
        schema.partition_key.name.clone(),
        encode_validated_attr(&key.pk.to_attribute_value()),
    );
    if let (Some(sk_attr), Some(sk_val)) = (&schema.sort_key, &key.sk) {
        map.insert(
            sk_attr.name.clone(),
            encode_validated_attr(&sk_val.to_attribute_value()),
        );
    }
    map
}

fn decode_opt_map<T>(
    val: Option<&Value>,
    obj_err: &'static str,
    mut parse: impl FnMut(&Value) -> Result<T>,
) -> Result<BTreeMap<String, T>> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v.as_object().ok_or_else(|| invalid(obj_err))?;
    obj.iter()
        .map(|(k, raw)| Ok((k.clone(), parse(raw)?)))
        .collect()
}

pub fn decode_attr_names(val: Option<&Value>) -> Result<BTreeMap<String, String>> {
    decode_opt_map(val, "ExpressionAttributeNames must be an object", |raw| {
        raw.as_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid("ExpressionAttributeNames values must be strings"))
    })
}

pub fn decode_attr_values(val: Option<&Value>) -> Result<BTreeMap<String, AttributeValue>> {
    decode_opt_map(
        val,
        "ExpressionAttributeValues must be an object",
        decode_attr_value,
    )
}

pub fn decode_return_values(val: Option<&Value>) -> Result<ReturnValues> {
    let Some(v) = val else {
        return Ok(ReturnValues::None);
    };
    let s = v
        .as_str()
        .ok_or_else(|| Error::InvalidArgument("ReturnValues must be a string".into()))?;
    match s {
        "NONE" => Ok(ReturnValues::None),
        "ALL_OLD" => Ok(ReturnValues::AllOld),
        "ALL_NEW" => Ok(ReturnValues::AllNew),
        "UPDATED_OLD" => Ok(ReturnValues::UpdatedOld),
        "UPDATED_NEW" => Ok(ReturnValues::UpdatedNew),
        other => Err(Error::InvalidArgument(
            format!("unsupported ReturnValues '{other}'").into(),
        )),
    }
}

/// Approximate logical byte footprint of an `Item` for WCU/RCU metering.
pub fn estimate_item_bytes(item: &Item) -> usize {
    item.iter()
        .map(|(k, v)| k.len() + estimate_attr_bytes(v))
        .sum()
}

fn estimate_attr_bytes(val: &AttributeValue) -> usize {
    match val {
        AttributeValue::S(s) | AttributeValue::N(s) => s.len(),
        AttributeValue::B(b) => b.len(),
        AttributeValue::Bool(_) | AttributeValue::Null => 1,
        AttributeValue::L(l) => l.iter().map(estimate_attr_bytes).sum(),
        AttributeValue::M(m) => m
            .iter()
            .map(|(k, v)| k.len() + estimate_attr_bytes(v))
            .sum(),
        AttributeValue::Ss(ss) | AttributeValue::Ns(ss) => ss.iter().map(String::len).sum(),
        AttributeValue::Bs(bs) => bs.iter().map(Vec::len).sum(),
        AttributeValue::V(v) => v.len().saturating_mul(4),
        AttributeValue::SparseVector(terms) => 4usize.saturating_add(terms.len().saturating_mul(8)),
        AttributeValue::MultiVector(tokens) => 4usize.saturating_add(
            tokens
                .iter()
                .map(|t| t.len().saturating_mul(4))
                .sum::<usize>(),
        ),
    }
}
