//! Thin `DynamoError`-mapping adapter over [`contracts::table::json_codec`].

use crate::table::error::{DynamoError, DynamoErrorCode, DynamoErrorMapper};
use contracts::table::{
    AttributeValue, Item, KeySchema, ReturnValues, TableKey, TableSpec, json_codec,
};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub use contracts::table::json_codec::{encode_key, encode_table_description, estimate_item_bytes};

pub fn encode_item(item: &Item) -> Result<Map<String, Value>, DynamoError> {
    json_codec::encode_item(item)
        .map_err(|err| DynamoError::new(DynamoErrorCode::InternalServerError, err.to_string()))
}

pub fn decode_attr_value(val: &Value) -> Result<AttributeValue, DynamoError> {
    json_codec::decode_attr_value(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_f32_vector(val: &Value) -> Result<Vec<f32>, DynamoError> {
    json_codec::decode_f32_vector(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_sparse_vector(val: &Value) -> Result<Vec<(u32, f32)>, DynamoError> {
    json_codec::decode_sparse_vector(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_multi_vector(val: &Value) -> Result<Vec<Vec<f32>>, DynamoError> {
    json_codec::decode_multi_vector(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_item(val: &Value) -> Result<Item, DynamoError> {
    json_codec::decode_item(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_key(val: &Value, schema: &KeySchema) -> Result<TableKey, DynamoError> {
    json_codec::decode_key(val, schema).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_attr_names(val: Option<&Value>) -> Result<BTreeMap<String, String>, DynamoError> {
    json_codec::decode_attr_names(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_attr_values(
    val: Option<&Value>,
) -> Result<BTreeMap<String, AttributeValue>, DynamoError> {
    json_codec::decode_attr_values(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_return_values(val: Option<&Value>) -> Result<ReturnValues, DynamoError> {
    json_codec::decode_return_values(val).map_err(DynamoErrorMapper::from_model_error)
}

pub fn decode_create_table(
    val: &Value,
    now_ms: u64,
    ownership: contracts::table::TableOwnership,
) -> Result<(TableSpec, usize), DynamoError> {
    json_codec::decode_create_table(val, now_ms, ownership)
        .map_err(DynamoErrorMapper::from_model_error)
}
