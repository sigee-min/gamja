//! Canonical JSON codecs for `AttributeValue`, `TableKey`, `Item`, and `TableSchema`.
//!
//! Single Source of Truth shared across `gamja-gw-table` (DynamoDB JSON 1.0 wire format)
//! and `gamja-console` (typed User Table items and schema creation DTOs).

use super::{AttributeType, KeyScalar};
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{Error, Result};
mod dynamo;
mod schema;
mod schema_ext;
mod schema_user;

/// The partition remains visible to routing and leading-key authorization.
/// Secondary indexes carry an opaque physical position including the base key.
pub enum QueryCursor<'a> {
    Primary(&'a super::KeySchema),
    Secondary(&'a super::KeyAttribute),
}

impl QueryCursor<'_> {
    fn position_name(pk: &super::KeyAttribute) -> &'static str {
        if pk.name == "GamjaGsiPosition" {
            "GamjaGsiPosition1"
        } else {
            "GamjaGsiPosition"
        }
    }

    pub fn encode(&self, key: &super::TableKey) -> serde_json::Value {
        match self {
            Self::Primary(schema) => serde_json::Value::Object(encode_key(key, schema)),
            Self::Secondary(pk) => {
                let schema = super::KeySchema {
                    partition_key: (*pk).clone(),
                    sort_key: Some(super::KeyAttribute {
                        name: Self::position_name(pk).into(),
                        kind: super::AttributeType::Binary,
                    }),
                };
                serde_json::Value::Object(encode_key(key, &schema))
            }
        }
    }

    pub fn decode(&self, value: &serde_json::Value) -> model::Result<super::TableKey> {
        match self {
            Self::Primary(schema) => decode_key(value, schema),
            Self::Secondary(pk) => {
                let mut fields = decode_item(value)?;
                let invalid =
                    || model::Error::InvalidArgument("invalid secondary continuation key".into());
                let Some(super::AttributeValue::B(position)) =
                    fields.remove(Self::position_name(pk))
                else {
                    return Err(invalid());
                };
                if fields.len() != 1 {
                    return Err(invalid());
                }
                let key = super::TableKey {
                    pk: fields
                        .get(&pk.name)
                        .ok_or_else(invalid)?
                        .as_key_scalar(pk.kind)?,
                    sk: Some(super::KeyScalar::Binary(position)),
                };
                key.validate_query_cursor()?;
                Ok(key)
            }
        }
    }
}

/// Parse a string-encoded partition/sort key scalar according to `kind`.
pub fn parse_key_scalar_str(raw: &str, kind: AttributeType) -> Result<KeyScalar> {
    let scalar = match kind {
        AttributeType::String => KeyScalar::String(raw.to_owned()),
        AttributeType::Number => KeyScalar::Number(raw.to_owned()),
        AttributeType::Binary => {
            let bytes = STANDARD
                .decode(raw)
                .map_err(|_| Error::InvalidArgument("invalid base64 binary key".into()))?;
            KeyScalar::Binary(bytes)
        }
    };
    scalar.validate()?;
    Ok(scalar)
}

pub use dynamo::{
    decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector, decode_item,
    decode_key, decode_multi_vector, decode_return_values, decode_sparse_vector, encode_attr_value,
    encode_item, encode_key, estimate_item_bytes,
};
pub use schema::{
    decode_create_table, decode_stream_specification, decode_table_description, parse_attr_type,
    parse_multi_vector_metric, parse_payload_field_type, parse_sparse_metric_tag,
    parse_sparse_tokenizer,
};
pub use schema_ext::{encode_create_table, encode_table_description};
pub use schema_user::{
    CreateUserTableRequest, UserTableKeySpec, UserTableMultiVecSpec, UserTablePayloadSpec,
    UserTableSparseSpec, UserTableVectorSpec, build_user_table_spec,
};
