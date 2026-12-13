//! Canonical JSON codecs for `AttributeValue`, `TableKey`, `Item`, and `TableSchema`.
//!
//! Single Source of Truth shared across `gamja-gw-table` (DynamoDB JSON 1.0 wire format)
//! and `gamja-console` (User Table document JSON + schema creation DTOs).

mod document;
mod dynamo;
mod schema;
mod schema_ext;
mod schema_user;

/// The partition remains visible to routing and leading-key authorization.
/// Only live GSIs use an opaque physical position. Branches use logical keys.
pub enum QueryCursor<'a> {
    Logical(std::borrow::Cow<'a, super::KeySchema>),
    Gsi(&'a super::KeyAttribute),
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
            Self::Logical(schema) => serde_json::Value::Object(encode_key(key, schema)),
            Self::Gsi(pk) => {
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
            Self::Logical(schema) => decode_key(value, schema),
            Self::Gsi(pk) => {
                let mut fields = decode_item(value)?;
                let invalid =
                    || model::Error::InvalidArgument("invalid GSI continuation key".into());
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

pub use document::{
    attr_to_document_json, document_json_to_item, document_json_to_table_key,
    item_to_document_json, parse_key_scalar_str,
};
pub use dynamo::{
    decode_attr_names, decode_attr_value, decode_attr_values, decode_f32_vector, decode_item,
    decode_key, decode_multi_vector, decode_return_values, decode_sparse_vector, encode_attr_value,
    encode_item, encode_key, estimate_item_bytes,
};
pub use schema::{
    decode_create_table, decode_stream_specification, parse_attr_type, parse_multi_vector_metric,
    parse_payload_field_type, parse_sparse_metric_tag, parse_sparse_tokenizer,
};
pub use schema_ext::encode_table_description;
pub use schema_user::{
    CreateUserTableRequest, UserTableKeySpec, UserTableMultiVecSpec, UserTablePayloadSpec,
    UserTableSparseSpec, UserTableVectorSpec, build_user_table_spec,
};
