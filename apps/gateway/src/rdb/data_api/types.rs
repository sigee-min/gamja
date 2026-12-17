//! Official AWS `RDSDataService` REST JSON request/response payloads and `Field` codec.

use super::error::DataApiError;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
pub use contracts::rdb::{
    AwsArrayValue, AwsField, BatchExecuteStatementResponse, BeginTransactionResponse,
    RollbackTransactionRequest, RollbackTransactionResponse, SqlParameter, UpdateResult,
};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbRow, RdbValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

/// `POST /Execute` (`ExecuteStatement`) request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteStatementRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub sql: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub parameters: Vec<SqlParameter>,
    #[serde(default)]
    pub transaction_id: Option<String>,
    #[serde(default = "default_true")]
    pub include_result_metadata: bool,
    #[serde(default)]
    pub continue_after_timeout: bool,
    #[serde(default)]
    pub format_records_as: Option<String>,
}

fn default_true() -> bool {
    true
}

/// Official AWS `ColumnMetadata` entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColumnMetadata {
    pub name: String,
    pub label: String,
    pub type_name: String,
    #[serde(rename = "type")]
    pub jdbc_type: i32,
    pub nullable: i32,
    pub array_base_column_type: i32,
    pub is_auto_increment: bool,
    pub is_case_sensitive: bool,
    pub is_currency: bool,
    pub is_signed: bool,
    pub precision: i32,
    pub scale: i32,
    pub schema_name: String,
    pub table_name: String,
}

/// `POST /Execute` (`ExecuteStatement`) response payload.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecuteStatementResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_metadata: Option<Vec<ColumnMetadata>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub records: Option<Vec<Vec<AwsField>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted_records: Option<String>,
    pub number_of_records_updated: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_fields: Option<Vec<AwsField>>,
}

/// `POST /BatchExecute` (`BatchExecuteStatement`) request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchExecuteStatementRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub sql: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
    #[serde(default)]
    pub parameter_sets: Vec<Vec<SqlParameter>>,
    #[serde(default)]
    pub transaction_id: Option<String>,
}

/// `POST /BeginTransaction` request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeginTransactionRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub schema: Option<String>,
}

/// `POST /CommitTransaction` request payload.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitTransactionRequest {
    pub resource_arn: String,
    #[serde(default)]
    pub secret_arn: Option<String>,
    pub transaction_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitTransactionResponse {
    pub transaction_status: String,
}

/// Convert an [`RdbValue`] into an official AWS `RDSDataService` [`AwsField`].
pub fn field_from_rdb(val: &RdbValue) -> AwsField {
    match val {
        RdbValue::Null => AwsField::Null,
        RdbValue::Bool(b) => AwsField::Bool(*b),
        RdbValue::Int2(v) => AwsField::Long(i64::from(*v)),
        RdbValue::Int4(v) => AwsField::Long(i64::from(*v)),
        RdbValue::Int8(v) => AwsField::Long(*v),
        RdbValue::Float4(v) => AwsField::Double(f64::from(*v)),
        RdbValue::Float8(v) => AwsField::Double(*v),
        RdbValue::Bytea(b) => AwsField::Blob(b.clone()),
        RdbValue::Array(elems) => AwsField::Array(array_from_rdb(elems)),
        other => AwsField::String(other.to_pg_text().unwrap_or_default()),
    }
}

/// Convert a validated AWS [`AwsField`] into an [`RdbValue`].
pub fn field_to_rdb(field: &AwsField, type_hint: Option<&str>) -> RdbValue {
    match field {
        AwsField::Null => RdbValue::Null,
        AwsField::Bool(b) => RdbValue::Bool(*b),
        AwsField::Long(n) => RdbValue::Int8(*n),
        AwsField::Double(f) => RdbValue::Float8(*f),
        AwsField::Blob(bytes) => RdbValue::Bytea(bytes.clone()),
        AwsField::Array(arr) => RdbValue::Array(array_to_rdb(arr)),
        AwsField::String(s) => match type_hint.map(str::to_ascii_uppercase).as_deref() {
            Some("JSON") => RdbValue::Jsonb(s.clone()),
            Some("DECIMAL") => RdbValue::Numeric(s.clone()),
            _ => RdbValue::Text(s.clone()),
        },
    }
}

fn array_from_rdb(elems: &[RdbValue]) -> AwsArrayValue {
    if !elems.is_empty() {
        if let Some(v) = elems
            .iter()
            .map(|e| match e {
                RdbValue::Bool(b) => Some(*b),
                _ => None,
            })
            .collect()
        {
            return AwsArrayValue::BooleanValues(v);
        }
        if let Some(v) = elems
            .iter()
            .map(|e| match e {
                RdbValue::Int2(v) => Some(i64::from(*v)),
                RdbValue::Int4(v) => Some(i64::from(*v)),
                RdbValue::Int8(v) => Some(*v),
                _ => None,
            })
            .collect()
        {
            return AwsArrayValue::LongValues(v);
        }
        if let Some(v) = elems
            .iter()
            .map(|e| match e {
                RdbValue::Float4(v) => Some(f64::from(*v)),
                RdbValue::Float8(v) => Some(*v),
                _ => None,
            })
            .collect()
        {
            return AwsArrayValue::DoubleValues(v);
        }
    }
    AwsArrayValue::StringValues(
        elems
            .iter()
            .map(|e| e.to_pg_text().unwrap_or_default())
            .collect(),
    )
}

fn array_to_rdb(arr: &AwsArrayValue) -> Vec<RdbValue> {
    match arr {
        AwsArrayValue::BooleanValues(v) => v.iter().copied().map(RdbValue::Bool).collect(),
        AwsArrayValue::LongValues(v) => v.iter().copied().map(RdbValue::Int8).collect(),
        AwsArrayValue::DoubleValues(v) => v.iter().copied().map(RdbValue::Float8).collect(),
        AwsArrayValue::StringValues(v) => v.iter().cloned().map(RdbValue::Text).collect(),
        AwsArrayValue::ArrayValues(v) => {
            v.iter().map(|a| RdbValue::Array(array_to_rdb(a))).collect()
        }
    }
}

/// Convert [`RdbColumnMeta`] into official AWS [`ColumnMetadata`].
pub fn column_metadata_from_rdb(col: &RdbColumnMeta, schema: &str) -> ColumnMetadata {
    let (jdbc_type, is_signed) = match col.col_type {
        RdbColumnType::Bool => (-7, false),
        RdbColumnType::Int2 => (5, true),
        RdbColumnType::Int4 => (4, true),
        RdbColumnType::Int8 => (-5, true),
        RdbColumnType::Float4 => (7, true),
        RdbColumnType::Float8 => (8, true),
        RdbColumnType::Numeric => (2, true),
        RdbColumnType::Bytea => (-2, false),
        RdbColumnType::Timestamp => (93, false),
        RdbColumnType::Timestamptz => (93, false),
        RdbColumnType::Array(_) => (2003, false),
        _ => (12, false), // VARCHAR / OTHER
    };
    ColumnMetadata {
        name: col.name.clone(),
        label: col.name.clone(),
        type_name: col.col_type.pg_type_name(),
        jdbc_type,
        nullable: i32::from(col.nullable),
        array_base_column_type: 0,
        is_auto_increment: false,
        is_case_sensitive: matches!(col.col_type, RdbColumnType::Text | RdbColumnType::Jsonb),
        is_currency: false,
        is_signed,
        precision: 0,
        scale: 0,
        schema_name: schema.to_owned(),
        table_name: String::new(),
    }
}

/// Format query rows as an AWS `formatRecordsAs: "JSON"` string (`[{"col": val}, ...]`).
pub fn format_records_as_json(
    columns: &[RdbColumnMeta],
    rows: &[RdbRow],
) -> Result<String, DataApiError> {
    let mut json_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = JsonMap::with_capacity(columns.len());
        for (idx, col) in columns.iter().enumerate() {
            let val = row.values.get(idx).unwrap_or(&RdbValue::Null);
            obj.insert(col.name.clone(), rdb_value_to_json(val));
        }
        json_rows.push(JsonValue::Object(obj));
    }
    serde_json::to_string(&json_rows)
        .map_err(|e| DataApiError::bad_request(format!("failed to serialize JSON records: {e}")))
}

fn rdb_value_to_json(val: &RdbValue) -> JsonValue {
    match val {
        RdbValue::Null => JsonValue::Null,
        RdbValue::Bool(b) => JsonValue::Bool(*b),
        RdbValue::Int2(v) => JsonValue::from(*v),
        RdbValue::Int4(v) => JsonValue::from(*v),
        RdbValue::Int8(v) => JsonValue::from(*v),
        RdbValue::Float4(v) => JsonValue::from(*v),
        RdbValue::Float8(v) => JsonValue::from(*v),
        RdbValue::Bytea(b) => JsonValue::String(B64.encode(b)),
        RdbValue::Jsonb(s) => {
            serde_json::from_str(s).unwrap_or_else(|_| JsonValue::String(s.clone()))
        }
        RdbValue::Array(elems) => JsonValue::Array(elems.iter().map(rdb_value_to_json).collect()),
        other => JsonValue::String(other.to_pg_text().unwrap_or_default()),
    }
}
