//! Official AWS `RDSDataService` REST JSON conversion helpers and re-exported canonical payloads.

use super::error::DataApiError;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
pub use contracts::rdb::{
    AwsArrayValue, AwsField, BatchExecuteStatementRequest, BatchExecuteStatementResponse,
    BeginTransactionRequest, BeginTransactionResponse, ColumnMetadata, CommitTransactionRequest,
    CommitTransactionResponse, ExecuteStatementRequest, ExecuteStatementResponse,
    RollbackTransactionRequest, RollbackTransactionResponse, SqlParameter, UpdateResult,
};
use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbRow, RdbValue, parse_numeric_text, validate_jsonb,
};
use serde_json::{Map as JsonMap, Value as JsonValue};
use std::collections::HashSet;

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
pub fn field_to_rdb(field: &AwsField, type_hint: Option<&str>) -> Result<RdbValue, DataApiError> {
    match field {
        AwsField::Null => Ok(RdbValue::Null),
        AwsField::Bool(b) => Ok(RdbValue::Bool(*b)),
        AwsField::Long(n) => Ok(RdbValue::Int8(*n)),
        AwsField::Double(f) => Ok(RdbValue::Float8(*f)),
        AwsField::Blob(bytes) => Ok(RdbValue::Bytea(bytes.clone())),
        AwsField::Array(arr) => Ok(RdbValue::Array(array_to_rdb(arr))),
        AwsField::String(s) => match type_hint.map(str::to_ascii_uppercase).as_deref() {
            Some("JSON") => validate_jsonb(s)
                .map(RdbValue::Jsonb)
                .map_err(DataApiError::from_rdb_error),
            Some("DECIMAL") => parse_numeric_text(s)
                .map(RdbValue::Numeric)
                .map_err(DataApiError::from_rdb_error),
            _ => Ok(RdbValue::Text(s.clone())),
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
        if let Some(v) = elems
            .iter()
            .map(|e| match e {
                RdbValue::Array(inner) => Some(array_from_rdb(inner)),
                _ => None,
            })
            .collect()
        {
            return AwsArrayValue::ArrayValues(v);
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

/// Reject duplicate exact column labels before JSON record serialization or byte-cap probing.
pub(super) fn validate_json_labels(columns: &[RdbColumnMeta]) -> Result<(), DataApiError> {
    if columns.len() <= 1 {
        return Ok(());
    }
    let mut seen = HashSet::with_capacity(columns.len());
    for col in columns {
        if !seen.insert(col.name.as_str()) {
            return Err(DataApiError::bad_request(format!(
                "duplicate column label '{}' in JSON records",
                col.name
            )));
        }
    }
    Ok(())
}

/// Format query rows as an AWS `formatRecordsAs: "JSON"` string (`[{"col": val}, ...]`).
pub fn format_records_as_json(
    columns: &[RdbColumnMeta],
    rows: &[RdbRow],
) -> Result<String, DataApiError> {
    validate_json_labels(columns)?;
    serialize_json_records(columns, rows)
}

pub(super) fn serialize_json_records(
    columns: &[RdbColumnMeta],
    rows: &[RdbRow],
) -> Result<String, DataApiError> {
    let mut json_rows = Vec::with_capacity(rows.len());
    for row in rows {
        let mut obj = JsonMap::with_capacity(columns.len());
        for (idx, col) in columns.iter().enumerate() {
            let val = row.values.get(idx).unwrap_or(&RdbValue::Null);
            obj.insert(col.name.clone(), rdb_value_to_json(val)?);
        }
        json_rows.push(JsonValue::Object(obj));
    }
    serde_json::to_string(&json_rows)
        .map_err(|e| DataApiError::bad_request(format!("failed to serialize JSON records: {e}")))
}

fn rdb_value_to_json(val: &RdbValue) -> Result<JsonValue, DataApiError> {
    match val {
        RdbValue::Null => Ok(JsonValue::Null),
        RdbValue::Bool(b) => Ok(JsonValue::Bool(*b)),
        RdbValue::Int2(v) => Ok(JsonValue::from(*v)),
        RdbValue::Int4(v) => Ok(JsonValue::from(*v)),
        RdbValue::Int8(v) => Ok(JsonValue::from(*v)),
        RdbValue::Float4(v) => Ok(JsonValue::from(*v)),
        RdbValue::Float8(v) => Ok(JsonValue::from(*v)),
        RdbValue::Bytea(b) => Ok(JsonValue::String(B64.encode(b))),
        RdbValue::Jsonb(s) => {
            let valid = validate_jsonb(s).map_err(DataApiError::from_rdb_error)?;
            serde_json::from_str(&valid)
                .map_err(|e| DataApiError::bad_request(format!("invalid jsonb value: {e}")))
        }
        RdbValue::Array(elems) => elems
            .iter()
            .map(rdb_value_to_json)
            .collect::<Result<Vec<_>, _>>()
            .map(JsonValue::Array),
        other => Ok(JsonValue::String(other.to_pg_text().unwrap_or_default())),
    }
}
