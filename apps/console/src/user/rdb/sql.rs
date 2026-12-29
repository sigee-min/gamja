//! SQL identifier quoting, typed keyset predicate builders, unique-key validation,
//! and opaque cursor codec for [`super::browser::RdbBrowser`].

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};
use dashboard::data_source::{CollectionSchema, DataSourceError, ItemKey, Value};
use std::collections::{HashMap, HashSet};

pub(super) fn quote_ident(ident: &str) -> Result<String, DataSourceError> {
    if ident.is_empty() || ident.contains('\0') {
        return Err(DataSourceError::InvalidArgument(
            "SQL identifier must be non-empty and contain no NUL bytes".into(),
        ));
    }
    Ok(format!("\"{}\"", ident.replace('"', "\"\"")))
}

fn normalize_sql_type(data_type: &str) -> String {
    let mut out = String::with_capacity(data_type.len());
    let mut depth = 0u32;
    for ch in data_type.trim().chars() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch.to_ascii_lowercase()),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sql_type_spec(data_type: &str) -> Option<(&'static str, &'static str)> {
    match normalize_sql_type(data_type).as_str() {
        "uuid" => Some(("uuid", "UUID")),
        "timestamp" | "timestamp without time zone" => Some(("timestamp", "TIMESTAMP")),
        "timestamptz" | "timestamp with time zone" => Some(("timestamptz", "TIMESTAMP")),
        "numeric" | "decimal" => Some(("numeric", "DECIMAL")),
        "json" | "jsonb" => Some(("jsonb", "JSON")),
        _ => None,
    }
}

pub(super) fn type_hint_for_sql_type(data_type: &str) -> Option<String> {
    sql_type_spec(data_type).map(|(_, hint)| hint.to_owned())
}

pub(super) fn typed_param_expr(param_name: &str, data_type: &str) -> String {
    match sql_type_spec(data_type) {
        Some((target, _)) => format!("CAST(:{param_name} AS {target})"),
        None => format!(":{param_name}"),
    }
}

pub(super) fn resolve_key_columns(
    schema: &CollectionSchema,
) -> Result<Vec<(usize, &str, &str)>, DataSourceError> {
    schema
        .key_fields
        .iter()
        .map(|pk| {
            let (idx, field) = schema
                .fields
                .iter()
                .enumerate()
                .find(|(_, f)| f.name == *pk)
                .ok_or_else(|| DataSourceError::Backend {
                    message: format!("primary key column '{pk}' missing from table schema"),
                    request_id: None,
                })?;
            Ok((idx, field.name.as_str(), field.data_type.as_str()))
        })
        .collect()
}

pub(super) fn validate_unique_item_key<'a>(
    schema: &'a CollectionSchema,
    key: &'a ItemKey,
) -> Result<Vec<(&'a str, &'a str, &'a Value)>, DataSourceError> {
    if schema.key_fields.is_empty() {
        return Err(DataSourceError::InvalidArgument(format!(
            "table '{}' has no primary key for point lookup",
            schema.collection.id
        )));
    }
    let pk_cols = resolve_key_columns(schema)?;
    let pk_set: HashSet<&str> = pk_cols.iter().map(|(_, name, _)| *name).collect();

    let mut provided: HashMap<&str, &Value> = HashMap::with_capacity(key.values.len());
    for (col, val) in &key.values {
        if !pk_set.contains(col.as_str()) {
            return Err(DataSourceError::InvalidArgument(format!(
                "column '{col}' is not part of the primary key"
            )));
        }
        if provided.insert(col.as_str(), val).is_some() {
            return Err(DataSourceError::InvalidArgument(format!(
                "duplicate primary key column '{col}'"
            )));
        }
    }

    let mut ordered = Vec::with_capacity(pk_cols.len());
    for (_, pk_name, data_type) in pk_cols {
        let Some(&val) = provided.get(pk_name) else {
            return Err(DataSourceError::InvalidArgument(format!(
                "missing primary key column '{pk_name}'"
            )));
        };
        if val.is_null() {
            return Err(DataSourceError::InvalidArgument(format!(
                "primary key column '{pk_name}' must not be NULL"
            )));
        }
        ordered.push((pk_name, data_type, val));
    }
    Ok(ordered)
}

pub(super) fn build_keyset_predicate(
    key_cols: &[(usize, &str, &str)],
) -> Result<String, DataSourceError> {
    if key_cols.len() == 1 {
        let (_, col, data_type) = key_cols[0];
        return Ok(format!(
            " WHERE {} > {}",
            quote_ident(col)?,
            typed_param_expr("pk0", data_type)
        ));
    }
    let lhs = key_cols
        .iter()
        .map(|(_, col, _)| quote_ident(col))
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    let rhs = key_cols
        .iter()
        .enumerate()
        .map(|(i, (_, _, data_type))| typed_param_expr(&format!("pk{i}"), data_type))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(" WHERE ({lhs}) > ({rhs})"))
}

pub(super) fn encode_cursor(values: &[Value]) -> Result<String, DataSourceError> {
    let raw = serde_json::to_vec(values).map_err(|e| {
        DataSourceError::InvalidArgument(format!("failed to encode keyset cursor: {e}"))
    })?;
    Ok(B64_URL.encode(raw))
}

pub(super) fn decode_cursor(
    cursor: &str,
    expected_len: usize,
) -> Result<Vec<Value>, DataSourceError> {
    let bytes = B64_URL
        .decode(cursor)
        .map_err(|_| DataSourceError::InvalidArgument("invalid keyset cursor encoding".into()))?;
    let vals: Vec<Value> = serde_json::from_slice(&bytes)
        .map_err(|_| DataSourceError::InvalidArgument("invalid keyset cursor payload".into()))?;
    if vals.len() != expected_len {
        return Err(DataSourceError::InvalidArgument(format!(
            "keyset cursor has {} values, expected {expected_len}",
            vals.len()
        )));
    }
    Ok(vals)
}

fn map_error_message(
    mut err: DataSourceError,
    f: impl FnOnce(String) -> String,
    fallback_request_id: Option<String>,
) -> DataSourceError {
    let (msg, req_id) = match &mut err {
        DataSourceError::AccessDenied {
            message,
            request_id,
        }
        | DataSourceError::ReadOnlyViolation {
            message,
            request_id,
        }
        | DataSourceError::Timeout {
            message,
            request_id,
        }
        | DataSourceError::Backend {
            message,
            request_id,
        } => (message, Some(request_id)),
        DataSourceError::PagingUnavailable { message }
        | DataSourceError::InvalidArgument(message)
        | DataSourceError::NotFound(message) => (message, None),
    };
    *msg = f(std::mem::take(msg));
    if let Some(slot) = req_id
        && slot.is_none()
    {
        *slot = fallback_request_id;
    }
    err
}

pub(super) fn format_rollback_failure(err: DataSourceError) -> DataSourceError {
    match err {
        DataSourceError::AccessDenied { .. }
        | DataSourceError::Timeout { .. }
        | DataSourceError::Backend { .. } => map_error_message(
            err,
            |m| format!("read-only transaction rollback failed: {m}"),
            None,
        ),
        other => DataSourceError::Backend {
            request_id: other.request_id().map(str::to_owned),
            message: format!("read-only transaction rollback failed: {other}"),
        },
    }
}

pub(super) fn attach_rollback_failure(
    exec_err: DataSourceError,
    rb_err: DataSourceError,
) -> DataSourceError {
    let rb_req_id = rb_err.request_id().map(str::to_owned);
    let rb_raw_msg = rb_err.message();
    let rb_suffix = match &rb_req_id {
        Some(id) => {
            format!("transaction rollback also failed: {rb_raw_msg} (Rollback Request ID: {id})")
        }
        None => format!("transaction rollback also failed: {rb_raw_msg}"),
    };
    map_error_message(exec_err, |m| format!("{m}; {rb_suffix}"), rb_req_id)
}
