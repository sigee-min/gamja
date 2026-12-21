//! Named `:param` -> positional `$N` SQL rewriter for AWS RDS Data API.

use super::{
    error::DataApiError,
    types::{SqlParameter, field_to_rdb},
};
use crate::rdb::sql_scan::{Marker, markers};
use contracts::rdb::RdbValue;
use std::collections::HashMap;

/// Rewrite `:name` named parameters in `sql` into `$1, $2, ...` while ignoring `::type` casts,
/// string literals, quoted identifiers, dollar quotes, and comments.
///
/// Rejects mixing executable `:name` and `$N` markers in the same SQL text.
/// Returns `(rewritten_sql, ordered_param_names)`.
pub fn rewrite_named_sql(sql: &str) -> Result<(String, Vec<String>), DataApiError> {
    let mut out = String::with_capacity(sql.len());
    let mut name_to_idx = HashMap::new();
    let mut ordered_names = Vec::new();
    let mut has_positional = false;
    let mut copied = 0;
    for item in markers(sql) {
        let (offset, marker) = item.map_err(DataApiError::from_rdb_error)?;
        match marker {
            Marker::Named(name) => {
                if has_positional {
                    return Err(DataApiError::bad_request(
                        "cannot mix named (:param) and positional ($N) SQL parameters",
                    ));
                }
                let idx = name_to_idx.entry(name).or_insert_with(|| {
                    ordered_names.push(name.to_owned());
                    ordered_names.len()
                });
                out.push_str(&sql[copied..offset]);
                out.push('$');
                out.push_str(&idx.to_string());
                copied = offset + 1 + name.len();
            }
            Marker::Positional(_) => {
                if !ordered_names.is_empty() {
                    return Err(DataApiError::bad_request(
                        "cannot mix named (:param) and positional ($N) SQL parameters",
                    ));
                }
                has_positional = true;
            }
        }
    }
    out.push_str(&sql[copied..]);
    Ok((out, ordered_names))
}

/// Bind a single AWS `SqlParameter` list to positional `Vec<RdbValue>` matching `ordered_names`.
///
/// If `ordered_names` is empty (e.g. caller passed `$1, $2` directly), binds parameters in order.
pub fn bind_parameters(
    ordered_names: &[String],
    params: &[SqlParameter],
) -> Result<Vec<RdbValue>, DataApiError> {
    if ordered_names.is_empty() {
        return params
            .iter()
            .map(|p| field_to_rdb(&p.value, p.type_hint.as_deref()))
            .collect();
    }
    let mut by_name = HashMap::with_capacity(params.len());
    for param in params {
        if by_name.insert(param.name.as_str(), param).is_some() {
            return Err(DataApiError::bad_request(format!(
                "duplicate SQL parameter ':{}'",
                param.name
            )));
        }
    }
    let mut out = Vec::with_capacity(ordered_names.len());
    for name in ordered_names {
        let param = by_name
            .get(name.as_str())
            .ok_or_else(|| DataApiError::bad_request(format!("missing SQL parameter ':{name}'")))?;
        out.push(field_to_rdb(&param.value, param.type_hint.as_deref())?);
    }
    Ok(out)
}
