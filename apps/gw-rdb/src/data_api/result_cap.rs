//! Extension header parsing and response byte-cap framing for Data API `ExecuteStatement`.

use super::{
    error::{DataApiError, DataApiErrorKind},
    types::{
        ExecuteStatementRequest, ExecuteStatementResponse, column_metadata_from_rdb,
        field_from_rdb, format_records_as_json,
    },
};
use bytes::Bytes;
use contracts::{
    headers,
    rdb::{
        MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, RdbCommandTag, RdbQueryResult,
        RdbResultCap, RdbRow,
    },
};
use http::{HeaderMap, HeaderName, HeaderValue, Response};
use http_body_util::Full;

/// Encoded `ExecuteStatement` JSON payload plus truncation signal for HTTP response headers.
pub(super) struct ExecuteHttpPayload {
    pub(super) body: Vec<u8>,
    pub(super) truncated: bool,
}

/// Parse optional `x-gamja-result-max-rows` and `x-gamja-result-max-bytes` request headers.
///
/// Rejects duplicate headers, non-UTF-8 values, non-positive / non-integer values, and values
/// exceeding server ceilings (`MAX_RDB_RESULT_CAP_ROWS`, `MAX_RDB_RESULT_CAP_BYTES`) with
/// `BadRequestException`. Returns `Ok(None)` when neither header is present.
pub(super) fn parse_result_cap_headers(
    headers_map: &HeaderMap,
) -> Result<Option<RdbResultCap>, DataApiError> {
    let max_rows = parse_positive_bounded_header(
        headers_map,
        headers::RDB_RESULT_MAX_ROWS,
        MAX_RDB_RESULT_CAP_ROWS,
    )?;
    let max_bytes = parse_positive_bounded_header(
        headers_map,
        headers::RDB_RESULT_MAX_BYTES,
        MAX_RDB_RESULT_CAP_BYTES,
    )?;
    if max_rows.is_none() && max_bytes.is_none() {
        return Ok(None);
    }
    let cap = RdbResultCap {
        max_rows,
        max_bytes,
    };
    cap.validate().map_err(DataApiError::from_rdb_error)?;
    Ok(Some(cap))
}

fn parse_positive_bounded_header(
    headers_map: &HeaderMap,
    name: &'static str,
    ceiling: usize,
) -> Result<Option<usize>, DataApiError> {
    let mut values = headers_map.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DataApiError::bad_request(format!(
            "duplicate header '{name}'"
        )));
    }
    let raw = first
        .to_str()
        .map_err(|_| DataApiError::bad_request(format!("header '{name}' must be valid UTF-8")))?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DataApiError::bad_request(format!(
            "header '{name}' must be a positive integer"
        )));
    }
    let parsed = raw.parse::<usize>().map_err(|_| {
        DataApiError::bad_request(format!("header '{name}' exceeds ceiling {ceiling}"))
    })?;
    if parsed == 0 || parsed > ceiling {
        return Err(DataApiError::bad_request(format!(
            "header '{name}' must be between 1 and {ceiling}"
        )));
    }
    Ok(Some(parsed))
}

/// Attach `x-gamja-result-truncated: true` to an HTTP response when a capped read was cut.
pub(super) fn attach_truncated_header(resp: &mut Response<Full<Bytes>>) {
    resp.headers_mut().insert(
        HeaderName::from_static(headers::RDB_RESULT_TRUNCATED),
        HeaderValue::from_static("true"),
    );
}

/// Validated `formatRecordsAs` mode for `ExecuteStatement`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecordFormat {
    None,
    Json,
}

/// Validate `ExecuteStatement` execution options before dispatching SQL to the backend.
pub(super) fn validate_execute_options(
    req: &ExecuteStatementRequest,
) -> Result<RecordFormat, DataApiError> {
    if req.continue_after_timeout {
        return Err(DataApiError::bad_request(
            "continueAfterTimeout=true is not supported",
        ));
    }
    match req.format_records_as.as_deref() {
        None => Ok(RecordFormat::None),
        Some(fmt) if fmt.eq_ignore_ascii_case("NONE") => Ok(RecordFormat::None),
        Some(fmt) if fmt.eq_ignore_ascii_case("JSON") => Ok(RecordFormat::Json),
        Some(fmt) => Err(DataApiError::bad_request(format!(
            "unsupported formatRecordsAs value '{fmt}'"
        ))),
    }
}

/// Serialize `res` into an AWS-shaped `ExecuteStatementResponse`, enforcing any `result_cap`
/// byte bound on whole-row prefixes for cappable reads (`SELECT`, `SHOW`, `EXPLAIN`).
pub(super) fn encode_execute_response(
    req: &ExecuteStatementRequest,
    format: RecordFormat,
    schema: &str,
    res: &RdbQueryResult,
    result_cap: Option<RdbResultCap>,
) -> Result<ExecuteHttpPayload, DataApiError> {
    let format_json = format == RecordFormat::Json;

    let cappable = res.command_tag.is_cappable_read();
    let active_cap = if cappable { result_cap } else { None };
    let mut rows: &[RdbRow] = &res.rows;
    let mut truncated = cappable && res.truncated;

    if let Some(cap) = active_cap
        && let Some(max_rows) = cap.max_rows
        && rows.len() > max_rows
    {
        rows = &rows[..max_rows];
        truncated = true;
    }

    let body = build_execute_json(req, schema, res, format_json, rows)?;
    if let Some(cap) = active_cap
        && let Some(max_bytes) = cap.max_bytes
        && body.len() > max_bytes
    {
        let mut best_body = if rows.is_empty() {
            body
        } else {
            build_execute_json(req, schema, res, format_json, &[])?
        };
        if best_body.len() > max_bytes {
            return Err(DataApiError::bad_request(format!(
                "result byte cap of {max_bytes} bytes is smaller than the Data API response envelope"
            )));
        }
        let mut lo = 0usize;
        let mut hi = rows.len();
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            let cand = build_execute_json(req, schema, res, format_json, &rows[..mid])?;
            if cand.len() <= max_bytes {
                best_body = cand;
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        return Ok(ExecuteHttpPayload {
            body: best_body,
            truncated: true,
        });
    }

    Ok(ExecuteHttpPayload { body, truncated })
}

fn build_execute_json(
    req: &ExecuteStatementRequest,
    schema: &str,
    res: &RdbQueryResult,
    format_json: bool,
    rows: &[RdbRow],
) -> Result<Vec<u8>, DataApiError> {
    let num_updated = if res.command_tag.is_cappable_read() {
        0
    } else {
        res.rows_affected as i64
    };
    let (column_metadata, records, formatted_records) = if format_json {
        let formatted = format_records_as_json(&res.columns, rows)?;
        (None, None, Some(formatted))
    } else {
        let meta = if req.include_result_metadata && !res.columns.is_empty() {
            Some(
                res.columns
                    .iter()
                    .map(|c| column_metadata_from_rdb(c, schema))
                    .collect(),
            )
        } else {
            None
        };
        let recs = if !res.columns.is_empty() || !rows.is_empty() {
            Some(
                rows.iter()
                    .map(|row| row.values.iter().map(field_from_rdb).collect())
                    .collect(),
            )
        } else {
            None
        };
        (meta, recs, None)
    };
    let generated_fields = if matches!(res.command_tag, RdbCommandTag::Insert(_)) {
        rows.first()
            .map(|r| r.values.iter().map(field_from_rdb).collect())
    } else {
        None
    };
    serde_json::to_vec(&ExecuteStatementResponse {
        column_metadata,
        records,
        formatted_records,
        number_of_records_updated: num_updated,
        generated_fields,
    })
    .map_err(|e| DataApiError {
        kind: DataApiErrorKind::InternalServerErrorException,
        message: format!("response encode error: {e}"),
        retry_after_secs: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbValue};

    #[test]
    fn byte_cap_rejects_a_budget_below_the_http_envelope() {
        for format in ["NONE", "JSON"] {
            let req: ExecuteStatementRequest = serde_json::from_value(serde_json::json!({
                "resourceArn": "arn:aws:rds:us-east-1:123456789012:cluster:default",
                "secretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:postgres",
                "sql": "SELECT x FROM t",
                "includeResultMetadata": true,
                "formatRecordsAs": format,
            }))
            .expect("request");
            let mut empty = RdbQueryResult::empty(RdbCommandTag::Select(0), None);
            empty
                .columns
                .push(RdbColumnMeta::simple("x", RdbColumnType::Text, true));
            let mut non_empty = empty.clone();
            non_empty.command_tag = RdbCommandTag::Select(1);
            non_empty.rows_affected = 1;
            non_empty.rows.push(RdbRow {
                values: vec![RdbValue::Text("x".into())],
            });
            let record_format = validate_execute_options(&req).expect("valid options");
            let envelope = encode_execute_response(&req, record_format, "public", &empty, None)
                .expect("uncapped empty result")
                .body;
            for result in [&empty, &non_empty] {
                for budget in [1, envelope.len() - 1] {
                    let cap = RdbResultCap {
                        max_rows: None,
                        max_bytes: Some(budget),
                    };
                    let Err(err) =
                        encode_execute_response(&req, record_format, "public", result, Some(cap))
                    else {
                        panic!("response exceeded the byte cap");
                    };
                    assert!(matches!(err.kind, DataApiErrorKind::BadRequestException));
                    assert!(err.message.contains("Data API response envelope"));
                }
            }
            let cap = RdbResultCap {
                max_rows: None,
                max_bytes: Some(envelope.len()),
            };
            let capped =
                encode_execute_response(&req, record_format, "public", &non_empty, Some(cap))
                    .expect("exact empty envelope fits");
            assert!(capped.truncated);
            assert_eq!(capped.body, envelope);
        }
    }
}
