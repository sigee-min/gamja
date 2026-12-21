//! DynamoDB JSON `429` throttling responses for `gamja-gw-table` (`:8000`).

use crate::table::error::{DynamoError, DynamoErrorCode, DynamoErrorMapper};
use bytes::Bytes;
use gateway_kit::plane::PlaneRejection;
use http::{HeaderValue, Response, header};
use http_body_util::Full;

/// Build an AWS DynamoDB JSON `429 Too Many Requests` (`ThrottlingException`)
/// response with `Retry-After` and `x-amzn-requestid`.
pub(crate) fn plane_rejection_response(
    rej: PlaneRejection,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let err = DynamoError::new(DynamoErrorCode::ThrottlingException, rej.to_string());
    let mut resp = DynamoErrorMapper::to_http_response(&err, request_id);
    if let Ok(val) = HeaderValue::from_str(&rej.retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}
