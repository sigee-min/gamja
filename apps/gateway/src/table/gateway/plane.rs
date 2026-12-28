//! DynamoDB JSON `429` throttling responses for `gamja-gw-table` (`:8000`).

use crate::table::error::{DynamoError, DynamoErrorCode, DynamoErrorMapper};
use bytes::Bytes;
use gateway_kit::{http::set_retry_after, plane::PlaneRejection};
use http::Response;
use http_body_util::Full;

/// Build an AWS DynamoDB JSON `429 Too Many Requests` (`ThrottlingException`)
/// response with `Retry-After` and `x-amzn-requestid`.
pub(crate) fn plane_rejection_response(
    rej: PlaneRejection,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let err = DynamoError::new(DynamoErrorCode::ThrottlingException, rej.to_string());
    let mut resp = DynamoErrorMapper::to_http_response(&err, request_id);
    set_retry_after(resp.headers_mut(), rej.retry_after_secs);
    resp
}
