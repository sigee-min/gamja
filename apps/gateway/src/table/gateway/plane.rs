//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and DynamoDB JSON `429` throttling responses
//! for `gamja-gw-table` (`:8000`).

use crate::table::{
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::{TableOpSpec, TargetOp},
};
use bytes::Bytes;
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::{HeaderValue, Response, header};
use http_body_util::Full;

/// Classify a DynamoDB/Vector `TargetOp` into [`PlaneClass::Control`] or [`PlaneClass::Data`].
#[must_use]
pub(crate) const fn classify_table_plane(op: TargetOp) -> PlaneClass {
    TableOpSpec::for_op(op).plane
}

/// Select credential verification freshness for `op`: sensitive CP mutations use
/// [`VerificationFreshness::LiveControlPlane`], while read-only CP and all DP
/// operations remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) const fn freshness_for_table_op(op: TargetOp) -> VerificationFreshness {
    TableOpSpec::for_op(op).verification_freshness()
}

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
