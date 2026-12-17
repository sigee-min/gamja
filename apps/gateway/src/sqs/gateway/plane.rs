//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and wire-negotiated SQS `429` throttling
//! responses for `gamja-gw-sqs` (`:8085`).

use crate::sqs::error::{SqsWireFormat, throttled_error_response};
use bytes::Bytes;
use contracts::sqs::SqsOperation;
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::Response;
use http_body_util::Full;

/// Classify an SQS operation name (identical across `awsJson1_0` and `QueryXml`)
/// into [`PlaneClass::Control`] or [`PlaneClass::Data`].
///
/// Unknown or unclassified operations fail closed into [`PlaneClass::default_unclassified`] (`Data`).
#[must_use]
pub(crate) fn classify_sqs_plane(op_name: &str) -> PlaneClass {
    match SqsOperation::from_wire_name(op_name) {
        Some(op) if op.is_control_plane() => PlaneClass::Control,
        _ => PlaneClass::default_unclassified(),
    }
}

/// Select credential verification freshness for `op_name`: sensitive CP mutations
/// use [`VerificationFreshness::LiveControlPlane`], while read-only CP and all DP
/// operations remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) fn freshness_for_sqs_op(op_name: &str) -> VerificationFreshness {
    match SqsOperation::from_wire_name(op_name) {
        Some(op) if op.is_control_plane() && op.is_write() => {
            VerificationFreshness::LiveControlPlane
        }
        _ => VerificationFreshness::CachedDataPlane,
    }
}

/// Build a wire-negotiated `429 Too Many Requests` (`RequestThrottled`) response
/// with `Retry-After` for either `awsJson1_0` or Legacy Query XML.
pub(crate) fn plane_rejection_response(
    rej: PlaneRejection,
    fmt: SqsWireFormat,
    req_id: &str,
) -> Response<Full<Bytes>> {
    throttled_error_response(&rej.to_string(), rej.retry_after_secs, fmt, req_id)
}
