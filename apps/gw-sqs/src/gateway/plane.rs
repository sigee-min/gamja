//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and wire-negotiated SQS `429` throttling
//! responses for `gamja-gw-sqs` (`:8085`).

use crate::error::{SqsWireFormat, throttled_error_response};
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

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_kit::plane::{AdmissionPlane, RejectionReason};
    use http::{StatusCode, header};

    #[test]
    fn sqs_plane_classification_and_freshness_cover_cp_dp_and_unknown() {
        for op in [
            "CreateQueue",
            "DeleteQueue",
            "PurgeQueue",
            "SetQueueAttributes",
            "AddPermission",
            "RemovePermission",
            "TagQueue",
            "UntagQueue",
            "StartMessageMoveTask",
            "CancelMessageMoveTask",
        ] {
            assert_eq!(classify_sqs_plane(op), PlaneClass::Control, "{op}");
            assert_eq!(
                freshness_for_sqs_op(op),
                VerificationFreshness::LiveControlPlane,
                "{op}"
            );
        }
        for op in [
            "GetQueueUrl",
            "GetQueueAttributes",
            "ListQueues",
            "ListQueueTags",
            "ListDeadLetterSourceQueues",
            "ListMessageMoveTasks",
        ] {
            assert_eq!(classify_sqs_plane(op), PlaneClass::Control, "{op}");
            assert_eq!(
                freshness_for_sqs_op(op),
                VerificationFreshness::CachedDataPlane,
                "{op}"
            );
        }
        for op in [
            "SendMessage",
            "SendMessageBatch",
            "ReceiveMessage",
            "DeleteMessage",
            "DeleteMessageBatch",
            "ChangeMessageVisibility",
            "ChangeMessageVisibilityBatch",
            "UnknownOp",
            "",
        ] {
            assert_eq!(classify_sqs_plane(op), PlaneClass::Data, "{op}");
            assert_eq!(
                freshness_for_sqs_op(op),
                VerificationFreshness::CachedDataPlane,
                "{op}"
            );
        }
    }

    #[test]
    fn sqs_plane_rejection_emits_429_request_throttled_for_json_and_xml() {
        let rej = PlaneRejection {
            plane: AdmissionPlane::Control,
            reason: RejectionReason::RateLimit,
            retry_after_secs: 3,
        };
        let json_resp = plane_rejection_response(rej, SqsWireFormat::Json10, "req-j");
        assert_eq!(json_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            json_resp
                .headers()
                .get("x-amzn-query-error")
                .and_then(|v| v.to_str().ok()),
            Some("RequestThrottled;Sender")
        );
        assert_eq!(
            json_resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("3")
        );

        let xml_resp = plane_rejection_response(rej, SqsWireFormat::QueryXml, "req-x");
        assert_eq!(xml_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            xml_resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("3")
        );
    }
}
