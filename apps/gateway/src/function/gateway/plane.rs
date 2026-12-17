//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and AWS Lambda REST-JSON `429` throttling
//! responses for `gamja-gw-function` (`:8082`).

use function::{
    FunctionError,
    aws::{LambdaHttpResponse, router::RoutePlaneKind},
};
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::{HeaderValue, header};

/// Classify a Lambda HTTP request into [`PlaneClass::Data`] (`Invoke` and unknown routes)
/// or [`PlaneClass::Control`] (all management CRUD/code/config/versions/aliases/policies/ESM/tags).
#[must_use]
pub(crate) fn classify_function_plane(kind: RoutePlaneKind) -> PlaneClass {
    match kind {
        RoutePlaneKind::Invoke => PlaneClass::Data,
        RoutePlaneKind::ControlRead | RoutePlaneKind::ControlWrite => PlaneClass::Control,
        RoutePlaneKind::Unknown => PlaneClass::default_unclassified(),
    }
}

/// Select credential verification freshness: mutating `POST`/`PUT`/`DELETE` Control-Plane
/// routes use [`VerificationFreshness::LiveControlPlane`], while read-only CP and all DP
/// routes remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) fn freshness_for_function_route(kind: RoutePlaneKind) -> VerificationFreshness {
    match kind {
        RoutePlaneKind::ControlWrite => VerificationFreshness::LiveControlPlane,
        RoutePlaneKind::Invoke | RoutePlaneKind::ControlRead | RoutePlaneKind::Unknown => {
            VerificationFreshness::CachedDataPlane
        }
    }
}

/// Build an AWS Lambda REST-JSON `429 Too Many Requests` (`TooManyRequestsException`)
/// response with `Retry-After` and `x-amzn-requestid`.
pub(crate) fn plane_rejection_response(
    rej: PlaneRejection,
    request_id: &str,
) -> LambdaHttpResponse {
    let mut resp =
        LambdaHttpResponse::error(&FunctionError::TooManyRequests(rej.to_string()), request_id);
    if let Ok(val) = HeaderValue::from_str(&rej.retry_after_secs.max(1).to_string()) {
        resp.headers.insert(header::RETRY_AFTER, val);
    }
    resp
}
