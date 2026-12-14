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

#[cfg(test)]
mod tests {
    use super::*;
    use function::aws::router::classify_route_plane;
    use gateway_kit::plane::{AdmissionPlane, RejectionReason};
    use http::{HeaderMap, Method, StatusCode};

    #[test]
    fn function_plane_classification_and_freshness_cover_invoke_cp_and_unknown() {
        let empty = HeaderMap::new();
        for invoke_path in [
            "/2015-03-31/functions/my-fn/invocations",
            "/2015-03-31/functions/my-fn/invocations/",
            "/2015-03-31/functions/my-fn/%69nvocations",
            "/2015-03-31/functions/my-fn/%69nvocations/",
            "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aus-east-1%3Aroot%3Afunction%3Amy-fn/invocations/",
        ] {
            assert_eq!(
                classify_function_plane(classify_route_plane(&Method::POST, invoke_path, &empty)),
                PlaneClass::Data,
                "POST {invoke_path}"
            );
            assert_eq!(
                freshness_for_function_route(classify_route_plane(
                    &Method::POST,
                    invoke_path,
                    &empty
                )),
                VerificationFreshness::CachedDataPlane,
                "POST {invoke_path}"
            );
        }

        for (method, path, expected_freshness) in [
            (
                Method::POST,
                "/2015-03-31/functions",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::DELETE,
                "/2015-03-31/functions/my-fn",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::PUT,
                "/2015-03-31/functions/my-fn/code",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::PUT,
                "/2015-03-31/functions/my-fn/configuration",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/functions/my-fn/versions",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/functions/my-fn/aliases",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/functions/my-fn/policy",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::PUT,
                "/2019-09-25/functions/my-fn/event-invoke-config",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2015-03-31/event-source-mappings",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::POST,
                "/2017-03-31/tags/arn:aws:lambda:us-east-1:root:function:my-fn",
                VerificationFreshness::LiveControlPlane,
            ),
            (
                Method::GET,
                "/2015-03-31/functions",
                VerificationFreshness::CachedDataPlane,
            ),
            (
                Method::GET,
                "/2015-03-31/functions/my-fn",
                VerificationFreshness::CachedDataPlane,
            ),
            (
                Method::GET,
                "/2015-03-31/event-source-mappings",
                VerificationFreshness::CachedDataPlane,
            ),
        ] {
            assert_eq!(
                classify_function_plane(classify_route_plane(&method, path, &empty)),
                PlaneClass::Control,
                "{method} {path}"
            );
            assert_eq!(
                freshness_for_function_route(classify_route_plane(&method, path, &empty)),
                expected_freshness,
                "{method} {path}"
            );
        }

        // Unknown routes — including bare event-invoke-functions and tags prefixes —
        // fail closed into Data plane and stay on the cached verification path.
        for (method, path) in [
            (Method::POST, "/unknown/path"),
            (Method::POST, "/2019-09-25/functions"),
            (Method::PUT, "/2019-09-25/functions"),
            (Method::DELETE, "/2019-09-25/functions"),
            (Method::POST, "/2017-03-31/tags"),
            (Method::PUT, "/2017-03-31/tags"),
            (Method::DELETE, "/2017-03-31/tags"),
        ] {
            assert_eq!(
                classify_function_plane(classify_route_plane(&method, path, &empty)),
                PlaneClass::Data,
                "{method} {path}"
            );
            assert_eq!(
                freshness_for_function_route(classify_route_plane(&method, path, &empty)),
                VerificationFreshness::CachedDataPlane,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn function_plane_rejection_emits_429_with_errortype_and_retry_after() {
        let rej = PlaneRejection {
            plane: AdmissionPlane::PreAuth,
            reason: RejectionReason::ConcurrencyLimit,
            retry_after_secs: 4,
        };
        let resp = plane_rejection_response(rej, "req-fn");
        assert_eq!(resp.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            resp.headers
                .get("x-amzn-errortype")
                .and_then(|v| v.to_str().ok()),
            Some("TooManyRequestsException")
        );
        assert_eq!(
            resp.headers
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("4")
        );
        assert_eq!(
            resp.headers
                .get("x-amzn-requestid")
                .and_then(|v| v.to_str().ok()),
            Some("req-fn")
        );
    }
}
