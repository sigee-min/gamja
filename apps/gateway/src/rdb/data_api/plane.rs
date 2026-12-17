//! Soft two-phase Control-Plane / Data-Plane isolation classification, live CP
//! revocation freshness mapping, and RDS Data API `429 ThrottlingException`
//! responses for `gamja-gw-rdb` (`:8086`).

use super::error::{DataApiError, to_http_error};
use bytes::Bytes;
use gateway_kit::{
    plane::{PlaneClass, PlaneRejection},
    sigv4::VerificationFreshness,
};
use http::Response;
use http_body_util::Full;

/// Classify an RDS Data API HTTP path into [`PlaneClass::Control`] (transaction control)
/// or [`PlaneClass::Data`] (statement execution and unknown paths).
#[must_use]
pub(crate) fn classify_data_api_plane(path: &str) -> PlaneClass {
    match path {
        "/BeginTransaction" | "/CommitTransaction" | "/RollbackTransaction" => PlaneClass::Control,
        _ => PlaneClass::default_unclassified(),
    }
}

/// Select credential verification freshness for an RDS Data API path:
/// `/CommitTransaction` and `/RollbackTransaction` use
/// [`VerificationFreshness::LiveControlPlane`], while `/BeginTransaction`,
/// `/Execute`, and `/BatchExecute` remain cache-backed (`CachedDataPlane`).
#[must_use]
pub(crate) fn freshness_for_data_api_path(path: &str) -> VerificationFreshness {
    match path {
        "/CommitTransaction" | "/RollbackTransaction" => VerificationFreshness::LiveControlPlane,
        _ => VerificationFreshness::CachedDataPlane,
    }
}

/// Convert a [`PlaneRejection`] into a `429 ThrottlingException` [`DataApiError`].
pub(crate) fn data_api_plane_error(rej: PlaneRejection) -> DataApiError {
    DataApiError::throttled(rej.to_string(), rej.retry_after_secs)
}

/// Build an RDS Data API `429 Too Many Requests` (`ThrottlingException`) response
/// with `x-amzn-errortype: ThrottlingException` and `Retry-After`.
pub(crate) fn plane_rejection_response(rej: PlaneRejection, req_id: &str) -> Response<Full<Bytes>> {
    to_http_error(&data_api_plane_error(rej), req_id)
}
