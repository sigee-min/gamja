//! Single Request-ID extractor and structured log span wrapper for all stateless gateways (#1489).
//!
//! Trusts `x-gamja-request-id` ONLY when the connection carries a cryptographically verified
//! `PeerRole::Edge` mTLS client certificate (`VerifiedPeer` in `parts.extensions`) and the header
//! is a single strict 26-char Crockford Base32 ULID. In direct mode (plaintext loopback or any
//! non-Edge mTLS peer), or when the header is missing/malformed/duplicated, a fresh [`RequestId`]
//! is minted locally so client-supplied headers are never trusted.

use contracts::{RequestId, RequestIdError, headers};
use http::request::Parts;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// Extract the canonical [`RequestId`] for an incoming gateway HTTP request.
///
/// - Verified `PeerRole::Edge` mTLS hop + single valid `x-gamja-request-id`: returns the edge ID.
/// - Direct mode (no verified edge peer) or missing/invalid/duplicated header: mints a fresh ID.
pub fn request_id(parts: &Parts) -> Result<RequestId, RequestIdError> {
    extract_or_mint(parts, RequestId::try_new).inspect_err(|_| {
        model::log::error("gateway", "request ID entropy unavailable", &[]);
    })
}

fn extract_or_mint(
    parts: &Parts,
    mint: impl FnOnce() -> Result<RequestId, RequestIdError>,
) -> Result<RequestId, RequestIdError> {
    if is_verified_edge_peer(parts) {
        let mut values = parts.headers.get_all(headers::REQUEST_ID).iter();
        if let Some(first) = values.next()
            && values.next().is_none()
            && let Ok(raw) = first.to_str()
            && let Ok(parsed) = RequestId::parse_strict(raw)
        {
            return Ok(parsed);
        }
    }
    mint()
}

/// Reject admission if no canonical ID could be minted. There is no ID to echo in this
/// exceptional response; in particular, never issue a sentinel or duplicate correlation key.
pub fn request_id_unavailable_response<B: Default>() -> http::Response<B> {
    let mut response = http::Response::new(B::default());
    *response.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
    response
}

/// Build a full HTTP response with `Content-Type` and `x-amzn-requestid` headers.
pub fn response_with_request_id(
    status: http::StatusCode,
    content_type: &'static str,
    body: impl Into<bytes::Bytes>,
    req_id: &str,
) -> http::Response<http_body_util::Full<bytes::Bytes>> {
    let mut resp = http::Response::new(http_body_util::Full::new(body.into()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(content_type),
    );
    if let Ok(v) = http::HeaderValue::from_str(req_id) {
        resp.headers_mut().insert("x-amzn-requestid", v);
    }
    resp
}

/// Attach a `Retry-After` header clamped to at least 1 second.
pub fn set_retry_after(headers: &mut http::HeaderMap, retry_after_secs: u64) {
    if let Ok(val) = http::HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        headers.insert(http::header::RETRY_AFTER, val);
    }
}

#[cfg(feature = "http-mtls")]
fn is_verified_edge_peer(parts: &Parts) -> bool {
    super::cluster_tls::verified_peer(&parts.extensions)
        .is_some_and(|peer| peer.role == pki::PeerRole::Edge)
}

#[cfg(not(feature = "http-mtls"))]
fn is_verified_edge_peer(_parts: &Parts) -> bool {
    false
}

/// Future wrapper that enters [`model::log::with_request_id`] on every poll, keeping the active
/// `request_id` bound to the structured log span across `.await` points and Tokio thread switches.
pub struct RequestIdSpan<F> {
    request_id: String,
    fut: Pin<Box<F>>,
}

impl<F: Future> Future for RequestIdSpan<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        model::log::with_request_id(&this.request_id, || this.fut.as_mut().poll(cx))
    }
}

/// Bind `id` to the active structured log span for the entire lifetime of `fut`.
pub fn with_request_id_span<F: Future>(id: RequestId, fut: F) -> RequestIdSpan<F> {
    RequestIdSpan {
        request_id: id.to_string(),
        fut: Box::pin(fut),
    }
}
