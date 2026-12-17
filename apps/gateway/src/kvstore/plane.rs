//! Soft two-phase Control-Plane / Data-Plane isolation classification and
//! protocol-native throttling responses for `gamja-gw-kvstore` (`:8088` + `:6379`).

use crate::kvstore::control_api::{
    elasticache_wire::{ElastiCacheErr, WireFormat, error_response, negotiate_wire_format},
    native::json_error,
};
use bytes::Bytes;
use gateway_kit::plane::{PlaneClass, PlaneRejection};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use http_body_util::Full;
use kvstore::RespValue;

/// Return `true` for RESP handshake commands permitted prior to authentication.
#[must_use]
pub fn is_preauth_handshake_command(cmd: &[Bytes]) -> bool {
    let Some(name) = cmd.first().and_then(|b| std::str::from_utf8(b).ok()) else {
        return false;
    };
    name.eq_ignore_ascii_case("AUTH")
        || name.eq_ignore_ascii_case("HELLO")
        || name.eq_ignore_ascii_case("PING")
        || name.eq_ignore_ascii_case("QUIT")
}

/// Classify an authenticated RESP command into [`PlaneClass::Control`] or [`PlaneClass::Data`].
///
/// Unknown or malformed commands fail closed into [`PlaneClass::default_unclassified`] (`Data`)
/// and never consume Control-Plane capacity.
#[must_use]
pub fn classify_resp_plane(cmd: &[Bytes]) -> PlaneClass {
    let Some(name) = cmd.first().and_then(|b| std::str::from_utf8(b).ok()) else {
        return PlaneClass::default_unclassified();
    };
    if name.eq_ignore_ascii_case("SELECT")
        || name.eq_ignore_ascii_case("CLIENT")
        || name.eq_ignore_ascii_case("INFO")
        || name.eq_ignore_ascii_case("DBSIZE")
        || name.eq_ignore_ascii_case("CONFIG")
        || name.eq_ignore_ascii_case("FLUSHDB")
        || name.eq_ignore_ascii_case("FLUSHALL")
        || name.eq_ignore_ascii_case("COMMAND")
        || name.eq_ignore_ascii_case("PING")
        || name.eq_ignore_ascii_case("QUIT")
        || name.eq_ignore_ascii_case("AUTH")
        || name.eq_ignore_ascii_case("HELLO")
    {
        PlaneClass::Control
    } else {
        PlaneClass::default_unclassified()
    }
}

/// Format a RESP simple-error frame (`-ERR too many requests; retry after <N>s\r\n`).
#[must_use]
pub fn resp_rejection_value(rej: PlaneRejection) -> RespValue {
    RespValue::error(format!(
        "ERR too many requests; retry after {}s",
        rej.retry_after_secs.max(1)
    ))
}

/// Build a Gamja native JSON `429 Too Many Requests` response with `Retry-After`.
pub(crate) fn native_rejection_response(
    rej: PlaneRejection,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let mut resp = json_error(
        StatusCode::TOO_MANY_REQUESTS,
        "Throttling",
        &rej.to_string(),
        req_id,
    );
    attach_retry_after(&mut resp, rej.retry_after_secs);
    resp
}

/// Build an AWS ElastiCache compat `429 Too Many Requests` (`ThrottlingException`) response
/// with `Retry-After` in the negotiated wire format (`QueryXml` or `AwsJson`).
pub(crate) fn elasticache_rejection_response(
    fmt: WireFormat,
    rej: PlaneRejection,
    req_id: &str,
) -> Response<Full<Bytes>> {
    let err = ElastiCacheErr {
        status: StatusCode::TOO_MANY_REQUESTS,
        code: "ThrottlingException",
        message: rej.to_string(),
    };
    let mut resp = error_response(fmt, &err, req_id);
    attach_retry_after(&mut resp, rej.retry_after_secs);
    resp
}

/// Build a protocol-native Pre-Auth `429` + `Retry-After` response before body buffering.
pub(crate) fn http_preauth_rejection_response(
    path: &str,
    method: &Method,
    headers: &HeaderMap,
    rej: PlaneRejection,
    req_id: &str,
) -> Response<Full<Bytes>> {
    if path == "/" && *method == Method::POST {
        elasticache_rejection_response(negotiate_wire_format(headers), rej, req_id)
    } else {
        native_rejection_response(rej, req_id)
    }
}

fn attach_retry_after(resp: &mut Response<Full<Bytes>>, retry_after_secs: u64) {
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
}
