//! Shared bounded JSON HTTP request parsing and response encoding helpers.

use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::{
    Response, StatusCode,
    header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue},
};
use model::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::convert::Infallible;

/// Boxed infallible HTTP response body used by JSON API servers.
pub type BoxHttpBody = BoxBody<Bytes, Infallible>;

/// Canonical JSON media type with explicit UTF-8 charset.
pub const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Canonical plain-text media type with explicit UTF-8 charset.
pub const TEXT_PLAIN_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Convert a raw HTTP status code to [`StatusCode`], falling back to `500 Internal Server Error`.
pub fn status_from_u16(status: u16) -> StatusCode {
    StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

/// Canonical client-safe error message for external HTTP API gateways.
pub const fn gateway_error_message(status: u16) -> &'static str {
    if status == 503 {
        "service unavailable"
    } else {
        "request denied"
    }
}

/// Collect an HTTP body into a zero-copy [`Bytes`] buffer bounded by `max_bytes`.
pub async fn read_bounded_body<B>(body: B, max_bytes: usize) -> Result<Bytes>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    streaming::http::collect_limited_body(body, max_bytes)
        .await
        .map_err(Error::from)
}

/// Parse a JSON request body from raw HTTP payload bytes.
pub fn parse_json_body<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|_| Error::InvalidArgument("invalid JSON request body".into()))
}

/// Parse an optional JSON request body, returning `T::default()` when the body is empty or ASCII whitespace.
pub fn parse_optional_json_body<T: DeserializeOwned + Default>(bytes: &[u8]) -> Result<T> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        Ok(T::default())
    } else {
        parse_json_body(bytes)
    }
}

/// Collect a bounded HTTP request body and deserialize it as JSON in one step.
pub async fn read_bounded_json<B, T>(body: B, max_bytes: usize) -> Result<T>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: DeserializeOwned,
{
    let bytes = read_bounded_body(body, max_bytes).await?;
    parse_json_body(&bytes)
}

/// Serialize a value to JSON bytes, mapping encoding failures to [`Error::Backend`].
pub fn encode_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(Error::backend)
}

/// Encode a canonical `{"error": message}` JSON payload without intermediate DOM allocations.
pub fn encode_json_error_bytes(message: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct ErrorPayload<'a> {
        error: &'a str,
    }
    serde_json::to_vec(&ErrorPayload { error: message })
        .unwrap_or_else(|_| br#"{"error":"internal server error"}"#.to_vec())
}

/// Typed JSON error envelope shared by every internal HTTP JSON endpoint.
///
/// `code` carries the required canonical [`ErrorKind::code`]; `error` carries
/// display text and `message` carries the optional domain detail so the receiving
/// side reconstructs the exact [`Error`] deterministically.
#[derive(Serialize, Deserialize)]
struct DomainErrorEnvelope {
    #[serde(default)]
    error: String,
    code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

/// Encode a domain error as `(internal RPC status, JSON envelope)`.
pub fn encode_domain_error(error: &Error) -> (u16, Vec<u8>) {
    (error.kind().rpc_status(), encode_domain_error_body(error))
}

/// Encode the typed JSON envelope for `error` when the endpoint picks the
/// HTTP status itself.
pub fn encode_domain_error_body(error: &Error) -> Vec<u8> {
    encode_envelope(error.to_string(), error.kind(), error.message())
}

/// Encode a typed envelope for an endpoint that reports a bare `status` plus
/// human-readable text: the kind is [`status_error_kind`].
pub fn encode_status_error_body(status: u16, message: &str) -> Vec<u8> {
    encode_envelope(message.to_owned(), status_error_kind(status), Some(message))
}

fn encode_envelope(error: String, kind: ErrorKind, message: Option<&str>) -> Vec<u8> {
    let envelope = DomainErrorEnvelope {
        error,
        code: kind.code().to_owned(),
        message: message.map(str::to_owned),
    };
    serde_json::to_vec(&envelope)
        .unwrap_or_else(|_| br#"{"error":"internal server error","code":"backend"}"#.to_vec())
}

/// Kind implied by a bare HTTP status for endpoints that choose a status directly.
pub const fn status_error_kind(status: u16) -> ErrorKind {
    match status {
        401 | 403 => ErrorKind::Unauthorized,
        400 => ErrorKind::InvalidArgument,
        404 => ErrorKind::NotFound,
        409 => ErrorKind::Conflict,
        421 | 503 => ErrorKind::ResourceExhausted,
        _ => ErrorKind::Backend,
    }
}

/// Decode a non-success internal HTTP JSON reply into a typed domain [`Error`].
///
/// Every internal peer emits a typed [`DomainErrorEnvelope`] carrying a canonical
/// [`ErrorKind::code`]. Malformed, untyped, or unknown-code peer envelopes fail
/// closed with [`Error::Corruption`].
pub fn decode_domain_error(status: u16, body: &[u8]) -> Error {
    let Ok(envelope) = serde_json::from_slice::<DomainErrorEnvelope>(body) else {
        return Error::Corruption(
            format!("malformed or untyped peer error envelope (HTTP {status})").into(),
        );
    };
    let Some(kind) = ErrorKind::from_code(&envelope.code) else {
        return Error::Corruption(
            format!(
                "unknown peer error code '{}' (HTTP {status})",
                envelope.code
            )
            .into(),
        );
    };
    let display = Some(envelope.error).filter(|m| !m.is_empty());
    // Kinds without a detail field (`Io`, `Backend`) carry their text only in `error`.
    let detail = envelope
        .message
        .or(display)
        .unwrap_or_else(|| format!("controller returned HTTP {status}"));
    Error::from_kind(kind, detail)
}

/// Attach standard API security headers (`nosniff`, `no-referrer`, `DENY`).
pub fn apply_default_security_headers<B>(response: &mut Response<B>) {
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ] {
        response.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
}

/// Build a JSON HTTP response with `no-store` caching and default security headers.
pub fn json_response<T: Serialize>(status: StatusCode, value: &T) -> Result<Response<BoxHttpBody>> {
    let encoded = encode_json_bytes(value)?;
    let mut response = Response::new(BoxHttpBody::new(Full::new(Bytes::from(encoded))));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_default_security_headers(&mut response);
    Ok(response)
}

/// Build a canonical `{"error": message}` JSON HTTP response with default security headers.
pub fn json_error_response(status: StatusCode, message: &str) -> Response<BoxHttpBody> {
    let mut response = Response::new(BoxHttpBody::new(Full::new(Bytes::from(
        encode_json_error_bytes(message),
    ))));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(JSON_CONTENT_TYPE));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_default_security_headers(&mut response);
    response
}

/// Build a plain-text HTTP response with `no-store` caching and default security headers.
pub fn text_response(status: u16, body: &str) -> Response<BoxHttpBody> {
    let mut response = Response::new(BoxHttpBody::new(Full::new(Bytes::copy_from_slice(
        body.as_bytes(),
    ))));
    *response.status_mut() = status_from_u16(status);
    if let Ok(len_val) = HeaderValue::from_str(&body.len().to_string()) {
        response.headers_mut().insert(CONTENT_LENGTH, len_val);
    }
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(TEXT_PLAIN_CONTENT_TYPE),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    apply_default_security_headers(&mut response);
    response
}

/// Map a domain [`Error`] to a standard client-safe plain-text HTTP gateway error response.
pub fn gateway_error_response(err: &Error) -> Response<BoxHttpBody> {
    let status = err.http_status();
    text_response(status, gateway_error_message(status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        name: String,
        count: u32,
    }

    #[tokio::test]
    async fn read_bounded_json_parses_within_limit_and_rejects_oversized_or_malformed() {
        let ok: SamplePayload = read_bounded_json(
            Full::new(Bytes::from_static(br#"{"name":"gamja","count":7}"#)),
            64,
        )
        .await
        .unwrap();
        assert_eq!(
            ok,
            SamplePayload {
                name: "gamja".into(),
                count: 7,
            }
        );

        let too_large = read_bounded_json::<_, SamplePayload>(
            Full::new(Bytes::from_static(br#"{"name":"gamja","count":7}"#)),
            8,
        )
        .await
        .unwrap_err();
        assert!(matches!(too_large, Error::InvalidArgument(_)));

        let malformed =
            read_bounded_json::<_, SamplePayload>(Full::new(Bytes::from_static(b"{bad")), 64)
                .await
                .unwrap_err();
        assert!(matches!(malformed, Error::InvalidArgument(_)));
    }

    #[test]
    fn parse_optional_json_body_defaults_on_empty_and_parses_non_empty() {
        let empty: SamplePayload = parse_optional_json_body(b"").unwrap();
        assert_eq!(empty, SamplePayload::default());
        let ws: SamplePayload = parse_optional_json_body(b" \t\r\n ").unwrap();
        assert_eq!(ws, SamplePayload::default());

        let parsed: SamplePayload =
            parse_optional_json_body(br#"{"name":"opt","count":2}"#).unwrap();
        assert_eq!(
            parsed,
            SamplePayload {
                name: "opt".into(),
                count: 2,
            }
        );
        assert!(matches!(
            parse_optional_json_body::<SamplePayload>(b"{"),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[tokio::test]
    async fn json_response_sets_status_headers_and_body() {
        let payload = SamplePayload {
            name: "ok".into(),
            count: 3,
        };
        let resp = json_response(StatusCode::CREATED, &payload).unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), JSON_CONTENT_TYPE);
        assert_eq!(resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let decoded: SamplePayload = parse_json_body(&bytes).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn domain_error_envelope_round_trips_every_kind() {
        for kind in ErrorKind::ALL {
            let (status, body) = encode_domain_error(&Error::from_kind(kind, "detail"));
            assert_eq!(status, kind.rpc_status());
            let decoded = decode_domain_error(status, &body);
            assert_eq!(decoded.kind(), kind);
            if decoded.message().is_some() {
                assert_eq!(decoded.message(), Some("detail"));
            }
        }
    }

    #[test]
    fn detail_free_kinds_keep_their_display_text() {
        for error in [
            Error::backend_message("redb commit failed"),
            Error::Io(std::io::Error::other("redb commit failed")),
        ] {
            let (status, body) = encode_domain_error(&error);
            let decoded = decode_domain_error(status, &body);
            assert_eq!(decoded.kind(), error.kind());
            assert_eq!(decoded.to_string(), "redb commit failed");
        }
    }

    #[test]
    fn untyped_malformed_and_unknown_code_envelopes_fail_closed_with_corruption() {
        let untyped = encode_json_error_bytes("conflict: dup");
        assert!(matches!(
            decode_domain_error(409, &untyped),
            Error::Corruption(_)
        ));
        assert!(matches!(
            decode_domain_error(503, &untyped),
            Error::Corruption(_)
        ));
        assert!(matches!(
            decode_domain_error(500, b"{}"),
            Error::Corruption(_)
        ));
        assert!(matches!(
            decode_domain_error(400, b"{not-json"),
            Error::Corruption(_)
        ));
        assert!(matches!(
            decode_domain_error(500, br#"{"error":"boom","code":"unknown_legacy_code"}"#),
            Error::Corruption(_)
        ));
    }

    #[test]
    fn status_from_u16_falls_back_to_internal_error() {
        assert_eq!(status_from_u16(201), StatusCode::CREATED);
        assert_eq!(status_from_u16(0), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(status_from_u16(9999), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn json_and_gateway_error_responses_set_headers_and_bodies() {
        let json_resp = json_error_response(StatusCode::BAD_REQUEST, "bad \"input\"");
        assert_eq!(json_resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_resp.headers().get(CONTENT_TYPE).unwrap(),
            JSON_CONTENT_TYPE
        );
        assert_eq!(json_resp.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            json_resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        let json_bytes = json_resp.into_body().collect().await.unwrap().to_bytes();
        let decoded: serde_json::Value = parse_json_body(&json_bytes).unwrap();
        assert_eq!(decoded["error"], "bad \"input\"");

        let denied = gateway_error_response(&Error::NotFound);
        assert_eq!(denied.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            denied.headers().get(CONTENT_TYPE).unwrap(),
            TEXT_PLAIN_CONTENT_TYPE
        );
        assert_eq!(
            denied.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"request denied")
        );

        let bad_input = gateway_error_response(&Error::invalid_input("bad toml", "line 3"));
        assert_eq!(bad_input.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad_input.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"request denied")
        );

        let unavailable = gateway_error_response(&Error::Io(std::io::Error::other("disk")));
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            unavailable.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"service unavailable")
        );
    }
}
