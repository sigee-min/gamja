use bytes::Bytes;
use http::{HeaderValue, Response};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use serde_json::json;
use std::sync::OnceLock;
pub type Body = UnsyncBoxBody<Bytes, std::io::Error>;
pub type Reply = Response<Body>;
pub(crate) type Result<T> = std::result::Result<T, Error>;
/// OCI distribution error response.
///
/// An error lifted from a [`model::Error`] keeps that error as its `origin`, so
/// lowering it back with [`From<Error> for model::Error`] is lossless; this
/// module is the single authority for both directions.
#[derive(Debug)]
pub(crate) struct Error {
    pub status: u16,
    pub code: &'static str,
    pub message: model::Message,
    pub range: Option<String>,
    origin: Option<model::Error>,
}
impl Error {
    pub fn new(status: u16, code: &'static str, message: impl Into<model::Message>) -> Self {
        let code = if (400..500).contains(&status)
            && !matches!(
                code,
                "BLOB_UNKNOWN"
                    | "BLOB_UPLOAD_INVALID"
                    | "BLOB_UPLOAD_UNKNOWN"
                    | "DIGEST_INVALID"
                    | "MANIFEST_BLOB_UNKNOWN"
                    | "MANIFEST_INVALID"
                    | "MANIFEST_UNKNOWN"
                    | "NAME_INVALID"
                    | "NAME_UNKNOWN"
                    | "SIZE_INVALID"
                    | "UNAUTHORIZED"
                    | "DENIED"
                    | "UNSUPPORTED"
                    | "TOOMANYREQUESTS"
            ) {
            "UNSUPPORTED"
        } else {
            code
        };
        Self {
            status,
            code,
            message: message.into(),
            range: None,
            origin: None,
        }
    }
    pub fn unknown() -> Self {
        Self::new(404, "BLOB_UPLOAD_UNKNOWN", "upload unknown")
    }
    pub fn missing_blob() -> Self {
        Self::new(404, "BLOB_UNKNOWN", "blob unknown in repository")
    }
    pub fn invalid_manifest() -> Self {
        Self::new(400, "MANIFEST_INVALID", "invalid manifest")
    }
    pub fn busy() -> Self {
        Self::new(429, "TOOMANYREQUESTS", "registry resource budget exhausted")
    }
    pub fn response(&self) -> Reply {
        let mut response = reply(
            self.status,
            serde_json::to_vec(&json!({"errors":[{"code":self.code,"message":self.message}]}))
                .unwrap_or_else(|_| {
                    br#"{"errors":[{"code":"UNKNOWN","message":"internal error"}]}"#.to_vec()
                }),
            "application/json",
        );
        if let Some(range) = &self.range {
            header(
                &mut response,
                if range.starts_with("bytes */") {
                    "content-range"
                } else {
                    "range"
                },
                range,
            );
        }
        response
    }
}
impl From<model::Error> for Error {
    /// OCI status and code for a domain error.
    ///
    /// Status follows [`model::ErrorKind::gateway_status`] except where the
    /// distribution spec differs: a domain `Unauthorized` is raised after the
    /// router has already authenticated the request, so it is the spec's
    /// `DENIED` (403) rather than `UNAUTHORIZED` (401), which RFC 7235 §3.1
    /// requires to carry a `WWW-Authenticate` challenge the router owns.
    /// Internal faults stay `500 UNKNOWN`; `OutcomeUnknown` and backpressure
    /// keep their retryable `503`/`429`. Only client-input detail is echoed.
    fn from(error: model::Error) -> Self {
        use model::ErrorKind as K;
        let kind = error.kind();
        let (status, code, message): (u16, &'static str, model::Message) = match kind {
            K::Unauthorized => (403, "DENIED", "registry access denied".into()),
            K::InvalidArgument => (
                kind.gateway_status(),
                "UNSUPPORTED",
                error
                    .message()
                    .map_or("invalid registry argument".into(), |detail| {
                        format!("invalid registry argument: {detail}").into()
                    }),
            ),
            K::NotFound => (
                kind.gateway_status(),
                "NAME_UNKNOWN",
                "repository or content unknown".into(),
            ),
            K::Conflict => (
                kind.gateway_status(),
                "UNSUPPORTED",
                "concurrent registry state changed".into(),
            ),
            K::ResourceExhausted => (
                kind.gateway_status(),
                "TOOMANYREQUESTS",
                "registry resource budget exhausted".into(),
            ),
            K::OutcomeUnknown => (
                kind.gateway_status(),
                "UNKNOWN",
                "registry outcome unavailable; query before retry".into(),
            ),
            K::Io => (500, "UNKNOWN", "registry I/O unavailable".into()),
            K::Corruption | K::Backend => (500, "UNKNOWN", "registry storage unavailable".into()),
        };
        Self {
            origin: Some(error),
            ..Self::new(status, code, message)
        }
    }
}
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        model::Error::Io(error).into()
    }
}
impl From<Error> for model::Error {
    /// Lower an OCI error to the domain error. An error lifted from a domain
    /// error returns that error unchanged; registry-native errors map by status.
    fn from(error: Error) -> Self {
        if let Some(origin) = error.origin {
            return origin;
        }
        match error.status {
            401 | 403 => Self::Unauthorized,
            404 => Self::NotFound,
            409 | 412 => Self::Conflict(error.message),
            413 | 429 => Self::ResourceExhausted(error.message),
            400..=499 => Self::InvalidArgument(error.message),
            _ => Self::backend_message(error.message),
        }
    }
}
pub(crate) fn reply(status: u16, bytes: Vec<u8>, media: &str) -> Reply {
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    header(&mut response, "content-type", media);
    header(
        &mut response,
        "docker-distribution-api-version",
        "registry/2.0",
    );
    response
}
pub(crate) fn empty(status: u16) -> Reply {
    reply(status, Vec::new(), "application/json")
}
pub(crate) fn header(response: &mut Reply, key: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().insert(key, value);
    }
}
pub(crate) fn repository(value: &str) -> Result<()> {
    static REGEX: OnceLock<Option<regex::Regex>> = OnceLock::new();
    let Some(regex) = REGEX.get_or_init(|| {
        regex::Regex::new(
            r"^[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*$",
        )
        .ok()
    }) else {
        return Err(Error::new(500, "UNKNOWN", "invalid repository validator"));
    };
    if value.len() > 255 || !regex.is_match(value) {
        return Err(Error::new(400, "NAME_INVALID", "invalid repository name"));
    }
    Ok(())
}
pub(crate) fn tag(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().enumerate().all(|(index, b)| {
            b.is_ascii_alphanumeric() || b == b'_' || (index > 0 && (b == b'.' || b == b'-'))
        })
}
pub(crate) fn digest(value: &str) -> Result<String> {
    if value.len() != 71
        || !value.starts_with("sha256:")
        || !value[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "expected canonical SHA256 digest",
        ));
    }
    Ok(value.into())
}
pub(crate) fn sha(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!(
        "sha256:{}",
        model::hex::encode(&sha2::Sha256::digest(bytes))
    )
}
pub(crate) fn id() -> model::Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(model::Error::backend)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let h = model::hex::encode(&bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}
pub(crate) fn valid_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
/// Return the hex portion of a `sha256:<hex>` digest without panicking on short or malformed inputs.
pub(crate) fn digest_hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}
pub(crate) fn repo_key(repo: &str) -> String {
    format!("r/{}", model::hex::encode(repo.as_bytes()))
}
#[cfg(test)]
pub(crate) fn blob_key(repo: &str, digest: &str) -> String {
    format!("{}/blobs/{}", repo_key(repo), digest_hex(digest))
}
pub(crate) fn manifest_key(repo: &str, digest: &str) -> String {
    format!("{}/manifests/{}", repo_key(repo), digest_hex(digest))
}
pub(crate) fn range(value: Option<&http::HeaderValue>, size: u64) -> Result<Option<(u64, u64)>> {
    let Some(value) = value else { return Ok(None) };
    let text = value
        .to_str()
        .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?;
    let text = text
        .strip_prefix("bytes=")
        .ok_or_else(|| Error::new(416, "SIZE_INVALID", "invalid range"))?;
    let (start, end) = text
        .split_once('-')
        .ok_or_else(|| Error::new(416, "SIZE_INVALID", "invalid range"))?;
    if text.contains(',') || size == 0 {
        return Err(Error::new(416, "SIZE_INVALID", "range unsatisfiable"));
    }
    let (start, end) = if start.is_empty() {
        let length = end
            .parse::<u64>()
            .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?;
        if length == 0 {
            return Err(Error::new(416, "SIZE_INVALID", "invalid range"));
        }
        (size.saturating_sub(length), size - 1)
    } else {
        let start = start
            .parse::<u64>()
            .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?;
        let end = if end.is_empty() {
            size - 1
        } else {
            end.parse::<u64>()
                .map_err(|_| Error::new(416, "SIZE_INVALID", "invalid range"))?
                .min(size - 1)
        };
        (start, end)
    };
    if start >= size || end < start {
        return Err(Error::new(416, "SIZE_INVALID", "range unsatisfiable"));
    }
    Ok(Some((start, end - start + 1)))
}

struct HeldBody {
    inner: Body,
    _guard: Box<dyn Send>,
}
impl hyper::body::Body for HeldBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}
pub(crate) fn hold(mut response: Reply, guard: impl Send + 'static) -> Reply {
    let inner = std::mem::replace(
        response.body_mut(),
        Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.body_mut() = HeldBody {
        inner,
        _guard: Box::new(guard),
    }
    .boxed_unsync();
    response
}

pub(crate) fn throttled(ecr: bool, retry: u64) -> Reply {
    let message = "request capacity exceeded";
    let mut reply = if ecr {
        crate::ecr::errors::EcrError::limit_exceeded(message).response()
    } else {
        Error::new(429, "TOOMANYREQUESTS", message).response()
    };
    *reply.status_mut() = http::StatusCode::TOO_MANY_REQUESTS;
    reply
        .headers_mut()
        .insert(http::header::RETRY_AFTER, retry.into());
    reply
}

/// Bound `response` by the per-request `deadline` with the shared
/// [`gateway_kit::http::DeadlineBody`] watchdog: the admission `permit` and the body producer
/// (blob reader) are released when the body ends, fails, is reset, or the deadline passes,
/// independently of whether hyper still polls the body under downstream flow control.
pub(crate) fn with_deadline(
    response: Reply,
    deadline: tokio::time::Instant,
    permit: contracts::stream_admission::Admission,
) -> Reply {
    let response = hold(response, permit);
    let lease = gateway_kit::http::PermitLease::new(None);
    response.map(|body| gateway_kit::http::DeadlineBody::new(body, deadline, lease).boxed_unsync())
}

/// A generated timeout gets its own write budget.
pub(crate) fn generated(response: Reply) -> Reply {
    let lease = gateway_kit::http::PermitLease::new(None);
    response.map(|body| gateway_kit::http::DeadlineBody::generated(body, lease).boxed_unsync())
}

#[cfg(test)]
mod error_tests {
    #[tokio::test]
    async fn streaming_plane_release_on_eof_and_cancel() {
        use http_body_util::BodyExt;
        for eof in [true, false] {
            let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
            let lease = contracts::stream_admission::Admission::embedded(Box::new(
                slots.clone().try_acquire_owned().unwrap(),
            ));
            let response = super::with_deadline(
                super::reply(200, b"done".to_vec(), "application/octet-stream"),
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                lease,
            );
            assert_eq!(slots.available_permits(), 0);
            if eof {
                let mut body = response.into_body();
                assert_eq!(
                    body.frame()
                        .await
                        .unwrap()
                        .unwrap()
                        .into_data()
                        .unwrap()
                        .as_ref(),
                    b"done"
                );
                assert!(body.frame().await.is_none());
                assert_eq!(slots.available_permits(), 1);
            } else {
                drop(response);
            }
            assert_eq!(slots.available_permits(), 1);
        }
    }

    use super::Error;
    use model::ErrorKind;

    fn lift(error: model::Error) -> Error {
        Error::from(error)
    }

    #[test]
    fn domain_errors_map_to_oci_status_and_code() {
        let cases = [
            (model::Error::Unauthorized, 403, "DENIED"),
            (
                model::Error::InvalidArgument("x".into()),
                400,
                "UNSUPPORTED",
            ),
            (model::Error::NotFound, 404, "NAME_UNKNOWN"),
            (model::Error::Conflict("x".into()), 409, "UNSUPPORTED"),
            (
                model::Error::ResourceExhausted("x".into()),
                429,
                "TOOMANYREQUESTS",
            ),
            (model::Error::OutcomeUnknown("x".into()), 503, "UNKNOWN"),
            (model::Error::Corruption("x".into()), 500, "UNKNOWN"),
            (model::Error::Io(std::io::Error::other("x")), 500, "UNKNOWN"),
            (model::Error::backend_message("x"), 500, "UNKNOWN"),
        ];
        for (error, status, code) in cases {
            let kind = error.kind();
            let wire = lift(error);
            assert_eq!((wire.status, wire.code), (status, code), "{kind:?}");
        }
    }

    #[test]
    fn only_client_input_detail_reaches_the_response_body() {
        let invalid = lift(model::Error::InvalidArgument("bad tag".into()));
        assert!(invalid.message.contains("bad tag"));
        let internal = lift(model::Error::Corruption("segment 7 torn".into()));
        assert!(!internal.message.contains("segment 7"));
    }

    #[test]
    fn lifted_domain_errors_lower_back_unchanged() {
        for error in [
            model::Error::Unauthorized,
            model::Error::InvalidArgument("bad".into()),
            model::Error::NotFound,
            model::Error::Conflict("raced".into()),
            model::Error::ResourceExhausted("busy".into()),
            model::Error::OutcomeUnknown("lost".into()),
            model::Error::Corruption("torn".into()),
            model::Error::backend_message("down"),
        ] {
            let kind = error.kind();
            let message = error.message().map(str::to_owned);
            let lowered = model::Error::from(lift(error));
            assert_eq!(lowered.kind(), kind);
            assert_eq!(lowered.message().map(str::to_owned), message);
        }
        let io = model::Error::from(lift(model::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "slow",
        ))));
        assert!(matches!(io, model::Error::Io(e) if e.kind() == std::io::ErrorKind::TimedOut));
    }

    #[test]
    fn registry_native_errors_lower_by_status() {
        let cases = [
            (
                Error::new(401, "UNAUTHORIZED", "auth"),
                ErrorKind::Unauthorized,
            ),
            (Error::new(403, "DENIED", "denied"), ErrorKind::Unauthorized),
            (Error::missing_blob(), ErrorKind::NotFound),
            (Error::invalid_manifest(), ErrorKind::InvalidArgument),
            (
                Error::new(416, "BLOB_UPLOAD_INVALID", "range"),
                ErrorKind::InvalidArgument,
            ),
            (
                Error::new(409, "UNSUPPORTED", "exists"),
                ErrorKind::Conflict,
            ),
            (
                Error::new(412, "UNSUPPORTED", "precondition"),
                ErrorKind::Conflict,
            ),
            (
                Error::new(413, "SIZE_INVALID", "large"),
                ErrorKind::ResourceExhausted,
            ),
            (Error::busy(), ErrorKind::ResourceExhausted),
            (
                Error::new(500, "UNKNOWN", "worker failed"),
                ErrorKind::Backend,
            ),
        ];
        for (error, kind) in cases {
            let status = error.status;
            let message = error.message.clone();
            let lowered = model::Error::from(error);
            assert_eq!(lowered.kind(), kind, "{status}");
            if let Some(detail) = lowered.message() {
                assert_eq!(detail, message, "{status}");
            }
        }
    }
}
