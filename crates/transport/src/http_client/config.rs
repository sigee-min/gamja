use model::Error;
use std::{fmt, future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

pub(super) const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;
pub(super) const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Future returned by [`HostResolver::resolve`].
pub type ResolveFuture<'a> = Pin<
    Box<dyn Future<Output = std::result::Result<Vec<SocketAddr>, HttpClientError>> + Send + 'a>,
>;

/// Optional DNS/address resolution hook (e.g. for SSRF IP verification and pinning).
pub trait HostResolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str, port: u16, is_https: bool) -> ResolveFuture<'a>;
}

/// TLS verification strategy used by [`super::HttpClient`].
#[derive(Clone, Default)]
pub enum TlsMode {
    /// Public Mozilla WebPKI roots via `pki::client_tls_webpki()`.
    #[default]
    WebPki,
    /// Public Mozilla WebPKI roots, plus an additive CA `rustls::ClientConfig`
    /// applied only to the exact configured HTTPS origin (`https://host[:port]`).
    WebPkiWithOriginCa {
        origin: String,
        tls: Arc<rustls::ClientConfig>,
    },
    /// Caller-supplied `rustls::ClientConfig` (custom CA PEM, custom verifier, or mTLS).
    Custom(Arc<rustls::ClientConfig>),
    /// Plaintext HTTP only (`https://` URLs are rejected).
    PlaintextOnly,
}

/// Configuration for [`super::HttpClient`].
#[derive(Clone)]
pub struct HttpClientConfig {
    pub tls: TlsMode,
    pub https_only: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub pool_max_idle_per_host: usize,
    pub pool_max_targets: usize,
    pub max_header_bytes: usize,
    pub max_response_bytes: usize,
    pub resolver: Option<Arc<dyn HostResolver>>,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            tls: TlsMode::WebPki,
            https_only: false,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            pool_idle_timeout: Duration::from_secs(30),
            pool_max_idle_per_host: 8,
            pool_max_targets: 64,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            resolver: None,
        }
    }
}

/// Typed error produced by [`super::HttpClient`] operations.
///
/// Every variant states whether the request may have reached the peer; see
/// [`HttpClientError::maybe_delivered`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpClientError {
    /// The request was rejected locally before anything was sent.
    InvalidRequest(String),
    /// The URL was rejected locally before anything was sent.
    InvalidUrl(&'static str),
    /// The TLS handshake failed for a reason other than peer authentication;
    /// no request byte was sent.
    Tls(String),
    /// TLS peer authentication failed: the server certificate was rejected
    /// locally, or the server rejected the client certificate. No request
    /// byte was sent.
    Untrusted(String),
    /// The request was never written: name resolution, TCP connect, HTTP
    /// handshake, the connect deadline, or the client runtime failed first.
    Connect(String),
    /// The deadline expired after the request may have been written.
    Timeout,
    /// The response exceeded the configured bound; the peer received and
    /// answered the request.
    BodyTooLarge(usize),
    /// The exchange failed after the request may have been written.
    Transport(String),
}

impl HttpClientError {
    /// Whether the peer may have received (and acted on) the request.
    ///
    /// `false` is a guarantee that nothing was sent, so any request may be
    /// retried. `true` means a non-idempotent request must not be replayed
    /// without an idempotency key.
    pub const fn maybe_delivered(&self) -> bool {
        match self {
            Self::InvalidRequest(_)
            | Self::InvalidUrl(_)
            | Self::Tls(_)
            | Self::Untrusted(_)
            | Self::Connect(_) => false,
            Self::Timeout | Self::BodyTooLarge(_) | Self::Transport(_) => true,
        }
    }
}

impl fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(msg) => write!(f, "invalid HTTP request: {msg}"),
            Self::InvalidUrl(msg) => write!(f, "invalid HTTP URL: {msg}"),
            Self::Tls(msg) => write!(f, "HTTP TLS error: {msg}"),
            Self::Untrusted(msg) => write!(f, "HTTP TLS peer authentication failed: {msg}"),
            Self::Connect(msg) => write!(f, "HTTP connect error: {msg}"),
            Self::Timeout => f.write_str("HTTP request timed out"),
            Self::BodyTooLarge(limit) => write!(f, "HTTP response exceeds {limit} byte limit"),
            Self::Transport(msg) => write!(f, "HTTP transport error: {msg}"),
        }
    }
}

impl std::error::Error for HttpClientError {}

/// Single authority mapping outbound HTTP client failures onto [`Error`] kinds.
///
/// The mapping follows [`HttpClientError::maybe_delivered`]: failures raised
/// before anything was sent are definite (`InvalidArgument`, `Unauthorized`,
/// `Backend`), while a timeout or transport fault after the request may have
/// been written is `OutcomeUnknown`. An oversized reply is a local limit
/// (`ResourceExhausted`); callers replaying requests must consult
/// `maybe_delivered` rather than the kind.
impl From<HttpClientError> for Error {
    fn from(err: HttpClientError) -> Self {
        match err {
            HttpClientError::InvalidRequest(_) | HttpClientError::InvalidUrl(_) => {
                Error::InvalidArgument(err.to_string().into())
            }
            HttpClientError::Untrusted(_) => Error::Unauthorized,
            HttpClientError::BodyTooLarge(_) => Error::ResourceExhausted(err.to_string().into()),
            HttpClientError::Timeout => Error::OutcomeUnknown("HTTP request timed out".into()),
            HttpClientError::Transport(_) => Error::OutcomeUnknown(err.to_string().into()),
            HttpClientError::Tls(msg) | HttpClientError::Connect(msg) => {
                Error::backend_message(msg)
            }
        }
    }
}
