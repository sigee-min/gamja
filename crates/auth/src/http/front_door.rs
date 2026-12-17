#![forbid(unsafe_code)]
//! Shared HTTP front-door trust primitives: resolved client transport admission,
//! HTTP Basic/Bearer authorization header parsing, and Origin/Referer/Host/CSRF validation.

use ::http::{
    HeaderMap, Method,
    header::{AUTHORIZATION, HOST},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::SecretString;
use model::{Error, Result, crypto::ct_eq};
use std::net::IpAddr;

const MAX_AUTH_HEADER_BYTES: usize = 24 * 1024;
const MAX_HOST_BYTES: usize = 2048;

/// Return the single UTF-8 header value for `name`, rejecting absent or duplicated headers.
pub fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        None
    } else {
        Some(value)
    }
}

/// Resolved client transport metadata (forwarded-trust SSOT:
/// `gateway_kit::http::forwarded`) for IAM
/// `aws:SourceIp` and `aws:SecureTransport` policy condition evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrontDoorTransport {
    pub source_ip: Option<IpAddr>,
    pub secure_transport: Option<bool>,
    // Socket provenance, never populated from the effective IAM source address.
    direct_plaintext_peer: Option<IpAddr>,
}

impl FrontDoorTransport {
    /// Transport of a direct plaintext socket peer (no mTLS principal, no forwarded headers).
    pub const fn direct_plaintext(peer: IpAddr) -> Self {
        Self {
            source_ip: Some(peer),
            secure_transport: Some(false),
            direct_plaintext_peer: Some(peer),
        }
    }

    /// Resolved IAM transport context without direct plaintext socket provenance.
    /// Used for verified forwarded or mTLS transport and policy-only contexts.
    pub const fn resolved(source_ip: Option<IpAddr>, secure_transport: Option<bool>) -> Self {
        Self {
            source_ip,
            secure_transport,
            direct_plaintext_peer: None,
        }
    }

    /// Admit a credential-bearing request over this resolved transport: HTTPS (a verified
    /// `PeerRole::Edge` hop asserting `X-Forwarded-Proto: https`, or a direct cluster mTLS hop)
    /// or, only when `allow_loopback`, a direct plaintext loopback socket. The resolved
    /// IAM source address cannot authorize the local fixture exception. Anything else is
    /// [`Error::Unauthorized`]. Resolve the transport with
    /// `gateway_kit::http::forwarded::resolve_edge_transport` (the forwarded-trust SSOT).
    pub fn require_https_or_loopback(self, allow_loopback: bool) -> Result<Self> {
        let loopback = self.secure_transport == Some(false)
            && self
                .direct_plaintext_peer
                .is_some_and(|ip| ip.is_loopback());
        if self.secure_transport == Some(true) || (allow_loopback && loopback) {
            Ok(self)
        } else {
            Err(Error::Unauthorized)
        }
    }
}

/// Parsed HTTP `Authorization: Basic ...` credentials with redacted secret storage.
#[derive(Clone, Debug)]
pub struct BasicCredentials {
    pub username: String,
    pub password: SecretString,
}

impl BasicCredentials {
    /// Parse `"Basic <base64(username:password)>"`.
    pub fn parse(header_value: &str) -> Result<Self> {
        let trimmed = header_value.trim_matches([' ', '\t']);
        if trimmed.len() > MAX_AUTH_HEADER_BYTES {
            return Err(Error::Unauthorized);
        }
        let (scheme, encoded) = trimmed.split_once(' ').ok_or(Error::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return Err(Error::Unauthorized);
        }
        Self::parse_encoded(encoded)
    }

    fn parse_encoded(encoded: &str) -> Result<Self> {
        let encoded = encoded.trim_start_matches(' ');
        if encoded.is_empty()
            || encoded.len() > MAX_AUTH_HEADER_BYTES
            || encoded.contains(char::is_whitespace)
        {
            return Err(Error::Unauthorized);
        }
        let decoded = STANDARD.decode(encoded).map_err(|_| Error::Unauthorized)?;
        let decoded_str = std::str::from_utf8(&decoded).map_err(|_| Error::Unauthorized)?;
        let (username, password) = decoded_str.split_once(':').ok_or(Error::Unauthorized)?;
        if username.is_empty() || password.is_empty() {
            return Err(Error::Unauthorized);
        }
        Ok(Self {
            username: username.to_owned(),
            password: SecretString::new(password.to_owned()),
        })
    }

    /// Parse `Authorization: Basic ...` from request headers, rejecting duplicates or wrong schemes.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>> {
        if !headers.contains_key(AUTHORIZATION) {
            return Ok(None);
        }
        let value = single_header(headers, AUTHORIZATION.as_str()).ok_or(Error::Unauthorized)?;
        Self::parse(value).map(Some)
    }
}

/// Parsed HTTP `Authorization` header (`Basic` or `Bearer`).
#[derive(Clone, Debug)]
pub enum ParsedAuthorization {
    Basic(BasicCredentials),
    Bearer(SecretString),
}

impl ParsedAuthorization {
    /// Parse a single `Authorization` header (`Bearer` or `Basic`) from `headers`.
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>> {
        if !headers.contains_key(AUTHORIZATION) {
            return Ok(None);
        }
        let raw = single_header(headers, AUTHORIZATION.as_str()).ok_or(Error::Unauthorized)?;
        let trimmed = raw.trim_matches([' ', '\t']);
        if trimmed.len() > MAX_AUTH_HEADER_BYTES {
            return Err(Error::Unauthorized);
        }
        let (scheme, credential) = trimmed.split_once(' ').ok_or(Error::Unauthorized)?;
        let credential = credential.trim_start_matches(' ');
        if credential.is_empty() || credential.contains(char::is_whitespace) {
            return Err(Error::Unauthorized);
        }
        if scheme.eq_ignore_ascii_case("bearer") {
            Ok(Some(Self::Bearer(SecretString::new(credential.to_owned()))))
        } else if scheme.eq_ignore_ascii_case("basic") {
            BasicCredentials::parse_encoded(credential)
                .map(Self::Basic)
                .map(Some)
        } else {
            Err(Error::Unauthorized)
        }
    }
}

/// Canonical `Origin` / `Referer` / `Host` and CSRF token validator bound to one public origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsrfOriginGuard {
    public_origin: String,
    expected_host: String,
    default_port: u16,
}

impl CsrfOriginGuard {
    /// Build a guard from an explicit `http://` or `https://` origin URL.
    pub fn new(public_origin: &str) -> Result<Self> {
        let parsed = url::Url::parse(public_origin)
            .map_err(|_| Error::InvalidArgument("invalid public origin URL".into()))?;
        let origin = parsed.origin().ascii_serialization();
        if origin == "null" {
            return Err(Error::InvalidArgument("invalid public origin URL".into()));
        }
        let expected_host = parsed[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        let default_port = if parsed.scheme() == "https" { 443 } else { 80 };
        Ok(Self {
            public_origin: origin,
            expected_host,
            default_port,
        })
    }

    pub fn public_origin(&self) -> &str {
        &self.public_origin
    }

    /// Return `true` if `method` mutates state and therefore requires origin + CSRF verification.
    pub fn is_mutation_method(method: &Method) -> bool {
        !matches!(*method, Method::GET | Method::HEAD)
    }

    /// Require an explicit `Origin` header matching `public_origin` (rejecting duplicates).
    pub fn verify_origin(&self, headers: &HeaderMap) -> Result<()> {
        let origin = single_header(headers, "origin").ok_or(Error::Unauthorized)?;
        if origin != self.public_origin {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Validate `Origin` if present, rejecting duplicate or mismatched headers.
    pub fn verify_optional_origin(&self, headers: &HeaderMap) -> Result<()> {
        if !headers.contains_key("origin") {
            return Ok(());
        }
        self.verify_origin(headers)
    }

    /// Validate either `Origin` or `Referer` against `public_origin`.
    pub fn verify_origin_or_referer(&self, headers: &HeaderMap) -> Result<()> {
        if headers.contains_key("origin") {
            return self.verify_origin(headers);
        }
        let referer = single_header(headers, "referer").ok_or(Error::Unauthorized)?;
        let parsed = url::Url::parse(referer).map_err(|_| Error::Unauthorized)?;
        if parsed.origin().ascii_serialization() != self.public_origin {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Verify `Origin == public_origin` when `method` is a state mutation.
    pub fn verify_mutation_origin(&self, method: &Method, headers: &HeaderMap) -> Result<()> {
        if Self::is_mutation_method(method) {
            self.verify_origin(headers)?;
        }
        Ok(())
    }

    /// Validate the `Host` header against this guard's expected host and port.
    pub fn verify_host(&self, headers: &HeaderMap) -> Result<()> {
        let host = single_header(headers, HOST.as_str()).ok_or(Error::Unauthorized)?;
        if matches!(
            (
                host_port(host, self.default_port),
                host_port(&self.expected_host, self.default_port)
            ),
            (Some(actual), Some(expected)) if actual == expected
        ) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    /// Validate constant-time equality of a single `x-csrf-token` header against `expected_csrf`.
    pub fn verify_csrf_token(headers: &HeaderMap, expected_csrf: &str) -> Result<()> {
        let csrf = single_header(headers, "x-csrf-token").unwrap_or("");
        if !ct_eq(csrf.as_bytes(), expected_csrf.as_bytes()) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    /// Verify `x-csrf-token` when `method` is a state mutation.
    pub fn verify_mutation_csrf(
        method: &Method,
        headers: &HeaderMap,
        expected_csrf: &str,
    ) -> Result<()> {
        if Self::is_mutation_method(method) {
            Self::verify_csrf_token(headers, expected_csrf)?;
        }
        Ok(())
    }
}

/// Normalize `"host"` or `"host:port"` (IPv4, bracketed IPv6, DNS) to `(lowercase_host, port)`.
pub fn host_port(value: &str, default_port: u16) -> Option<(String, u16)> {
    if value.len() > MAX_HOST_BYTES || value.contains('@') {
        return None;
    }
    let authority = value.parse::<::http::uri::Authority>().ok()?;
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return None;
    }
    let suffix = value.strip_prefix(raw_host)?;
    let port = if suffix.is_empty() {
        default_port
    } else {
        let digits = suffix.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok()?
    };
    let host = raw_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(raw_host);
    let host = host
        .parse::<IpAddr>()
        .map_or_else(|_| host.to_ascii_lowercase(), |ip| ip.to_string());
    Some((host, port))
}

