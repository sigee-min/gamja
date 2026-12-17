//! Pure structural AWS SigV4 (`AWS4-HMAC-SHA256`) `Authorization` header and credential scope
//! parsing shared across Edge routing, `auth` verification, and gateway callers.
//!
//! Cryptographic verification, date-skew checks, and header-list validation remain in `auth`.

/// Canonical AWS SigV4 algorithm identifier.
pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Canonical AWS SigV4 credential scope terminator.
pub const SIGV4_TERMINATOR: &str = "aws4_request";

/// Parsed AWS SigV4 credential scope `<access_key>/<date>/<region>/<service>/aws4_request`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigV4Scope<'a> {
    pub access_key: &'a str,
    pub date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

/// Parsed AWS SigV4 `Authorization` header parameters (`Credential`, `SignedHeaders`, `Signature`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigV4Authorization<'a> {
    pub scope: SigV4Scope<'a>,
    pub signed_headers: &'a str,
    pub signature: &'a str,
}

/// Pure structural parse error for SigV4 `Authorization` headers and credential scopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigV4ParseError {
    InvalidAlgorithm,
    DuplicateCredential,
    DuplicateSignedHeaders,
    DuplicateSignature,
    MalformedAuthorization,
    InvalidScope,
}

impl SigV4ParseError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::InvalidAlgorithm => "Authorization must use AWS4-HMAC-SHA256",
            Self::DuplicateCredential => "duplicate Credential in SigV4 Authorization header",
            Self::DuplicateSignedHeaders => "duplicate SignedHeaders in SigV4 Authorization header",
            Self::DuplicateSignature => "duplicate Signature in SigV4 Authorization header",
            Self::MalformedAuthorization => "malformed SigV4 Authorization header",
            Self::InvalidScope => "invalid SigV4 Credential scope",
        }
    }
}

fn valid_scope_component(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_whitespace)
}

/// Parse a decoded SigV4 credential scope `<access_key>/<date>/<region>/<service>/aws4_request`.
///
/// Rejects wrong component counts, empty or whitespace-containing components, and any
/// terminator other than `aws4_request`.
pub fn parse_credential_scope(raw: &str) -> Result<SigV4Scope<'_>, SigV4ParseError> {
    let mut parts = raw.split('/');
    let (Some(access_key), Some(date), Some(region), Some(service), Some(terminator), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(SigV4ParseError::InvalidScope);
    };
    if !valid_scope_component(access_key)
        || !valid_scope_component(date)
        || !valid_scope_component(region)
        || !valid_scope_component(service)
        || terminator != SIGV4_TERMINATOR
    {
        return Err(SigV4ParseError::InvalidScope);
    }
    Ok(SigV4Scope {
        access_key,
        date,
        region,
        service,
    })
}

/// Parse an `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`
/// header without performing cryptographic signature verification.
pub fn parse_authorization_header(raw: &str) -> Result<SigV4Authorization<'_>, SigV4ParseError> {
    let rest = raw
        .strip_prefix(SIGV4_ALGORITHM)
        .filter(|s| s.starts_with(char::is_whitespace))
        .map(str::trim_start)
        .ok_or(SigV4ParseError::InvalidAlgorithm)?;
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for part in rest.split(',').map(str::trim) {
        if let Some(v) = part.strip_prefix("Credential=") {
            if cred.is_some() {
                return Err(SigV4ParseError::DuplicateCredential);
            }
            cred = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            if signed.is_some() {
                return Err(SigV4ParseError::DuplicateSignedHeaders);
            }
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            if sig.is_some() {
                return Err(SigV4ParseError::DuplicateSignature);
            }
            sig = Some(v);
        }
    }
    let (Some(cred), Some(signed_headers), Some(signature)) = (cred, signed, sig) else {
        return Err(SigV4ParseError::MalformedAuthorization);
    };
    if signed_headers.is_empty() || signature.is_empty() {
        return Err(SigV4ParseError::MalformedAuthorization);
    }
    let scope = parse_credential_scope(cred)?;
    Ok(SigV4Authorization {
        scope,
        signed_headers,
        signature,
    })
}

