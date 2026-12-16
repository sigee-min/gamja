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

#[cfg(test)]
mod tests {
    use super::{
        SigV4Authorization, SigV4ParseError, SigV4Scope, parse_authorization_header,
        parse_credential_scope,
    };

    #[test]
    fn parses_valid_scopes_and_headers() {
        let scope = parse_credential_scope("AKIAEXAMPLE/20261209/eu-west-1/s3/aws4_request")
            .expect("valid scope");
        assert_eq!(
            scope,
            SigV4Scope {
                access_key: "AKIAEXAMPLE",
                date: "20261209",
                region: "eu-west-1",
                service: "s3",
            }
        );

        let header = "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261209/eu-west-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef";
        assert_eq!(
            parse_authorization_header(header),
            Ok(SigV4Authorization {
                scope,
                signed_headers: "host;x-amz-date",
                signature: "deadbeef",
            })
        );
    }

    #[test]
    fn rejects_malformed_scopes_and_headers() {
        for bad_scope in [
            "",
            "AK/20261209/s3/aws4_request", // 4 components (missing region)
            "AK/20261209/us-east-1/s3/aws4_request/more", // 6 components
            "/20261209/us-east-1/s3/aws4_request", // empty access_key
            "AK//us-east-1/s3/aws4_request", // empty date
            "AK/20261209//s3/aws4_request", // empty region
            "AK/20261209/ /s3/aws4_request", // whitespace region
            "AK/20261209/us-east-1//aws4_request", // empty service
            "AK/20261209/us-east-1/s3/aws4_bad", // wrong terminator
            "AK/20261209/us-east-1/s3/aws4_request extra", // trailing garbage
        ] {
            assert_eq!(
                parse_credential_scope(bad_scope),
                Err(SigV4ParseError::InvalidScope),
                "scope {bad_scope:?} must be rejected"
            );
            let header = format!(
                "AWS4-HMAC-SHA256 Credential={bad_scope}, SignedHeaders=host, Signature=deadbeef"
            );
            assert_eq!(
                parse_authorization_header(&header),
                Err(SigV4ParseError::InvalidScope),
                "header with scope {bad_scope:?} must be rejected"
            );
        }

        assert_eq!(
            parse_credential_scope("AK/20261209/us-east-1/s3/aws4_request "),
            Err(SigV4ParseError::InvalidScope)
        );

        assert_eq!(
            parse_authorization_header(
                "AWS4-HMAC-SHA256X Credential=AK/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab"
            ),
            Err(SigV4ParseError::InvalidAlgorithm)
        );
        assert_eq!(
            parse_authorization_header(
                "AWS4-HMAC-SHA256 Credential=AK/20261209/us-east-1/s3/aws4_request"
            ),
            Err(SigV4ParseError::MalformedAuthorization)
        );
        assert_eq!(
            parse_authorization_header(
                "AWS4-HMAC-SHA256 Credential=AK/20261209/us-east-1/s3/aws4_request, Credential=AK/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=ab"
            ),
            Err(SigV4ParseError::DuplicateCredential)
        );
        assert_eq!(
            parse_authorization_header(
                "AWS4-HMAC-SHA256 Credential=AK/20261209/us-east-1/s3/aws4_request, SignedHeaders=, Signature=ab"
            ),
            Err(SigV4ParseError::MalformedAuthorization)
        );
        assert_eq!(
            parse_authorization_header(
                "AWS4-HMAC-SHA256 Credential=AK/20261209/us-east-1/s3/aws4_request, SignedHeaders=host, Signature="
            ),
            Err(SigV4ParseError::MalformedAuthorization)
        );
    }
}
