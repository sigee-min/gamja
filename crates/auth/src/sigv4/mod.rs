//! Service-parameterized AWS SigV4 (`AWS4-HMAC-SHA256`) request verification and signing.

mod canonical;
mod presign;
mod sign;
pub mod stack;
#[cfg(test)]
mod tests;

pub use canonical::{canonical_query, canonical_uri, normalize_header_value, parse_amz_date};
pub use model::hex::encode as hex_encode_lower;
pub use presign::{
    EMPTY_BODY_SHA256, MAX_PRESIGN_EXPIRES_SECS, SigV4PresignRequest, SigV4PresignedRequest,
    ValidatedPresignedRequest, presign_v4,
};
pub use sign::{SigV4Signer, sign_request};

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    model::hex::encode(&model::crypto::sha256(bytes))
}

use canonical::{build_string_to_sign, now_secs, parse_authorization, verify_payload_hash};
use http::HeaderMap;
use model::crypto::{ct_eq_32, hmac_sha256};
use std::fmt;
use zeroize::Zeroizing;

/// Extract the access key from the single SigV4 Authorization header, if present.
pub fn authorization_access_key(headers: &HeaderMap) -> Result<Option<&str>, SigV4Error> {
    canonical::single_header_str(headers, http::header::AUTHORIZATION)?
        .map(|raw| parse_authorization(raw).map(|parsed| parsed.access_key))
        .transpose()
}

/// Returns `true` when the request payload was cryptographically covered by SigV4 rather than
/// `x-amz-content-sha256: UNSIGNED-PAYLOAD`.
///
/// Must be called only on requests whose SigV4 headers have already passed verification.
pub fn is_request_payload_signed(headers: &HeaderMap) -> bool {
    match canonical::single_header_str(headers, contracts::headers::amz::CONTENT_SHA256) {
        Ok(Some(v)) => v != UNSIGNED_PAYLOAD,
        Ok(None) => true,
        Err(_) => false,
    }
}

/// Returns `true` when `target_header` is listed in the verified request's SigV4 `SignedHeaders`
/// (either via a single `Authorization` header or presigned query `X-Amz-SignedHeaders`).
///
/// Fails closed (`false`) on missing, malformed, duplicate, or mixed header/presigned auth.
pub fn is_sigv4_header_signed(headers: &HeaderMap, uri: &http::Uri, target_header: &str) -> bool {
    let mut auth_iter = headers.get_all(http::header::AUTHORIZATION).iter();
    let auth_signed = match (auth_iter.next(), auth_iter.next()) {
        (Some(_), Some(_)) => return false,
        (Some(val), None) => {
            let Ok(raw) = val.to_str() else {
                return false;
            };
            let Ok(parsed) = parse_authorization(raw) else {
                return false;
            };
            Some(parsed.signed_headers)
        }
        (None, _) => None,
    };

    let mut query_signed: Option<String> = None;
    let mut saw_query_sig = false;
    if let Some(query) = uri.query() {
        if query.len() > 16 * 1024 {
            return false;
        }
        for (index, field) in query.split('&').enumerate() {
            if index >= 128 {
                return false;
            }
            let (raw_name, raw_val) = field.split_once('=').unwrap_or((field, ""));
            let Ok(name) = model::encoding::percent_decode_utf8_bounded(raw_name, 256) else {
                return false;
            };
            if name.eq_ignore_ascii_case("X-Amz-SignedHeaders") {
                if query_signed.is_some() {
                    return false;
                }
                let Ok(decoded) = model::encoding::percent_decode_utf8_bounded(raw_val, 4096)
                else {
                    return false;
                };
                query_signed = Some(decoded);
            } else if name.eq_ignore_ascii_case("X-Amz-Signature") {
                if saw_query_sig {
                    return false;
                }
                saw_query_sig = true;
            }
        }
    }

    match (auth_signed, query_signed, saw_query_sig) {
        (Some(signed), None, false) => signed.iter().any(|h| h.eq_ignore_ascii_case(target_header)),
        (None, Some(signed), true) => signed
            .split(';')
            .any(|h| h.eq_ignore_ascii_case(target_header)),
        _ => false,
    }
}

/// SigV4 signing algorithm identifier.
pub use contracts::sigv4::SIGV4_ALGORITHM;
/// Special `x-amz-content-sha256` value indicating an unsigned payload.
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Classification of SigV4 verification failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigV4ErrorKind {
    MissingAuthorization,
    InvalidHeader,
    MalformedAuthorization,
    InvalidScope,
    MissingDate,
    InvalidDate,
    ClockSkewExceeded,
    PayloadDigestMismatch,
    MissingSignedHeader,
    SignatureMismatch,
}

/// Structured error returned by [`SigV4Verifier`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4Error {
    pub kind: SigV4ErrorKind,
    pub message: String,
}

impl SigV4Error {
    pub(super) fn new(kind: SigV4ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl fmt::Display for SigV4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SigV4Error {}

impl SigV4ErrorKind {
    /// Domain classification of a verification failure; the single authority
    /// every SigV4 consumer derives its protocol status from.
    ///
    /// Following AWS semantics, a request that never presented a usable
    /// credential proof (missing or malformed header, scope, date, signed
    /// header set or payload digest) is a `400` client error
    /// (`AuthorizationHeaderMalformed`, `IncompleteSignature`,
    /// `XAmzContentSHA256Mismatch`), while a missing credential, a stale
    /// timestamp (`RequestTimeTooSkewed`) and a signature that does not verify
    /// (`SignatureDoesNotMatch`) are `403` denials. Both outcomes reject the
    /// request.
    pub const fn error_kind(self) -> model::ErrorKind {
        match self {
            Self::MissingAuthorization | Self::ClockSkewExceeded | Self::SignatureMismatch => {
                model::ErrorKind::Unauthorized
            }
            Self::InvalidHeader
            | Self::MalformedAuthorization
            | Self::InvalidScope
            | Self::MissingDate
            | Self::InvalidDate
            | Self::PayloadDigestMismatch
            | Self::MissingSignedHeader => model::ErrorKind::InvalidArgument,
        }
    }
}

impl From<SigV4Error> for model::Error {
    fn from(err: SigV4Error) -> Self {
        Self::from_kind(err.kind.error_kind(), err.message)
    }
}

/// Borrowed HTTP request inputs for SigV4 canonicalization and verification.
#[derive(Clone, Copy)]
pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

impl fmt::Debug for SigV4Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query", &self.query)
            .field("header_count", &self.headers.len())
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Access credentials and signing scope for [`sign_v4`].
#[derive(Clone, Copy)]
pub struct SigV4Credentials<'a> {
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub region: &'a str,
    pub service: &'a str,
}

impl fmt::Debug for SigV4Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Credentials")
            .field("access_key", &self.access_key)
            .field("secret_key", &contracts::secret::REDACTED)
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

/// Service-parameterized AWS SigV4 (`AWS4-HMAC-SHA256`) request verifier.
#[derive(Clone, Debug)]
pub struct SigV4Verifier {
    region: String,
    allowed_services: Vec<String>,
    max_clock_skew_secs: u64,
}

/// Pre-validated SigV4 request awaiting credential lookup and HMAC signature verification.
#[derive(Clone, Debug)]
pub struct ValidatedRequest<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    epoch_secs: u64,
    payload_hash: String,
    string_to_sign: String,
    signature: [u8; 32],
}

/// Fully verified SigV4 caller identity metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRequest {
    pub access_key: String,
    pub region: String,
    pub service: String,
    pub date: String,
    pub epoch_secs: u64,
}

impl SigV4Verifier {
    /// Construct a verifier bound to `region`, `allowed_services` (e.g. `&["s3"]` or
    /// `&["dynamodb", "gamjavector"]`), and `max_clock_skew_secs` (`0` disables skew enforcement).
    pub fn new(
        region: impl Into<String>,
        allowed_services: &[&str],
        max_clock_skew_secs: u64,
    ) -> Self {
        Self {
            region: region.into(),
            allowed_services: allowed_services.iter().map(|s| (*s).to_owned()).collect(),
            max_clock_skew_secs,
        }
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn allowed_services(&self) -> &[String] {
        &self.allowed_services
    }

    pub fn max_clock_skew_secs(&self) -> u64 {
        self.max_clock_skew_secs
    }

    /// Parse headers, validate credential scope, timestamp skew, payload digest, and signed
    /// headers against the current system clock, returning a [`ValidatedRequest`] ready for
    /// HMAC verification once the caller resolves the secret key.
    pub fn parse_and_validate<'a>(
        &self,
        request: SigV4Request<'a>,
    ) -> Result<ValidatedRequest<'a>, SigV4Error> {
        self.parse_and_validate_at(request, now_secs())
    }

    /// Deterministic timestamp variant of [`Self::parse_and_validate`].
    pub fn parse_and_validate_at<'a>(
        &self,
        request: SigV4Request<'a>,
        now_secs: u64,
    ) -> Result<ValidatedRequest<'a>, SigV4Error> {
        let auth_raw = canonical::single_header_str(request.headers, http::header::AUTHORIZATION)?
            .ok_or_else(|| {
                SigV4Error::new(
                    SigV4ErrorKind::MissingAuthorization,
                    "missing Authorization header",
                )
            })?;
        let parsed = parse_authorization(auth_raw)?;
        if parsed.region != self.region
            || !self.allowed_services.iter().any(|s| s == parsed.service)
        {
            return Err(SigV4Error::new(
                SigV4ErrorKind::InvalidScope,
                "credential scope region or service mismatch",
            ));
        }

        let amz_date =
            canonical::single_header_str(request.headers, contracts::headers::amz::DATE)?
                .ok_or_else(|| {
                    SigV4Error::new(SigV4ErrorKind::MissingDate, "missing x-amz-date header")
                })?;
        let epoch_secs = parse_amz_date(amz_date, parsed.date)?;
        if self.max_clock_skew_secs > 0 && now_secs.abs_diff(epoch_secs) > self.max_clock_skew_secs
        {
            return Err(SigV4Error::new(
                SigV4ErrorKind::ClockSkewExceeded,
                "request timestamp skew exceeds limit",
            ));
        }

        let payload_hash = verify_payload_hash(request.headers, request.body)?;
        let string_to_sign = build_string_to_sign(
            request,
            &parsed.signed_headers,
            amz_date,
            parsed.date,
            parsed.region,
            parsed.service,
            &payload_hash,
        )?;

        Ok(ValidatedRequest {
            access_key: parsed.access_key,
            date: parsed.date,
            region: parsed.region,
            service: parsed.service,
            epoch_secs,
            payload_hash,
            string_to_sign,
            signature: parsed.signature,
        })
    }

    /// Parse and validate a query-string presigned SigV4 request at an explicit Unix epoch timestamp.
    pub fn parse_and_validate_presigned_at(
        &self,
        request: SigV4PresignedRequest<'_>,
        now_secs: u64,
    ) -> Result<ValidatedPresignedRequest, SigV4Error> {
        presign::parse_and_validate_presigned_at(
            &self.region,
            &self.allowed_services,
            self.max_clock_skew_secs,
            request,
            now_secs,
        )
    }

    /// One-shot SigV4 verification using the current system clock.
    pub fn verify(
        &self,
        secret_key: &str,
        request: SigV4Request<'_>,
    ) -> Result<VerifiedRequest, SigV4Error> {
        self.verify_at(secret_key, request, now_secs())
    }

    /// One-shot SigV4 verification at an explicit Unix epoch timestamp.
    pub fn verify_at(
        &self,
        secret_key: &str,
        request: SigV4Request<'_>,
        now_secs: u64,
    ) -> Result<VerifiedRequest, SigV4Error> {
        let validated = self.parse_and_validate_at(request, now_secs)?;
        validated.verify_signature(secret_key)?;
        Ok(VerifiedRequest {
            access_key: validated.access_key.to_owned(),
            region: validated.region.to_owned(),
            service: validated.service.to_owned(),
            date: validated.date.to_owned(),
            epoch_secs: validated.epoch_secs,
        })
    }
}

impl ValidatedRequest<'_> {
    pub fn access_key(&self) -> &str {
        self.access_key
    }

    pub fn date(&self) -> &str {
        self.date
    }

    pub fn region(&self) -> &str {
        self.region
    }

    pub fn service(&self) -> &str {
        self.service
    }

    pub fn epoch_secs(&self) -> u64 {
        self.epoch_secs
    }

    pub fn payload_hash(&self) -> &str {
        &self.payload_hash
    }

    pub fn is_payload_signed(&self) -> bool {
        self.payload_hash != UNSIGNED_PAYLOAD
    }

    /// Derive the SigV4 signing key and verify the request signature in constant time.
    pub fn verify_signature(&self, secret_key: &str) -> Result<(), SigV4Error> {
        let k_signing = derive_signing_key(secret_key, self.date, self.region, self.service);
        let calculated = hmac_sha256(&*k_signing, self.string_to_sign.as_bytes());
        if !ct_eq_32(&calculated, &self.signature) {
            return Err(SigV4Error::new(
                SigV4ErrorKind::SignatureMismatch,
                "The request signature we calculated does not match the signature you provided.",
            ));
        }
        Ok(())
    }
}

/// Sign an HTTP request and return the full `AWS4-HMAC-SHA256 ...` `Authorization` header value.
pub fn sign_v4(
    credentials: SigV4Credentials<'_>,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    amz_date: &str,
    payload_hash: &str,
) -> String {
    let SigV4Credentials {
        access_key,
        secret_key,
        region,
        service,
    } = credentials;
    let date = amz_date.get(..8).unwrap_or(amz_date);
    let (canonical_headers, signed_headers) =
        canonical::CanonicalHeaders::from_pairs(headers).render();
    let uri = canonical_uri(path);
    let qs = canonical_query(query);
    let canonical_request =
        format!("{method}\n{uri}\n{qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = derive_signing_key(secret_key, date, region, service);
    let signature = model::hex::encode(&hmac_sha256(&*k_signing, string_to_sign.as_bytes()));
    format!(
        "{SIGV4_ALGORITHM} Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

/// Derive the AWS SigV4 `aws4_request` signing key wrapped in [`Zeroizing`].
pub fn derive_signing_key(
    secret_key: &str,
    date: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&*k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&*k_region, service.as_bytes()));
    Zeroizing::new(hmac_sha256(&*k_service, b"aws4_request"))
}
