//! Standard AWS SigV4 (`AWS4-HMAC-SHA256`) query-string URL presigner.

use super::{
    SIGV4_ALGORITHM, SigV4Credentials, SigV4Error, SigV4ErrorKind, SigV4Request, UNSIGNED_PAYLOAD,
    canonical::{CanonicalHeaders, CanonicalRequestPrefix, canonical_uri, parse_amz_date},
    crypto::sha256_hex,
    derive_signing_key,
};
use contracts::headers::amz;
use http::HeaderMap;
use model::{
    Error, Result,
    crypto::{ct_eq_32, hmac_sha256},
    encoding::{uri_encode, uri_encode_bytes},
    hex::decode_array_exact,
};
use std::fmt;

/// SHA-256 hex digest of an empty request payload (`""`).
pub const EMPTY_BODY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Maximum AWS SigV4 presigned URL lifetime (`X-Amz-Expires`), 7 days in seconds.
pub const MAX_PRESIGN_EXPIRES_SECS: u64 = 604_800;

const RESERVED_PRESIGN_PARAMS: &[&str] = &[
    "x-amz-algorithm",
    "x-amz-credential",
    amz::DATE,
    "x-amz-expires",
    amz::SECURITY_TOKEN,
    "x-amz-signature",
    "x-amz-signedheaders",
];

/// Inputs for signing a standard AWS SigV4 query-string presigned URL.
#[derive(Clone, Copy)]
pub struct SigV4PresignRequest<'a> {
    /// Access key, secret key, region, and service scope.
    pub credentials: SigV4Credentials<'a>,
    /// Optional STS temporary session token (`X-Amz-Security-Token`).
    pub session_token: Option<&'a str>,
    /// HTTP method (e.g. `"GET"`, `"PUT"`).
    pub method: &'a str,
    /// Endpoint origin (e.g. `"https://s3.example.com"` or `"http://127.0.0.1:9000"`).
    pub endpoint: &'a str,
    /// Unencoded URI path (e.g. `"/my-bucket/dir/my file.txt"`).
    /// Each `/`-delimited segment is RFC 3986 percent-encoded once for both the
    /// emitted URL and the SigV4 canonical URI.
    pub path: &'a str,
    /// Optional additional query parameters signed into the canonical query string.
    pub extra_query: &'a [(&'a str, &'a str)],
    /// Optional additional headers to sign beyond `host`.
    /// `host` is derived automatically from `endpoint` unless explicitly provided here.
    pub extra_headers: &'a [(&'a str, &'a str)],
    /// Signing UTC timestamp formatted as `YYYYMMDDTHHMMSSZ` (see [`model::time::format_amz_date`]).
    pub amz_date: &'a str,
    /// URL validity duration in seconds (`1..=604_800`).
    pub expires_secs: u64,
}

impl fmt::Debug for SigV4PresignRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4PresignRequest")
            .field("credentials", &self.credentials)
            .field(
                "session_token",
                &self.session_token.map(|_| contracts::secret::REDACTED),
            )
            .field("method", &self.method)
            .field("endpoint", &self.endpoint)
            .field("path", &self.path)
            .field("extra_query", &self.extra_query)
            .field("extra_headers", &self.extra_headers)
            .field("amz_date", &self.amz_date)
            .field("expires_secs", &self.expires_secs)
            .finish()
    }
}

/// Generate a standard AWS SigV4 (`AWS4-HMAC-SHA256`) query-string presigned URL.
///
/// Signs `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires`,
/// `X-Amz-SignedHeaders`, optional `X-Amz-Security-Token`, and any `extra_query`
/// parameters using `UNSIGNED-PAYLOAD` and RFC 3986 canonical query sorting.
pub fn presign_v4(request: SigV4PresignRequest<'_>) -> Result<String> {
    let method = validate_method(request.method)?;
    validate_credentials(&request.credentials, request.session_token)?;
    if !(1..=MAX_PRESIGN_EXPIRES_SECS).contains(&request.expires_secs) {
        return Err(Error::InvalidArgument(
            "SigV4 presign expires_secs must be within 1..=604800".into(),
        ));
    }
    let short_date = validate_amz_date(request.amz_date)?;
    let (base_origin, base_prefix, default_host) = parse_endpoint(request.endpoint)?;
    let encoded_path = encode_raw_uri_path(&base_prefix, request.path);
    let (canonical_headers, signed_headers) =
        build_presign_headers(request.extra_headers, &default_host)?;

    let scope = format!(
        "{short_date}/{}/{}/aws4_request",
        request.credentials.region, request.credentials.service
    );
    let credential = format!("{}/{scope}", request.credentials.access_key);
    let expires_str = request.expires_secs.to_string();

    let mut query_pairs: Vec<(String, String)> = Vec::with_capacity(6 + request.extra_query.len());
    query_pairs.push((
        uri_encode(b"X-Amz-Algorithm"),
        uri_encode(SIGV4_ALGORITHM.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-Credential"),
        uri_encode(credential.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-Date"),
        uri_encode(request.amz_date.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-Expires"),
        uri_encode(expires_str.as_bytes()),
    ));
    query_pairs.push((
        uri_encode(b"X-Amz-SignedHeaders"),
        uri_encode(signed_headers.as_bytes()),
    ));
    if let Some(token) = request.session_token {
        query_pairs.push((
            uri_encode(b"X-Amz-Security-Token"),
            uri_encode(token.as_bytes()),
        ));
    }
    for (k, v) in request.extra_query {
        if k.is_empty()
            || RESERVED_PRESIGN_PARAMS
                .iter()
                .any(|reserved| k.eq_ignore_ascii_case(reserved))
        {
            return Err(Error::InvalidArgument(
                "invalid or reserved SigV4 presign query parameter".into(),
            ));
        }
        query_pairs.push((uri_encode(k.as_bytes()), uri_encode(v.as_bytes())));
    }
    query_pairs.sort();

    let canonical_qs = join_encoded_query(&query_pairs);
    let canonical_request = format!(
        "{method}\n{encoded_path}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{UNSIGNED_PAYLOAD}"
    );
    let string_to_sign = format!(
        "{SIGV4_ALGORITHM}\n{}\n{scope}\n{}",
        request.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );
    let k_signing = derive_signing_key(
        request.credentials.secret_key,
        short_date,
        request.credentials.region,
        request.credentials.service,
    );
    let signature = model::hex::encode(&hmac_sha256(&*k_signing, string_to_sign.as_bytes()));

    Ok(format!(
        "{base_origin}{encoded_path}?{canonical_qs}&X-Amz-Signature={signature}"
    ))
}

fn validate_method(raw: &str) -> Result<String> {
    if raw.is_empty()
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::InvalidArgument(
            "invalid HTTP method for SigV4 presign".into(),
        ));
    }
    Ok(raw.to_ascii_uppercase())
}

fn validate_credentials(creds: &SigV4Credentials<'_>, session_token: Option<&str>) -> Result<()> {
    let valid_scope_part =
        |s: &str| !s.is_empty() && !s.contains('/') && s.bytes().all(|b| b > 0x20 && b < 0x7f);
    if !valid_scope_part(creds.access_key)
        || creds.secret_key.is_empty()
        || !valid_scope_part(creds.region)
        || !valid_scope_part(creds.service)
    {
        return Err(Error::InvalidArgument(
            "invalid SigV4 presign credentials or scope".into(),
        ));
    }
    if session_token.is_some_and(str::is_empty) {
        return Err(Error::InvalidArgument(
            "SigV4 presign session_token must not be empty".into(),
        ));
    }
    Ok(())
}

fn validate_amz_date(amz_date: &str) -> Result<&str> {
    model::time::parse_amz_date_utc(amz_date)
        .map_err(|_| Error::InvalidArgument("invalid SigV4 amz_date".into()))?;
    Ok(&amz_date[..8])
}

fn parse_endpoint(endpoint: &str) -> Result<(String, String, String)> {
    let parsed = url::Url::parse(endpoint)
        .map_err(|_| Error::InvalidArgument("invalid SigV4 presign endpoint URL".into()))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidArgument(
            "SigV4 presign endpoint must be an http(s) origin without credentials or query".into(),
        ));
    }
    let host_str = parsed.host_str().ok_or(Error::InvalidArgument(
        "SigV4 presign endpoint missing host".into(),
    ))?;
    let default_host = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str.to_owned(),
    };
    let base_origin = format!("{}://{default_host}", parsed.scheme());
    let base_prefix = parsed.path().trim_end_matches('/').to_owned();
    Ok((base_origin, base_prefix, default_host))
}

fn encode_raw_uri_path(base_prefix: &str, raw_path: &str) -> String {
    let mut out = String::with_capacity(base_prefix.len() + raw_path.len() + 1);
    if !base_prefix.is_empty() {
        out.push_str(&canonical_uri(base_prefix));
    }
    let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
    if trimmed.is_empty() {
        if out.is_empty() {
            out.push('/');
        }
        return out;
    }
    for seg in trimmed.split('/') {
        out.push('/');
        uri_encode_bytes(seg.as_bytes(), &mut out);
    }
    out
}

fn build_presign_headers(
    extra_headers: &[(&str, &str)],
    default_host: &str,
) -> Result<(String, String)> {
    for (name, _) in extra_headers {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Error::InvalidArgument(
                "invalid SigV4 signed header name".into(),
            ));
        }
    }
    let mut headers = CanonicalHeaders::from_pairs(extra_headers);
    headers.ensure_host(default_host);
    Ok(headers.render())
}

fn join_encoded_query(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

/// Borrowed HTTP request inputs for query-string presigned SigV4 verification.
#[derive(Clone, Copy, Debug)]
pub struct SigV4PresignedRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub max_expires_secs: u64,
    pub allowed_payload_hashes: &'a [&'a str],
}

/// Pre-validated query-string presigned SigV4 request awaiting credential lookup and HMAC verification.
#[derive(Clone, Debug)]
pub struct ValidatedPresignedRequest {
    access_key: String,
    date: String,
    region: String,
    service: String,
    epoch_secs: u64,
    expires_secs: u64,
    session_token: Option<String>,
    candidate_strings_to_sign: Vec<String>,
    signature: [u8; 32],
}

impl ValidatedPresignedRequest {
    pub fn access_key(&self) -> &str {
        &self.access_key
    }

    pub fn date(&self) -> &str {
        &self.date
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn epoch_secs(&self) -> u64 {
        self.epoch_secs
    }

    pub fn expires_secs(&self) -> u64 {
        self.expires_secs
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }

    /// Derive the SigV4 signing key and verify the presigned query signature in constant time.
    pub fn verify_signature(&self, secret_key: &str) -> std::result::Result<(), SigV4Error> {
        let k_signing = derive_signing_key(secret_key, &self.date, &self.region, &self.service);
        for sts in &self.candidate_strings_to_sign {
            let calculated = hmac_sha256(&*k_signing, sts.as_bytes());
            if ct_eq_32(&calculated, &self.signature) {
                return Ok(());
            }
        }
        Err(SigV4Error::new(
            SigV4ErrorKind::SignatureMismatch,
            "The presigned request signature we calculated does not match the signature you provided.",
        ))
    }
}

pub(super) fn parse_and_validate_presigned_at(
    expected_region: &str,
    allowed_services: &[String],
    max_clock_skew_secs: u64,
    request: SigV4PresignedRequest<'_>,
    now_secs: u64,
) -> std::result::Result<ValidatedPresignedRequest, SigV4Error> {
    let mut algorithm: Option<String> = None;
    let mut credential: Option<String> = None;
    let mut amz_date: Option<String> = None;
    let mut expires: Option<String> = None;
    let mut signed_headers_raw: Option<String> = None;
    let mut session_token: Option<String> = None;
    let mut signature_hex: Option<String> = None;
    let mut unsigned_query_pairs: Vec<(String, String)> = Vec::new();

    for (k, v) in model::encoding::parse_urlencoded_pairs(request.query.as_bytes()) {
        let key = k.as_str();
        let val = v.as_str();
        match key {
            "X-Amz-Algorithm" => algorithm = Some(val.to_owned()),
            "X-Amz-Credential" => credential = Some(val.to_owned()),
            "X-Amz-Date" => amz_date = Some(val.to_owned()),
            "X-Amz-Expires" => expires = Some(val.to_owned()),
            "X-Amz-SignedHeaders" => signed_headers_raw = Some(val.to_owned()),
            "X-Amz-Security-Token" => session_token = Some(val.to_owned()),
            "X-Amz-Signature" => {
                signature_hex = Some(val.to_owned());
                continue;
            }
            _ => {}
        }
        unsigned_query_pairs.push((uri_encode(key.as_bytes()), uri_encode(val.as_bytes())));
    }

    if algorithm.as_deref() != Some(SIGV4_ALGORITHM) {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "presigned SigV4 X-Amz-Algorithm must be AWS4-HMAC-SHA256",
        ));
    }
    let cred_raw = credential.ok_or_else(|| {
        SigV4Error::new(
            SigV4ErrorKind::MissingAuthorization,
            "missing X-Amz-Credential",
        )
    })?;
    let parts: Vec<&str> = cred_raw.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" || parts[0].is_empty() {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid presigned SigV4 credential scope",
        ));
    }
    let (access_key, short_date, region, service) = (parts[0], parts[1], parts[2], parts[3]);
    if region != expected_region || !allowed_services.iter().any(|s| s == service) {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "presigned credential scope region or service mismatch",
        ));
    }
    let amz_date = amz_date
        .ok_or_else(|| SigV4Error::new(SigV4ErrorKind::MissingDate, "missing X-Amz-Date"))?;
    let epoch_secs = parse_amz_date(&amz_date, short_date)?;
    let expires_secs: u64 = expires
        .ok_or_else(|| {
            SigV4Error::new(
                SigV4ErrorKind::MalformedAuthorization,
                "missing X-Amz-Expires",
            )
        })?
        .parse()
        .map_err(|_| {
            SigV4Error::new(
                SigV4ErrorKind::MalformedAuthorization,
                "invalid X-Amz-Expires",
            )
        })?;
    let max_exp = request.max_expires_secs.clamp(1, MAX_PRESIGN_EXPIRES_SECS);
    if expires_secs == 0 || expires_secs > max_exp {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidDate,
            format!("presigned X-Amz-Expires exceeds maximum {max_exp} seconds"),
        ));
    }
    if now_secs > epoch_secs.saturating_add(expires_secs) {
        return Err(SigV4Error::new(
            SigV4ErrorKind::ClockSkewExceeded,
            "presigned SigV4 request has expired",
        ));
    }
    if max_clock_skew_secs > 0 && epoch_secs > now_secs.saturating_add(max_clock_skew_secs) {
        return Err(SigV4Error::new(
            SigV4ErrorKind::ClockSkewExceeded,
            "presigned SigV4 timestamp is too far in the future",
        ));
    }

    let signed_headers_raw = signed_headers_raw.ok_or_else(|| {
        SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "missing X-Amz-SignedHeaders",
        )
    })?;
    let signed_headers: Vec<&str> = signed_headers_raw.split(';').collect();
    if signed_headers.is_empty()
        || signed_headers.iter().any(|h| h.is_empty())
        || !signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("host"))
    {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "presigned X-Amz-SignedHeaders must be non-empty and include host",
        ));
    }

    let sig_raw = signature_hex.ok_or_else(|| {
        SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "missing X-Amz-Signature",
        )
    })?;
    let signature = decode_array_exact::<32>(&sig_raw, "invalid presigned SigV4 hex signature")
        .map_err(|_| {
            SigV4Error::new(
                SigV4ErrorKind::MalformedAuthorization,
                "invalid presigned SigV4 hex signature",
            )
        })?;

    let unsigned_query = join_encoded_query(&unsigned_query_pairs);
    let hashes: &[&str] = if request.allowed_payload_hashes.is_empty() {
        &[UNSIGNED_PAYLOAD]
    } else {
        request.allowed_payload_hashes
    };
    let sig_req = SigV4Request {
        method: request.method,
        path: request.path,
        query: &unsigned_query,
        headers: request.headers,
        body: &[],
    };
    let prefix = CanonicalRequestPrefix::new(sig_req, &signed_headers)?;
    let candidate_strings_to_sign = hashes
        .iter()
        .map(|payload_hash| {
            prefix
                .clone()
                .string_to_sign(&amz_date, short_date, region, service, payload_hash)
        })
        .collect();

    Ok(ValidatedPresignedRequest {
        access_key: access_key.to_owned(),
        date: short_date.to_owned(),
        region: region.to_owned(),
        service: service.to_owned(),
        epoch_secs,
        expires_secs,
        session_token,
        candidate_strings_to_sign,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigv4::{SigV4Verifier, canonical::prefix_build_count};

    const SECRET_KEY: &str = "test-secret";
    const NOW: u64 = 1_700_000_000;
    const DATE: &str = "20231114";
    const AMZ_DATE: &str = "20231114T221320Z";
    const QUERY: &str = concat!(
        "b=2&a=hello%20world&X-Amz-Expires=900&",
        "X-Amz-Credential=test-key%2F20231114%2Fus-east-1%2Frds-db%2Faws4_request&",
        "X-Amz-SignedHeaders=host%3Bx-custom&X-Amz-Date=20231114T221320Z&",
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&a=1&flag="
    );
    // Literal canonical bytes, independent of the production canonicalization pipeline.
    const CANONICAL_PREFIX: &str = concat!(
        "GET\n/dir/a%20b%2Fc\n",
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&",
        "X-Amz-Credential=test-key%2F20231114%2Fus-east-1%2Frds-db%2Faws4_request&",
        "X-Amz-Date=20231114T221320Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host%3Bx-custom&",
        "a=1&a=hello%20world&b=2&flag=\n",
        "host:db.example.test:5432\nx-custom:first val,second val\n\nhost;x-custom\n"
    );

    fn headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("host", "db.example.test:5432".parse().unwrap());
        headers.append("x-custom", "  first   val  ".parse().unwrap());
        headers.append("x-custom", "\tsecond\tval ".parse().unwrap());
        headers
    }

    fn expected_string_to_sign(payload_hash: &str) -> String {
        let canonical = format!("{CANONICAL_PREFIX}{payload_hash}");
        format!(
            "{SIGV4_ALGORITHM}\n{AMZ_DATE}\n{DATE}/us-east-1/rds-db/aws4_request\n{}",
            sha256_hex(canonical.as_bytes())
        )
    }

    fn signed_query(payload_hash: &str) -> String {
        let signing_key = derive_signing_key(SECRET_KEY, DATE, "us-east-1", "rds-db");
        let signature = model::hex::encode(&hmac_sha256(
            &*signing_key,
            expected_string_to_sign(payload_hash).as_bytes(),
        ));
        format!("{QUERY}&X-Amz-Signature={signature}")
    }

    #[test]
    fn presigned_verification_builds_prefix_once_for_all_payload_candidates() {
        let verifier = SigV4Verifier::new("us-east-1", &["rds-db"], 300);
        let headers = headers();
        let candidate_sets: &[&[&str]] = &[
            &[],
            &[EMPTY_BODY_SHA256],
            &[UNSIGNED_PAYLOAD],
            &[EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD],
            &[UNSIGNED_PAYLOAD, EMPTY_BODY_SHA256],
            &[EMPTY_BODY_SHA256, EMPTY_BODY_SHA256],
        ];
        for signed_hash in [EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD] {
            let query = signed_query(signed_hash);
            for &allowed_payload_hashes in candidate_sets {
                let request = SigV4PresignedRequest {
                    method: "GET",
                    path: "/dir/a b%2fc",
                    query: &query,
                    headers: &headers,
                    max_expires_secs: 900,
                    allowed_payload_hashes,
                };
                let before = prefix_build_count();
                let validated = verifier
                    .parse_and_validate_presigned_at(request, NOW)
                    .unwrap();
                assert_eq!(prefix_build_count() - before, 1);

                let expected_hashes = if allowed_payload_hashes.is_empty() {
                    &[UNSIGNED_PAYLOAD][..]
                } else {
                    allowed_payload_hashes
                };
                assert_eq!(
                    validated.candidate_strings_to_sign,
                    expected_hashes
                        .iter()
                        .map(|hash| expected_string_to_sign(hash))
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    validated
                        .verify_signature(SECRET_KEY)
                        .map_err(|err| err.kind),
                    if expected_hashes.contains(&signed_hash) {
                        Ok(())
                    } else {
                        Err(SigV4ErrorKind::SignatureMismatch)
                    }
                );
                assert_eq!(
                    validated.verify_signature("wrong-secret").unwrap_err().kind,
                    SigV4ErrorKind::SignatureMismatch
                );
            }
        }
    }

    #[test]
    fn presigned_verification_preserves_canonicalization_errors_and_expiry() {
        let verifier = SigV4Verifier::new("us-east-1", &["rds-db"], 300);
        let query = signed_query(UNSIGNED_PAYLOAD);
        let valid_headers = headers();
        let mut missing_header = valid_headers.clone();
        missing_header.remove("x-custom");
        let mut invalid_header = valid_headers.clone();
        invalid_header.insert("x-custom", http::HeaderValue::from_bytes(b"\xff").unwrap());
        let duplicate_header_query = query.replace("host%3Bx-custom", "host%3Bx-custom%3BHost");
        let request = SigV4PresignedRequest {
            method: "GET",
            path: "/dir/a b%2fc",
            query: &query,
            headers: &valid_headers,
            max_expires_secs: 900,
            allowed_payload_hashes: &[EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD],
        };
        for (headers, query, expected_kind, expected_message) in [
            (
                &missing_header,
                query.as_str(),
                SigV4ErrorKind::MissingSignedHeader,
                "missing signed header 'x-custom'",
            ),
            (
                &invalid_header,
                query.as_str(),
                SigV4ErrorKind::InvalidHeader,
                "non-ASCII signed header",
            ),
            (
                &valid_headers,
                duplicate_header_query.as_str(),
                SigV4ErrorKind::MalformedAuthorization,
                "duplicate signed header 'host'",
            ),
        ] {
            let before = prefix_build_count();
            let err = verifier
                .parse_and_validate_presigned_at(
                    SigV4PresignedRequest {
                        headers,
                        query,
                        ..request
                    },
                    NOW,
                )
                .unwrap_err();
            assert_eq!(prefix_build_count() - before, 1);
            assert_eq!(
                (err.kind, err.message.as_str()),
                (expected_kind, expected_message)
            );
        }

        let before = prefix_build_count();
        let at_expiry = verifier
            .parse_and_validate_presigned_at(request, NOW + 900)
            .unwrap();
        assert_eq!(prefix_build_count() - before, 1);
        at_expiry.verify_signature(SECRET_KEY).unwrap();
        let before = prefix_build_count();
        assert_eq!(
            verifier
                .parse_and_validate_presigned_at(request, NOW + 901)
                .unwrap_err()
                .kind,
            SigV4ErrorKind::ClockSkewExceeded
        );
        assert_eq!(prefix_build_count(), before);
    }
}
