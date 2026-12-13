use super::{
    SIGV4_ALGORITHM, SigV4Error, SigV4ErrorKind, SigV4Request, UNSIGNED_PAYLOAD, crypto::sha256_hex,
};
use http::HeaderMap;
use model::{
    crypto::ct_eq_32,
    encoding::{percent_decode_bytes, uri_encode_bytes},
    hex::{decode_array_exact, encode as hex_encode_lower},
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, btree_map::Entry};

pub(super) struct ParsedAuth<'a> {
    pub access_key: &'a str,
    pub date: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub signed_headers: Vec<&'a str>,
    pub signature: [u8; 32],
}

pub(super) fn parse_authorization(raw: &str) -> Result<ParsedAuth<'_>, SigV4Error> {
    let rest = raw
        .strip_prefix(SIGV4_ALGORITHM)
        .filter(|s| s.starts_with(char::is_whitespace))
        .map(str::trim_start)
        .ok_or_else(|| {
            SigV4Error::new(
                SigV4ErrorKind::MalformedAuthorization,
                "Authorization must use AWS4-HMAC-SHA256",
            )
        })?;
    let (mut cred, mut signed, mut sig) = (None, None, None);
    for part in rest.split(',').map(str::trim) {
        if let Some(v) = part.strip_prefix("Credential=") {
            if cred.is_some() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    "duplicate Credential in SigV4 Authorization header",
                ));
            }
            cred = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            if signed.is_some() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    "duplicate SignedHeaders in SigV4 Authorization header",
                ));
            }
            signed = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            if sig.is_some() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    "duplicate Signature in SigV4 Authorization header",
                ));
            }
            sig = Some(v);
        }
    }
    let (Some(cred), Some(signed), Some(sig)) = (cred, signed, sig) else {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "malformed SigV4 Authorization header",
        ));
    };

    let parts: Vec<&str> = cred.split('/').collect();
    if parts.len() != 5 || parts[4] != "aws4_request" || parts[0].is_empty() {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid SigV4 Credential scope",
        ));
    }

    let signed_headers: Vec<&str> = signed.split(';').collect();
    if signed_headers.is_empty()
        || signed_headers.iter().any(|h| h.is_empty())
        || !signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("host"))
    {
        return Err(SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "SigV4 SignedHeaders must be non-empty and include host",
        ));
    }

    let signature = decode_array_exact::<32>(sig, "invalid SigV4 hex signature").map_err(|_| {
        SigV4Error::new(
            SigV4ErrorKind::MalformedAuthorization,
            "invalid SigV4 hex signature",
        )
    })?;

    Ok(ParsedAuth {
        access_key: parts[0],
        date: parts[1],
        region: parts[2],
        service: parts[3],
        signed_headers,
        signature,
    })
}

pub(super) fn verify_payload_hash(headers: &HeaderMap, body: &[u8]) -> Result<String, SigV4Error> {
    match single_header_str(headers, contracts::headers::amz::CONTENT_SHA256)? {
        Some(UNSIGNED_PAYLOAD) => Ok(UNSIGNED_PAYLOAD.to_owned()),
        Some(supplied) => {
            let supplied_bytes =
                decode_array_exact::<32>(supplied, "invalid x-amz-content-sha256 hex digest")
                    .map_err(|_| {
                        SigV4Error::new(
                            SigV4ErrorKind::PayloadDigestMismatch,
                            "invalid x-amz-content-sha256 hex digest",
                        )
                    })?;
            let actual: [u8; 32] = Sha256::digest(body).into();
            if !ct_eq_32(&supplied_bytes, &actual) {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::PayloadDigestMismatch,
                    "x-amz-content-sha256 payload digest mismatch",
                ));
            }
            Ok(hex_encode_lower(&actual))
        }
        None => Ok(sha256_hex(body)),
    }
}

pub(super) fn build_string_to_sign(
    request: SigV4Request<'_>,
    signed_headers: &[&str],
    amz_date: &str,
    date: &str,
    region: &str,
    service: &str,
    payload_hash: &str,
) -> Result<String, SigV4Error> {
    Ok(
        CanonicalRequestPrefix::new(request, signed_headers)?.string_to_sign(
            amz_date,
            date,
            region,
            service,
            payload_hash,
        ),
    )
}

#[derive(Default)]
pub(super) struct CanonicalHeaders(BTreeMap<String, String>);

impl CanonicalHeaders {
    pub(super) fn from_pairs(headers: &[(&str, &str)]) -> Self {
        let mut grouped = Self::default();
        for &(name, value) in headers {
            grouped.append(name, value);
        }
        grouped
    }

    pub(super) fn ensure_host(&mut self, host: &str) {
        if !self.0.contains_key("host") {
            self.append("host", host);
        }
    }

    fn append(&mut self, name: &str, value: &str) {
        let joined = match self.0.entry(name.to_ascii_lowercase()) {
            Entry::Vacant(entry) => entry.insert(String::with_capacity(value.len())),
            Entry::Occupied(entry) => {
                // Even an empty first field counts when joining wire values.
                let joined = entry.into_mut();
                joined.push(',');
                joined
            }
        };
        push_normalized_header_value(value, joined);
    }

    fn from_signed(headers: &HeaderMap, names: &[&str]) -> Result<Self, SigV4Error> {
        let mut grouped = Self::default();
        for &name in names {
            let lower = name.to_ascii_lowercase();
            if grouped.0.contains_key(&lower) {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MalformedAuthorization,
                    format!("duplicate signed header '{lower}'"),
                ));
            }
            let values = headers.get_all(lower.as_str());
            if values.iter().next().is_none() {
                return Err(SigV4Error::new(
                    SigV4ErrorKind::MissingSignedHeader,
                    format!("missing signed header '{name}'"),
                ));
            }
            for value in values {
                let raw = value.to_str().map_err(|_| {
                    SigV4Error::new(SigV4ErrorKind::InvalidHeader, "non-ASCII signed header")
                })?;
                grouped.append(&lower, raw);
            }
        }
        Ok(grouped)
    }

    // Stream lines directly into the verifier's hash while collecting SignedHeaders.
    fn write_lines(self, mut write: impl FnMut(&str)) -> String {
        let mut names = String::new();
        for (index, (name, value)) in self.0.into_iter().enumerate() {
            write(&name);
            write(":");
            write(&value);
            write("\n");
            if index > 0 {
                names.push(';');
            }
            names.push_str(&name);
        }
        names
    }

    pub(super) fn render(self) -> (String, String) {
        let mut lines = String::new();
        let names = self.write_lines(|part| lines.push_str(part));
        (lines, names)
    }
}

/// SHA-256 state after canonicalizing the request fields common to all payload hashes.
#[derive(Clone)]
pub(super) struct CanonicalRequestPrefix(Sha256);

#[cfg(test)]
thread_local! {
    static PREFIX_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn prefix_build_count() -> usize {
    PREFIX_BUILDS.get()
}

impl CanonicalRequestPrefix {
    pub(super) fn new(
        request: SigV4Request<'_>,
        signed_headers: &[&str],
    ) -> Result<Self, SigV4Error> {
        #[cfg(test)]
        PREFIX_BUILDS.set(PREFIX_BUILDS.get() + 1);

        let grouped = CanonicalHeaders::from_signed(request.headers, signed_headers)?;
        let mut hasher = Sha256::new();
        hasher.update(request.method.as_bytes());
        hasher.update(b"\n");
        if request.path.is_empty() || request.path == "/" {
            hasher.update(b"/");
        } else {
            hasher.update(canonical_uri(request.path).as_bytes());
        }
        hasher.update(b"\n");
        if !request.query.is_empty() {
            hasher.update(canonical_query(request.query).as_bytes());
        }
        hasher.update(b"\n");
        let names = grouped.write_lines(|part| hasher.update(part.as_bytes()));
        hasher.update(b"\n");
        hasher.update(names.as_bytes());
        hasher.update(b"\n");
        Ok(Self(hasher))
    }

    pub(super) fn string_to_sign(
        self,
        amz_date: &str,
        date: &str,
        region: &str,
        service: &str,
        payload_hash: &str,
    ) -> String {
        let mut hasher = self.0;
        hasher.update(payload_hash.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let canonical_hash = hex_encode_lower(&digest);
        format!(
            "{SIGV4_ALGORITHM}\n{amz_date}\n{date}/{region}/{service}/aws4_request\n{canonical_hash}"
        )
    }
}

/// Canonicalize request URI path segments per AWS SigV4 (preserving `/` separators).
pub fn canonical_uri(path: &str) -> String {
    if path.is_empty() || path == "/" {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len());
    if !path.starts_with('/') {
        out.push('/');
    }
    let mut first = true;
    for seg in path.split('/') {
        if !first {
            out.push('/');
        }
        first = false;
        let decoded = percent_decode_bytes(seg.as_bytes());
        uri_encode_bytes(&decoded, &mut out);
    }
    out
}

/// Canonicalize request query string per AWS SigV4 (percent-encoded, sorted by key then value).
pub fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (raw_k, raw_v) = part.split_once('=').unwrap_or((part, ""));
            let mut k = String::new();
            let mut v = String::new();
            uri_encode_bytes(&percent_decode_bytes(raw_k.as_bytes()), &mut k);
            uri_encode_bytes(&percent_decode_bytes(raw_v.as_bytes()), &mut v);
            (k, v)
        })
        .collect();
    pairs.sort();
    let mut out = String::with_capacity(query.len());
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

fn push_normalized_header_value(raw: &str, out: &mut String) {
    let mut first = true;
    for part in raw.split_whitespace() {
        if !first {
            out.push(' ');
        }
        first = false;
        out.push_str(part);
    }
}

/// Normalize HTTP header value per AWS SigV4: trim and collapse internal whitespace runs.
pub fn normalize_header_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    push_normalized_header_value(raw, &mut out);
    out
}

pub(super) fn single_header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, SigV4Error> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidHeader,
            "duplicate SigV4 control header",
        ));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| SigV4Error::new(SigV4ErrorKind::InvalidHeader, "non-ASCII request header"))
}

/// Parse `YYYYMMDDTHHMMSSZ` via [`model::time::parse_amz_date_utc`] and verify its `YYYYMMDD`
/// prefix matches `expected_date`.
pub fn parse_amz_date(raw: &str, expected_date: &str) -> Result<u64, SigV4Error> {
    let epoch = model::time::parse_amz_date_utc(raw)
        .map_err(|_| SigV4Error::new(SigV4ErrorKind::InvalidDate, "invalid x-amz-date"))?;
    if &raw[..8] != expected_date {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidDate,
            "invalid x-amz-date or credential date scope",
        ));
    }
    Ok(epoch)
}

pub(super) use model::time::now_secs;
