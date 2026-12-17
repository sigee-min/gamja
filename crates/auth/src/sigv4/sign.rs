//! Header-based SigV4 request signing. The verifier's canonical request and
//! signing-key derivation are the single authority for canonicalization.

use super::{
    SIGV4_ALGORITHM, SigV4Error, SigV4ErrorKind, SigV4Request,
    canonical::{build_string_to_sign, single_header_str},
    derive_signing_key, sha256_hex,
};
use bytes::Bytes;
use contracts::headers::amz;
use http::{
    HeaderMap, HeaderValue, Request,
    header::{AUTHORIZATION, HOST},
};
use model::{crypto::hmac_sha256, time::format_amz_date_utc};
use transport::public_client::{PublicApiError, RequestSigner, credentials::Credentials};

/// Stateless implementation injected into the transport public client.
#[derive(Clone, Copy, Debug, Default)]
pub struct SigV4Signer;

impl RequestSigner for SigV4Signer {
    fn sign(
        &self,
        request: &mut Request<Bytes>,
        credentials: &Credentials,
        region: &str,
        service: &str,
        now_secs: u64,
    ) -> Result<(), PublicApiError> {
        match sign_request(request, credentials, region, service, now_secs) {
            Ok(()) => {
                model::log::debug(
                    "sigv4",
                    "signed public API request",
                    &[
                        model::log::Field::str("service", service),
                        model::log::Field::str("region", region),
                        model::log::Field::str("access_key_id", &credentials.access_key_id),
                    ],
                );
                Ok(())
            }
            Err(error) => {
                model::log::warn(
                    "sigv4",
                    "failed to sign public API request",
                    &[
                        model::log::Field::str("service", service),
                        model::log::Field::str("region", region),
                        model::log::Field::display("error", &error),
                    ],
                );
                Err(PublicApiError::Signing)
            }
        }
    }
}

/// Sign a request in place, replacing all previous signing metadata. For an
/// origin-form URI the caller must supply Host; for an absolute URI it can
/// be derived from the authority. The timestamp is explicit for deterministic
/// signing and verification.
pub fn sign_request(
    request: &mut Request<Bytes>,
    credentials: &Credentials,
    region: &str,
    service: &str,
    now_secs: u64,
) -> Result<(), SigV4Error> {
    credentials.validate(now_secs).map_err(|_| {
        SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid or expired signing credentials",
        )
    })?;
    if [&credentials.access_key_id[..], region, service]
        .iter()
        .any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
    {
        return Err(SigV4Error::new(
            SigV4ErrorKind::InvalidScope,
            "invalid signing scope",
        ));
    }

    let authority = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_owned());
    let existing_host = single_header_str(request.headers(), HOST)?;
    match (existing_host, authority.as_deref()) {
        (Some(host), _) if host.trim().is_empty() => return Err(invalid_header()),
        (Some(host), Some(authority)) if host != authority => return Err(invalid_header()),
        (None, Some(authority)) => put_header(request.headers_mut(), "host", authority, false)?,
        (None, None) => {
            return Err(SigV4Error::new(
                SigV4ErrorKind::MissingSignedHeader,
                "missing Host header",
            ));
        }
        _ => {}
    }
    let amz_date = format_amz_date_utc(now_secs);
    let date = amz_date
        .get(..8)
        .ok_or_else(|| SigV4Error::new(SigV4ErrorKind::InvalidDate, "invalid signing date"))?;
    let payload_hash = sha256_hex(request.body());
    let headers = request.headers_mut();
    headers.remove(AUTHORIZATION);
    headers.remove(amz::SECURITY_TOKEN);
    put_header(headers, amz::DATE, &amz_date, false)?;
    put_header(headers, amz::CONTENT_SHA256, &payload_hash, false)?;
    if let Some(token) = &credentials.session_token {
        put_header(headers, amz::SECURITY_TOKEN, token.expose_secret(), true)?;
    }

    // The content digest is already bound as the final canonical-request
    // field. AWS header signing permits omitting its header from SignedHeaders.
    // Do not sign hop-by-hop headers that HTTP transport may rewrite.
    let mut names: Vec<_> = request
        .headers()
        .keys()
        .map(http::HeaderName::as_str)
        .filter(|name| {
            !matches!(
                *name,
                amz::CONTENT_SHA256
                    | "connection"
                    | "transfer-encoding"
                    | "content-length"
                    | "expect"
                    | "user-agent"
                    | "te"
                    | "trailer"
                    | "upgrade"
                    | "proxy-authorization"
                    | "proxy-connection"
                    | "keep-alive"
            )
        })
        .collect();
    names.sort_unstable();
    let string_to_sign = build_string_to_sign(
        SigV4Request {
            method: request.method().as_str(),
            path: request.uri().path(),
            query: request.uri().query().unwrap_or_default(),
            headers: request.headers(),
            body: request.body(),
        },
        &names,
        &amz_date,
        date,
        region,
        service,
        &payload_hash,
    )?;
    let signing_key = derive_signing_key(
        credentials.secret_access_key.expose_secret(),
        date,
        region,
        service,
    );
    let signature = model::hex::encode(&hmac_sha256(&*signing_key, string_to_sign.as_bytes()));
    let authorization = format!(
        "{SIGV4_ALGORITHM} Credential={}/{date}/{region}/{service}/aws4_request, SignedHeaders={}, Signature={signature}",
        credentials.access_key_id,
        names.join(";")
    );
    put_header(request.headers_mut(), "authorization", &authorization, true)
}

fn invalid_header() -> SigV4Error {
    SigV4Error::new(SigV4ErrorKind::InvalidHeader, "invalid signing header")
}

fn put_header(
    headers: &mut HeaderMap,
    name: &'static str,
    value: &str,
    sensitive: bool,
) -> Result<(), SigV4Error> {
    let mut header = HeaderValue::from_str(value).map_err(|_| invalid_header())?;
    header.set_sensitive(sensitive);
    headers.insert(name, header);
    Ok(())
}

