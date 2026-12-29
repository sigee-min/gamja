//! Shared SigV4 HTTP request signing and credential-reflection checks for User Space gateways.

use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use contracts::headers::amz;
use transport::http_client::{HttpClientError, HttpRequest, HttpResponse, Method};

pub(crate) struct SigV4HttpRequest<'a> {
    pub method: Method,
    pub url: String,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub body: Vec<u8>,
    pub content_type: &'a str,
    pub credentials: SigV4Credentials<'a>,
    pub session_token: Option<&'a str>,
    pub amz_date: &'a str,
    pub extra_signed_headers: &'a [(&'a str, &'a str)],
}

/// Sign and assemble a SigV4-authenticated [`HttpRequest`].
pub(crate) fn build_signed_request(
    req: SigV4HttpRequest<'_>,
) -> Result<HttpRequest, HttpClientError> {
    let body_hash = sha256_hex(&req.body);
    let mut signed = Vec::with_capacity(4 + req.extra_signed_headers.len());
    signed.push(("host", req.host));
    signed.push((amz::DATE, req.amz_date));
    signed.push((amz::CONTENT_SHA256, body_hash.as_str()));
    if let Some(token) = req.session_token {
        signed.push((amz::SECURITY_TOKEN, token));
    }
    signed.extend_from_slice(req.extra_signed_headers);

    let authorization = sign_v4(
        req.credentials,
        req.method.as_str(),
        req.path,
        req.query,
        &signed,
        req.amz_date,
        &body_hash,
    );

    let mut out = HttpRequest::new(req.method, req.url).body(req.body);
    for (k, v) in signed {
        out = out.header(k, v)?;
    }
    out.header("content-type", req.content_type)?
        .header("authorization", &authorization)
}

/// Return `true` if any non-empty caller secret is reflected in response headers or UTF-8 body.
pub(crate) fn response_leaks_secrets(response: &HttpResponse, secrets: &[Option<&str>]) -> bool {
    secrets.iter().flatten().any(|secret| {
        !secret.is_empty()
            && (response
                .headers
                .values()
                .any(|v| v.to_str().is_ok_and(|s| s.contains(secret)))
                || std::str::from_utf8(&response.body).is_ok_and(|b| b.contains(secret)))
    })
}
