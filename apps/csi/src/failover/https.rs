//! Thin HTTPS adapter over `transport::http_client` shared by Kubernetes and Redfish failover.

use bytes::Bytes;
use http::{Method, StatusCode, Uri};
use model::{Error, Result};
use pki::client_tls_ca;
use std::{path::Path, time::Duration};
use transport::http_client::{HttpClient, HttpClientConfig, HttpClientError, HttpRequest, TlsMode};
use zeroize::Zeroizing;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const DEFAULT_SEND_REPLY_BYTES: usize = 64 * 1024;

pub(super) struct Agent {
    http: HttpClient,
}

pub(super) struct Response {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

pub(super) fn agent(ca: &Path) -> Result<Agent> {
    let pem = model::fs::read_bounded(ca, contracts::validation::MAX_PEM_BYTES)?;
    let tls = client_tls_ca(&pem)?;
    let http = HttpClient::new(HttpClientConfig {
        tls: TlsMode::Custom(tls),
        https_only: true,
        connect_timeout: REQUEST_TIMEOUT,
        request_timeout: REQUEST_TIMEOUT,
        pool_max_idle_per_host: 0,
        max_header_bytes: MAX_HEADER_BYTES,
        max_response_bytes: DEFAULT_SEND_REPLY_BYTES,
        ..HttpClientConfig::default()
    })?;
    Ok(Agent { http })
}

impl Agent {
    pub(super) fn get(
        &self,
        uri: &Uri,
        headers: &[(&str, &str)],
        max_body: usize,
        failure: &'static str,
    ) -> Result<Response> {
        self.execute(Method::GET, uri, headers, None, Some(max_body), failure)
    }

    pub(super) fn send(
        &self,
        method: Method,
        uri: &Uri,
        headers: &[(&str, &str)],
        body: &[u8],
        failure: &'static str,
    ) -> Result<Response> {
        self.execute(method, uri, headers, Some(body), None, failure)
    }

    fn execute(
        &self,
        method: Method,
        uri: &Uri,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_body: Option<usize>,
        failure: &'static str,
    ) -> Result<Response> {
        if uri.scheme_str() != Some("https") {
            return Err(Error::InvalidArgument("failover URL must use HTTPS".into()));
        }
        let mut req = HttpRequest::new(method, uri.to_string())
            .timeout(REQUEST_TIMEOUT)
            .max_response_bytes(max_body.unwrap_or(DEFAULT_SEND_REPLY_BYTES));
        for &(name, value) in headers {
            req = req
                .header(name, value)
                .map_err(|_| Error::InvalidArgument("invalid failover HTTP request".into()))?;
        }
        if let Some(payload) = body {
            req = req.body(Bytes::copy_from_slice(payload));
        }

        let resp = self
            .http
            .send_blocking(req)
            .map_err(|err| client_error(failure, err))?;
        let out = if resp.status.is_success() && max_body.is_some() {
            resp.body.to_vec()
        } else {
            Vec::new()
        };
        Ok(Response {
            status: resp.status,
            body: out,
        })
    }
}

pub(super) fn push_query(out: &mut String, key: &str, value: &str) {
    if !out.ends_with('?') && !out.ends_with('&') {
        out.push('&');
    }
    push_component(out, key);
    out.push('=');
    push_component(out, value);
}

fn push_component(out: &mut String, value: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
}

pub(super) fn secret(path: &Path) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(model::fs::read_text(path, 16 * 1024)?);
    let len = text.trim_end_matches(['\r', '\n']).len();
    text.truncate(len);
    if text.is_empty() {
        return Err(Error::InvalidArgument("empty failover credential".into()));
    }
    Ok(text)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(response: &Response) -> Result<T> {
    if !response.status.is_success() {
        return Err(unavailable("failover authority returned an error status"));
    }
    serde_json::from_slice(&response.body)
        .map_err(|_| unavailable("invalid failover authority reply"))
}

pub(super) fn unavailable(reason: impl Into<model::Message>) -> Error {
    Error::resource_exhausted(reason)
}

/// Failover HTTP failure: the kind comes from the single
/// `From<HttpClientError>` authority, the text keeps the call-site label.
fn client_error(failure: &'static str, err: HttpClientError) -> Error {
    let err = Error::from(err);
    match err.kind() {
        // Kinds without detail text keep their canonical form.
        model::ErrorKind::Unauthorized | model::ErrorKind::NotFound => err,
        kind => {
            let detail = err.message().map_or_else(|| err.to_string(), str::to_owned);
            Error::from_kind(kind, format!("{failure}: {detail}"))
        }
    }
}
