//! Thin CLI HTTP/1.1 + mTLS + SSE client backed by `transport::http_client`.

use model::{Error, Result};
use serde::Serialize;
use std::{
    io::{BufRead, BufReader},
    path::Path,
    sync::OnceLock,
    time::Duration,
};
use transport::http_client::{
    Bytes, HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode, parse_http_url,
};

const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Map standard HTTP API status codes (`401`/`403` -> `Unauthorized`, optional `404` -> `NotFound`).
    pub fn check_status(
        &self,
        exact_200: bool,
        map_not_found: bool,
        on_err: impl FnOnce(u16) -> Error,
    ) -> Result<()> {
        match self.status {
            200 => Ok(()),
            201..=299 if !exact_200 => Ok(()),
            401 | 403 => Err(Error::Unauthorized),
            404 if map_not_found => Err(Error::NotFound),
            status => Err(on_err(status)),
        }
    }
}

fn cli_http_client() -> Result<&'static HttpClient> {
    static CLIENT: OnceLock<std::result::Result<HttpClient, String>> = OnceLock::new();
    let res = CLIENT.get_or_init(|| {
        HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            max_response_bytes: MAX_HTTP_BODY_BYTES,
            pool_max_idle_per_host: 0,
            ..HttpClientConfig::default()
        })
        .map_err(|e| e.to_string())
    });
    res.as_ref()
        .map_err(|msg| Error::Backend(std::io::Error::other(msg.clone()).into()))
}

pub fn origin_of(url: &str) -> Result<String> {
    Ok(parse_http_url(url)?.origin)
}

pub fn https_origin(url: &str, non_https_err: Error) -> Result<String> {
    let origin = origin_of(url)?;
    if !origin.starts_with("https://") {
        return Err(non_https_err);
    }
    Ok(origin)
}

pub fn http_request(
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse> {
    send_with_client(
        cli_http_client()?,
        method,
        url,
        extra_headers,
        body,
        timeout,
    )
}

pub fn http_post_json<T: Serialize>(
    url: &str,
    extra_headers: &[(&str, &str)],
    payload: &T,
    timeout: Duration,
) -> Result<HttpResponse> {
    let bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
    let mut headers = Vec::with_capacity(extra_headers.len() + 1);
    headers.push(("Content-Type", "application/json"));
    headers.extend_from_slice(extra_headers);
    http_request("POST", url, &headers, &bytes, timeout)
}

/// Send an HTTP/1.1 JSON `POST` over cluster mTLS (`https://`) using certificates from `tls_dir`.
pub fn mtls_http_post_json<T: Serialize>(
    url: &str,
    tls_dir: &Path,
    payload: &T,
    timeout: Duration,
) -> Result<HttpResponse> {
    https_origin(
        url,
        Error::InvalidArgument("mTLS endpoint URL must use https://".into()),
    )?;
    let (ca_pem, cert_pem, key_pem) = crate::read_tls_dir(tls_dir)?;
    let tls_cfg = pki::tls::client(&ca_pem, &cert_pem, &key_pem)?;
    let client = HttpClient::new(HttpClientConfig {
        tls: TlsMode::Custom(tls_cfg.http_config),
        https_only: true,
        request_timeout: timeout,
        max_response_bytes: MAX_HTTP_BODY_BYTES,
        pool_max_idle_per_host: 0,
        ..HttpClientConfig::default()
    })?;
    let bytes = serde_json::to_vec(payload).map_err(Error::backend)?;
    send_with_client(
        &client,
        "POST",
        url,
        &[("Content-Type", "application/json")],
        &bytes,
        timeout,
    )
}

fn send_with_client(
    client: &HttpClient,
    method: &str,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> Result<HttpResponse> {
    let method = Method::from_bytes(method.as_bytes())
        .map_err(|_| Error::InvalidArgument("invalid HTTP method".into()))?;
    let mut req = HttpRequest::new(method, url)
        .body(Bytes::copy_from_slice(body))
        .timeout(timeout)
        .max_response_bytes(MAX_HTTP_BODY_BYTES);
    for &(k, v) in extra_headers {
        req = req.header(k, v)?;
    }
    let resp = client.send_blocking(req)?;
    Ok(HttpResponse {
        status: resp.status.as_u16(),
        body: resp.body.to_vec(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
}

/// Stream Server-Sent Events (`text/event-stream`) from an HTTP/1.1 endpoint.
pub fn stream_sse<F>(
    url: &str,
    extra_headers: &[(&str, &str)],
    read_timeout: Duration,
    max_events: usize,
    mut on_event: F,
) -> Result<usize>
where
    F: FnMut(SseEvent) -> Result<bool>,
{
    let client = cli_http_client()?;
    let mut req = HttpRequest::get(url)
        .header("Accept", "text/event-stream")?
        .header("Cache-Control", "no-cache")?
        .timeout(read_timeout);
    for &(k, v) in extra_headers {
        req = req.header(k, v)?;
    }

    let stream = client.open_blocking_stream(req, read_timeout)?;
    let status = stream.status.as_u16();
    if status != 200 {
        return Err(Error::backend_message(format!(
            "SSE endpoint returned HTTP {status}"
        )));
    }

    let mut reader = BufReader::new(stream);
    let mut count = 0usize;
    let mut cur_id: Option<String> = None;
    let mut cur_event: Option<String> = None;
    let mut cur_data: Vec<String> = Vec::new();
    loop {
        if max_events > 0 && count >= max_events {
            break;
        }
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !cur_data.is_empty() {
                let evt = SseEvent {
                    id: cur_id.take(),
                    event: cur_event.take(),
                    data: cur_data.join("\n"),
                };
                cur_data.clear();
                count += 1;
                if !on_event(evt)? {
                    break;
                }
            }
            continue;
        }
        if trimmed.starts_with(':') {
            continue;
        }
        if let Some(v) = trimmed.strip_prefix("data:") {
            cur_data.push(v.strip_prefix(' ').unwrap_or(v).to_owned());
        } else if let Some(v) = trimmed.strip_prefix("event:") {
            cur_event = Some(v.strip_prefix(' ').unwrap_or(v).to_owned());
        } else if let Some(v) = trimmed.strip_prefix("id:") {
            cur_id = Some(v.strip_prefix(' ').unwrap_or(v).to_owned());
        }
    }
    if !cur_data.is_empty() && (max_events == 0 || count < max_events) {
        let evt = SseEvent {
            id: cur_id,
            event: cur_event,
            data: cur_data.join("\n"),
        };
        let _ = on_event(evt)?;
        count += 1;
    }
    Ok(count)
}
