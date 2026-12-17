//! Async/Sync `hyper` + `tokio-rustls` HTTP/1.1 mTLS client for `:7443` `gamja-controller`.

use crate::{
    bootstrap::parse_https_origin,
    http_client::{HttpClient, HttpClientConfig, HttpClientError, HttpRequest, TlsMode},
};
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use hyper::Method;
use std::{sync::Arc, time::Duration};

const CTRL_MAX_IDLE_PER_ORIGIN: usize = 4;

/// Bounded HTTP/1.1 response from `:7443` `gamja-controller`.
#[derive(Debug)]
pub(crate) struct HttpCtrlResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub leader_hint: Option<String>,
    pub body: Vec<u8>,
}

struct CtrlRequest<'a> {
    method: Method,
    origin: &'a str,
    path: &'a str,
    content_type: &'static str,
    body: Vec<u8>,
    max_reply_bytes: usize,
    timeout: Duration,
}

/// Thread-safe `:7443` HTTPS mTLS client backed by [`HttpClient`].
#[derive(Clone)]
pub(crate) struct HttpCtrlClient {
    http: HttpClient,
}

impl HttpCtrlClient {
    pub(crate) fn new(tls_config: Arc<rustls::ClientConfig>) -> Self {
        let cfg = HttpClientConfig {
            tls: TlsMode::Custom(tls_config),
            https_only: true,
            pool_max_idle_per_host: CTRL_MAX_IDLE_PER_ORIGIN,
            ..HttpClientConfig::default()
        };
        let http = match HttpClient::new(cfg) {
            Ok(client) => client,
            Err(_) => unreachable!("Custom TLS mode construction is infallible"),
        };
        Self { http }
    }

    pub(crate) fn post_json(
        &self,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        self.send_request(CtrlRequest {
            method: Method::POST,
            origin,
            path,
            content_type: "application/json",
            body,
            max_reply_bytes,
            timeout,
        })
    }

    pub(crate) fn post_binary(
        &self,
        origin: &str,
        path: &str,
        body: Vec<u8>,
        max_reply_bytes: usize,
        timeout: Duration,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        self.send_request(CtrlRequest {
            method: Method::POST,
            origin,
            path,
            content_type: if path == "/v1/ctrl/watch-delta" {
                contracts::controller::WATCH_BINARY_CONTENT_TYPE
            } else {
                contracts::controller::CTRL_BINARY_CONTENT_TYPE
            },
            body,
            max_reply_bytes,
            timeout,
        })
    }

    fn send_request(
        &self,
        params: CtrlRequest<'_>,
    ) -> std::result::Result<HttpCtrlResponse, HttpClientError> {
        let CtrlRequest {
            method,
            origin,
            path,
            content_type,
            body,
            max_reply_bytes,
            timeout,
        } = params;
        parse_https_origin(origin)
            .map_err(|_| HttpClientError::InvalidUrl("invalid controller HTTPS origin"))?;
        let url = format!("{}{}", origin.trim_end_matches('/'), path);
        let req = HttpRequest::new(method, url)
            .header_value(CONTENT_TYPE, http::HeaderValue::from_static(content_type))
            .body(Bytes::from(body))
            .timeout(timeout)
            .max_response_bytes(max_reply_bytes);

        let resp = self.http.send_blocking(req)?;

        let resp_content_type = resp
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.split(';').next().unwrap_or("").trim().to_owned())
            .filter(|s| !s.is_empty());

        let leader_hint = resp
            .headers
            .get(contracts::headers::LEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        Ok(HttpCtrlResponse {
            status: resp.status.as_u16(),
            content_type: resp_content_type,
            leader_hint,
            body: resp.body.to_vec(),
        })
    }
}

