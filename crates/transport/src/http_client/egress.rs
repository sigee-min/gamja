#![forbid(unsafe_code)]
//! Fail-closed HTTPS-only outbound egress client SSOT for untrusted workloads (e.g. Function `fetch`).
//!
//! Built directly on [`HttpClient`] + [`SsrfSafeResolver`] with:
//! - Hard WebPKI TLS (`TlsMode::WebPki`), `https_only: true`, zero idle connection pooling
//! - Pre-flight [`contracts::ssrf::validate_external_url`] + strict allowed-port check (default `443`)
//! - Caller `Host`, hop-by-hop, and `Proxy-*` header stripping
//! - Explicit per-hop SSRF-validated redirect loop (`Follow | Manual | Error`, `max_redirects <= 5`)
//! - Cross-origin credential stripping (`Authorization`, `Cookie`, `Proxy-Authorization`)
//! - Invocation-deadline timeout capping and bounded response collection

use super::{
    HttpClient, HttpClientConfig, HttpClientError, HttpRequest, HttpResponse, ParsedUrl,
    SsrfSafeResolver, TlsMode, config::DEFAULT_MAX_RESPONSE_BYTES, parse_http_url,
};
use bytes::Bytes;
use contracts::ssrf::validate_external_url;
use http::{
    HeaderMap, HeaderName, Method, StatusCode,
    header::{
        AUTHORIZATION, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, LOCATION,
        PROXY_AUTHORIZATION, TE, TRANSFER_ENCODING, UPGRADE,
    },
};
use model::{Error, Result};
use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

/// Hard upper bound on redirect hops allowed by [`SafeEgressClient`].
pub const MAX_EGRESS_REDIRECTS: usize = 5;

/// Redirect handling mode for [`SafeEgressClient`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RedirectMode {
    /// Follow `301`/`302`/`303`/`307`/`308` redirects up to `max_redirects`, re-validating every hop.
    #[default]
    Follow,
    /// Return redirect responses directly to the caller without following `Location`.
    Manual,
    /// Fail closed with [`HttpClientError::InvalidRequest`] on any redirect status.
    Error,
}

/// Fail-closed policy governing [`SafeEgressClient`] outbound HTTPS requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressPolicy {
    /// Allowed destination TCP ports (defaults to `[443]`; fail-closed if empty or contains `0`).
    pub allowed_ports: Vec<u16>,
    /// Redirect handling mode (defaults to [`RedirectMode::Follow`]).
    pub redirect_mode: RedirectMode,
    /// Maximum redirect hops when `redirect_mode == RedirectMode::Follow` (must be `<= 5`).
    pub max_redirects: usize,
    /// Connect + TLS handshake timeout per hop.
    pub connect_timeout: Duration,
    /// Maximum total request timeout (further capped by caller remaining deadline).
    pub request_timeout: Duration,
    /// Maximum buffered response body bytes.
    pub max_response_bytes: usize,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allowed_ports: vec![443],
            redirect_mode: RedirectMode::Follow,
            max_redirects: MAX_EGRESS_REDIRECTS,
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(30),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

impl EgressPolicy {
    fn validate(&self) -> Result<()> {
        if self.allowed_ports.is_empty() || self.allowed_ports.contains(&0) {
            return Err(Error::InvalidArgument(
                "egress policy allowed_ports must be non-empty and nonzero".into(),
            ));
        }
        if self.max_redirects > MAX_EGRESS_REDIRECTS {
            return Err(Error::InvalidArgument(
                "egress policy max_redirects exceeds maximum of 5".into(),
            ));
        }
        if self.connect_timeout.is_zero() || self.request_timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "egress policy timeouts must be nonzero".into(),
            ));
        }
        if self.max_response_bytes == 0 {
            return Err(Error::InvalidArgument(
                "egress policy max_response_bytes must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// Fail-closed HTTPS-only outbound HTTP client enforcing SSRF, port, header, and redirect invariants.
#[derive(Clone)]
pub struct SafeEgressClient {
    inner: HttpClient,
    policy: EgressPolicy,
}

impl SafeEgressClient {
    /// Construct a [`SafeEgressClient`] with hard WebPKI TLS, `https_only: true`,
    /// connect-time DNS pinning via [`SsrfSafeResolver::new(false)`], and zero socket pooling.
    pub fn new(policy: EgressPolicy) -> Result<Self> {
        policy.validate()?;
        let inner = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: true,
            connect_timeout: policy.connect_timeout,
            request_timeout: policy.request_timeout,
            pool_idle_timeout: Duration::ZERO,
            pool_max_idle_per_host: 0,
            pool_max_targets: 0,
            max_response_bytes: policy.max_response_bytes,
            resolver: Some(Arc::new(SsrfSafeResolver::new(false))),
            ..HttpClientConfig::default()
        })?;
        Ok(Self { inner, policy })
    }

    /// Return the active [`EgressPolicy`].
    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Execute `req` asynchronously under all egress invariants, capping total elapsed time
    /// by `remaining_deadline` (e.g. remaining Function invocation budget) when provided.
    pub async fn send(
        &self,
        req: HttpRequest,
        remaining_deadline: Option<Duration>,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        self.send_with(req, remaining_deadline, |hop_req| self.inner.send(hop_req))
            .await
    }

    /// Execute `req` synchronously on the shared transport Tokio runtime.
    pub fn send_blocking(
        &self,
        req: HttpRequest,
        remaining_deadline: Option<Duration>,
    ) -> std::result::Result<HttpResponse, HttpClientError> {
        let client = self.clone();
        match crate::rpc::block_on_rpc(
            async move { Ok(client.send(req, remaining_deadline).await) },
        ) {
            Ok(res) => res,
            Err(err) => Err(HttpClientError::Connect(err.to_string())),
        }
    }

    async fn send_with<F, Fut>(
        &self,
        req: HttpRequest,
        remaining_deadline: Option<Duration>,
        mut execute_hop: F,
    ) -> std::result::Result<HttpResponse, HttpClientError>
    where
        F: FnMut(HttpRequest) -> Fut,
        Fut: Future<Output = std::result::Result<HttpResponse, HttpClientError>>,
    {
        let total_timeout =
            effective_timeout(self.policy.request_timeout, req.timeout, remaining_deadline)?;
        let max_bytes = req
            .max_response_bytes
            .map_or(self.policy.max_response_bytes, |m| {
                m.min(self.policy.max_response_bytes)
            });

        let mut current_url = req.url;
        let mut current_parsed = self.validate_egress_url(&current_url)?;
        let mut method = req.method;
        let mut headers = req.headers;
        sanitize_egress_headers(&mut headers);
        let mut body = req.body;
        let started = Instant::now();
        let mut redirects = 0usize;

        loop {
            let hop_timeout = total_timeout
                .checked_sub(started.elapsed())
                .filter(|d| !d.is_zero())
                .ok_or(HttpClientError::Timeout)?;

            let hop_req = HttpRequest {
                method: method.clone(),
                url: current_url.clone(),
                headers: headers.clone(),
                body: body.clone(),
                timeout: Some(hop_timeout),
                max_response_bytes: Some(max_bytes),
            };
            let resp = execute_hop(hop_req).await?;

            if !is_redirect_status(resp.status) {
                return Ok(resp);
            }

            match self.policy.redirect_mode {
                RedirectMode::Manual => return Ok(resp),
                RedirectMode::Error => {
                    return Err(HttpClientError::InvalidRequest(
                        "HTTP redirect disallowed by egress policy".into(),
                    ));
                }
                RedirectMode::Follow => {}
            }

            if redirects >= self.policy.max_redirects {
                return Err(HttpClientError::InvalidRequest(
                    "maximum HTTP redirect count exceeded".into(),
                ));
            }

            let location = extract_valid_location(&resp.headers)?;
            let next_url = resolve_redirect_url(&current_parsed, location)?;
            let next_parsed = self.validate_egress_url(&next_url)?;

            if should_rewrite_to_get(resp.status, &method) {
                method = Method::GET;
                body = Bytes::new();
                headers.remove(CONTENT_LENGTH);
                headers.remove(CONTENT_TYPE);
                headers.remove(TRANSFER_ENCODING);
            }
            if !same_origin(&current_parsed, &next_parsed) {
                headers.remove(AUTHORIZATION);
                headers.remove(COOKIE);
                headers.remove(PROXY_AUTHORIZATION);
            }

            current_url = next_url;
            current_parsed = next_parsed;
            redirects += 1;
        }
    }

    fn validate_egress_url(
        &self,
        raw_url: &str,
    ) -> std::result::Result<ParsedUrl, HttpClientError> {
        validate_external_url(raw_url, false)
            .map_err(|e| HttpClientError::InvalidRequest(e.to_string()))?;
        let parsed = parse_http_url(raw_url)?;
        if !parsed.is_https {
            return Err(HttpClientError::InvalidUrl(
                "egress requires https:// scheme",
            ));
        }
        if !self.policy.allowed_ports.contains(&parsed.port) {
            return Err(HttpClientError::InvalidUrl(
                "egress destination port is not allowed",
            ));
        }
        Ok(parsed)
    }
}

fn effective_timeout(
    policy_max: Duration,
    req_timeout: Option<Duration>,
    remaining_deadline: Option<Duration>,
) -> std::result::Result<Duration, HttpClientError> {
    let mut timeout = req_timeout.map_or(policy_max, |t| t.min(policy_max));
    if let Some(rem) = remaining_deadline {
        timeout = timeout.min(rem);
    }
    if timeout.is_zero() {
        return Err(HttpClientError::Timeout);
    }
    Ok(timeout)
}

fn sanitize_egress_headers(headers: &mut HeaderMap) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(CONNECTION) {
        if let Ok(text) = val.to_str() {
            for token in text.split(',') {
                let trimmed = token.trim();
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    nominated.push(name);
                }
            }
        }
    }
    let proxy_names: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("proxy-"))
        .cloned()
        .collect();

    headers.remove(HOST);
    headers.remove(CONNECTION);
    headers.remove("keep-alive");
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
    headers.remove(TE);
    for name in nominated {
        headers.remove(name);
    }
    for name in proxy_names {
        headers.remove(name);
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn should_rewrite_to_get(status: StatusCode, method: &Method) -> bool {
    match status {
        StatusCode::SEE_OTHER => !matches!(*method, Method::GET | Method::HEAD),
        StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => *method == Method::POST,
        _ => false,
    }
}

fn same_origin(a: &ParsedUrl, b: &ParsedUrl) -> bool {
    a.is_https == b.is_https && a.port == b.port && a.host.eq_ignore_ascii_case(&b.host)
}

fn extract_valid_location(headers: &HeaderMap) -> std::result::Result<&str, HttpClientError> {
    let raw = headers.get(LOCATION).ok_or_else(|| {
        HttpClientError::InvalidRequest("redirect response missing Location header".into())
    })?;
    let text = raw.to_str().map_err(|_| {
        HttpClientError::InvalidRequest("redirect Location header must be valid ASCII".into())
    })?;
    if text.is_empty() || !text.is_ascii() || text.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err(HttpClientError::InvalidRequest(
            "redirect Location header contains empty, whitespace, or control bytes".into(),
        ));
    }
    Ok(text)
}

fn has_explicit_scheme(location: &str) -> bool {
    let Some(colon) = location.find(':') else {
        return false;
    };
    let prefix = &location[..colon];
    if prefix.is_empty() || prefix.contains(['/', '?', '#']) {
        return false;
    }
    let bytes = prefix.as_bytes();
    bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn resolve_redirect_url(
    current: &ParsedUrl,
    raw_location: &str,
) -> std::result::Result<String, HttpClientError> {
    let location = raw_location.split('#').next().unwrap_or("");
    if location.is_empty() {
        return Err(HttpClientError::InvalidRequest(
            "redirect Location header resolved to empty URL".into(),
        ));
    }
    if has_explicit_scheme(location) {
        return Ok(location.to_owned());
    }
    if location.starts_with("//") {
        return Ok(format!("https:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{}{location}", current.origin));
    }
    let current_path = current.path_and_query.split('?').next().unwrap_or("/");
    if location.starts_with('?') {
        return Ok(format!("{}{current_path}{location}", current.origin));
    }
    let base_dir = match current_path.rfind('/') {
        Some(idx) => &current_path[..=idx],
        None => "/",
    };
    let (rel_path, rel_query) = match location.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (location, None),
    };
    let normalized = normalize_dot_segments(&format!("{base_dir}{rel_path}"));
    match rel_query {
        Some(q) => Ok(format!("{}{normalized}?{q}", current.origin)),
        None => Ok(format!("{}{normalized}", current.origin)),
    }
}

fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len() + 1);
    for seg in stack {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use std::{
        collections::VecDeque,
        net::SocketAddr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    fn resp(status: StatusCode, location: Option<&str>, body: &'static str) -> HttpResponse {
        let mut headers = HeaderMap::new();
        if let Some(loc) = location {
            headers.insert(LOCATION, HeaderValue::from_str(loc).unwrap());
        }
        HttpResponse {
            status,
            headers,
            body: Bytes::from_static(body.as_bytes()),
        }
    }

    #[tokio::test]
    async fn rejects_plaintext_non_443_and_ssrf_urls() {
        let client = SafeEgressClient::new(EgressPolicy::default()).unwrap();
        for bad in [
            "http://example.com/path",
            "https://example.com:8443/path",
            "https://example.com:80/path",
            "https://127.0.0.1/secret",
            "https://[::1]/secret",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/internal",
            "https://100.64.0.1/cgnat",
            "https://192.0.0.1/ietf",
            "https://192.88.99.1/6to4",
            "https://[fd00::1]/ula",
            "https://[100::1]/discard",
            "https://[2001::1]/teredo",
            "https://[2001:2::1]/bench",
            "https://svc.cluster.local/api",
            "https://metadata.google.internal/",
            "https://singlelabel/api",
            "https://0x7f000001/api",
            "https://2130706433/api",
            "https://127.1/api",
        ] {
            let err = client
                .send(HttpRequest::get(bad), Some(Duration::from_secs(5)))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    HttpClientError::InvalidRequest(_) | HttpClientError::InvalidUrl(_)
                ),
                "expected local rejection for {bad}, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_mixed_public_and_private_ips() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            loop {
                let _ = streaming::net::accept_resilient(&listener).await;
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });

        let rebind_resolver = SsrfSafeResolver::with_static_addrs(
            false,
            vec![
                SocketAddr::new("93.184.216.34".parse().unwrap(), 443),
                local_addr,
            ],
        );
        let inner = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: true,
            pool_max_idle_per_host: 0,
            resolver: Some(Arc::new(rebind_resolver)),
            ..HttpClientConfig::default()
        })
        .unwrap();
        let client = SafeEgressClient {
            inner,
            policy: EgressPolicy::default(),
        };

        let err = client
            .send(
                HttpRequest::get("https://rebind.example.com/secret"),
                Some(Duration::from_secs(5)),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, HttpClientError::Connect(_)), "{err:?}");
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        srv.abort();
    }

    #[tokio::test]
    async fn redirects_enforce_ssrf_https_cross_origin_stripping_and_method_rewrite() {
        let client = SafeEgressClient::new(EgressPolicy::default()).unwrap();

        // 1. HTTPS -> HTTP downgrade rejected
        let err = client
            .send_with(
                HttpRequest::get("https://origin.example.com/start"),
                Some(Duration::from_secs(5)),
                |_| async {
                    Ok(resp(
                        StatusCode::FOUND,
                        Some("http://origin.example.com/next"),
                        "",
                    ))
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            HttpClientError::InvalidRequest(_) | HttpClientError::InvalidUrl(_)
        ));

        // 2. Redirect to IMDS, private IP, and cluster.local rejected
        for evil_loc in [
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://svc.cluster.local/secret",
            "https://origin.example.com:8443/other-port",
        ] {
            let err = client
                .send_with(
                    HttpRequest::get("https://origin.example.com/start"),
                    Some(Duration::from_secs(5)),
                    |_| async move { Ok(resp(StatusCode::FOUND, Some(evil_loc), "")) },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    HttpClientError::InvalidRequest(_) | HttpClientError::InvalidUrl(_)
                ),
                "expected redirect SSRF rejection for {evil_loc}, got {err:?}"
            );
        }

        // 3. Same-origin relative redirect preserves Authorization/Cookie;
        //    cross-origin redirect strips them; 302 on POST rewrites to GET and drops body.
        let mut replies = VecDeque::from([
            resp(StatusCode::FOUND, Some("../v2/next?x=1"), ""),
            resp(
                StatusCode::TEMPORARY_REDIRECT,
                Some("https://other.example.com/final"),
                "",
            ),
            resp(StatusCode::OK, None, "done"),
        ]);
        let mut hops: Vec<HttpRequest> = Vec::new();
        let req = HttpRequest::post("https://origin.example.com/v1/submit")
            .header("Authorization", "Bearer top-secret")
            .unwrap()
            .header("Cookie", "sid=abc")
            .unwrap()
            .header("Content-Type", "application/json")
            .unwrap()
            .body(r#"{"a":1}"#);

        let out = client
            .send_with(req, Some(Duration::from_secs(5)), |hop| {
                hops.push(hop);
                let next = replies.pop_front().unwrap();
                async move { Ok(next) }
            })
            .await
            .unwrap();
        assert_eq!(out.status, StatusCode::OK);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].method, Method::POST);
        assert_eq!(hops[1].url, "https://origin.example.com/v2/next?x=1");
        assert_eq!(hops[1].method, Method::GET);
        assert!(hops[1].body.is_empty());
        assert!(!hops[1].headers.contains_key(CONTENT_TYPE));
        assert!(hops[1].headers.contains_key(AUTHORIZATION));
        assert!(hops[1].headers.contains_key(COOKIE));
        assert_eq!(hops[2].url, "https://other.example.com/final");
        assert!(!hops[2].headers.contains_key(AUTHORIZATION));
        assert!(!hops[2].headers.contains_key(COOKIE));
    }

}
