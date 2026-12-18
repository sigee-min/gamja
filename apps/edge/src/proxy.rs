#![forbid(unsafe_code)]
//! Pingora `ProxyHttp` implementation for `gamja-edge`.
//!
//! Enforces role-partitioned routing, control-plane CIDR allowlist & bounded rate limiting,
//! `X-Forwarded-*` spoofing sanitization, verbatim `Host`/`:authority` preservation,
//! HTTP/2 cluster mTLS upstreams from the shared `ClusterTlsSlot` (`group_key` rotation),
//! per-route body limits/timeouts, and Console SSE zero-buffering.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use contracts::{RequestId, headers};
use pingora_core::Error as PingoraError;
use pingora_core::ErrorSource;
use pingora_core::ErrorType;
use pingora_core::Result as PingoraResult;
use pingora_core::upstreams::peer::{ALPN, HttpPeer};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, ProxyHttp, Session};

use crate::config::{
    DownstreamTlsMode, EdgeConfig, RouteLimits, UpstreamEndpoints, parse_host_port,
};
use crate::probes::EdgeMetrics;
use crate::router::{
    EdgeRole, RequestMeta, RouteTarget, RouterConfig, UpstreamService, is_sse_request, route,
};
use crate::security::{
    CidrSet, IpRateLimiter, compute_forwarded_headers, resolve_effective_client_ip,
};
use crate::upstream_tls::UpstreamTls;
use gateway_kit::http::ClusterTlsSlot;

/// Maximum byte length preserved when moving an inbound client `x-gamja-request-id`
/// to `x-gamja-client-request-id`.
pub const MAX_CLIENT_REQUEST_ID_BYTES: usize = 128;

/// Sanitize an inbound client `x-gamja-request-id` value for forwarding as
/// `x-gamja-client-request-id`: non-empty, at most 128 printable ASCII bytes (`0x20..=0x7E`),
/// otherwise dropped.
pub fn sanitize_client_request_id(raw: Option<&[u8]>) -> Option<String> {
    let bytes = raw?;
    if bytes.is_empty() || bytes.len() > MAX_CLIENT_REQUEST_ID_BYTES {
        return None;
    }
    if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

/// Per-request context carried across Pingora proxy filter phases.
#[derive(Debug, Default)]
pub struct EdgeCtx {
    pub request_id: Option<RequestId>,
    pub client_request_id: Option<String>,
    pub service: Option<UpstreamService>,
    pub peer_ip: Option<IpAddr>,
    pub original_host: Option<String>,
    pub is_sse: bool,
    pub max_body_bytes: u64,
    pub body_bytes_seen: u64,
}

/// Core Pingora HTTP proxy implementing Gamja's unified edge contract.
pub struct EdgeProxy {
    role: EdgeRole,
    downstream_tls: bool,
    upstream_tls: bool,
    router: RouterConfig,
    upstreams: UpstreamEndpoints,
    limits: RouteLimits,
    control_allowed_cidrs: CidrSet,
    id_vault_admin_cidrs: CidrSet,
    trusted_outer_cidrs: CidrSet,
    control_rate_limiter: IpRateLimiter,
    upstream_identity: Option<UpstreamTls>,
    metrics: Arc<EdgeMetrics>,
}

impl EdgeProxy {
    pub fn new(
        cfg: &EdgeConfig,
        upstream_tls_slot: Option<ClusterTlsSlot>,
        metrics: Arc<EdgeMetrics>,
    ) -> Self {
        Self {
            role: cfg.role,
            downstream_tls: matches!(cfg.downstream_tls, DownstreamTlsMode::Tls { .. }),
            upstream_tls: cfg.upstream_tls,
            router: cfg.router.clone(),
            upstreams: cfg.upstreams.clone(),
            limits: cfg.limits,
            control_allowed_cidrs: CidrSet::new(cfg.control_allowed_cidrs.clone()),
            id_vault_admin_cidrs: CidrSet::new(cfg.id_vault_admin_cidrs.clone()),
            trusted_outer_cidrs: CidrSet::new(cfg.trusted_outer_cidrs.clone()),
            control_rate_limiter: IpRateLimiter::new(cfg.rate_limit_config()),
            upstream_identity: upstream_tls_slot.map(UpstreamTls::new),
            metrics,
        }
    }

    fn forwarded_headers(
        &self,
        upstream_request: &RequestHeader,
        ctx: &EdgeCtx,
    ) -> crate::security::SanitizedForwardHeaders {
        compute_forwarded_headers(
            ctx.peer_ip,
            &self.trusted_outer_cidrs,
            self.downstream_tls,
            ctx.original_host.as_deref(),
            header_str(upstream_request, "x-forwarded-for"),
            header_str(upstream_request, "x-forwarded-proto"),
            header_str(upstream_request, "x-forwarded-host"),
        )
    }

    fn record_http_result(&self, error: Option<&PingoraError>) {
        if error.is_some_and(|e| e.esource() == &ErrorSource::Upstream) {
            self.metrics.inc_upstream_errors();
        }
    }

    /// Resolve an upstream endpoint asynchronously within `connect_timeout`, enforcing
    /// endpoint syntax and loopback-only plaintext policy without blocking or panicking.
    async fn resolve_upstream_addr(&self, addr: &str) -> PingoraResult<SocketAddr> {
        let budget = Duration::from_secs(self.limits.connect_timeout_secs);
        self.resolve_upstream_addr_with(addr, budget, || tokio::net::lookup_host(addr))
            .await
    }

    async fn resolve_upstream_addr_with<F, Fut, I>(
        &self,
        addr: &str,
        budget: Duration,
        lookup_fn: F,
    ) -> PingoraResult<SocketAddr>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = std::io::Result<I>>,
        I: Iterator<Item = SocketAddr>,
    {
        if let Err(err) = parse_host_port(addr) {
            return Err(PingoraError::explain(
                ErrorType::HTTPStatus(502),
                format!("invalid upstream endpoint `{addr}`: {err}"),
            )
            .into_up());
        }

        let resolved = if let Ok(sock) = addr.parse::<SocketAddr>() {
            sock
        } else {
            let lookup = tokio::time::timeout(budget, lookup_fn()).await;
            let mut addrs = match lookup {
                Ok(Ok(iter)) => iter,
                Ok(Err(err)) => {
                    return Err(PingoraError::explain(
                        ErrorType::HTTPStatus(502),
                        format!("upstream DNS resolution failed for `{addr}`: {err}"),
                    )
                    .into_up());
                }
                Err(_) => {
                    return Err(PingoraError::explain(
                        ErrorType::ConnectTimedout,
                        format!("upstream DNS resolution timed out for `{addr}`"),
                    )
                    .into_up());
                }
            };
            let Some(first) = addrs.next() else {
                return Err(PingoraError::explain(
                    ErrorType::HTTPStatus(502),
                    format!("upstream DNS returned no addresses for `{addr}`"),
                )
                .into_up());
            };
            first
        };

        if !self.upstream_tls && !resolved.ip().is_loopback() {
            return Err(PingoraError::explain(
                ErrorType::HTTPStatus(502),
                format!(
                    "plaintext upstream `{addr}` resolved to non-loopback address `{}`",
                    resolved.ip()
                ),
            )
            .into_up());
        }
        Ok(resolved)
    }

    /// Build the upstream [`HttpPeer`] for a resolved service and SSE flag.
    pub async fn build_upstream_peer(
        &self,
        service: UpstreamService,
        is_sse: bool,
    ) -> PingoraResult<Box<HttpPeer>> {
        let target = self.upstreams.resolve(service).ok_or_else(|| {
            PingoraError::explain(
                ErrorType::HTTPStatus(503),
                format!("upstream `{}` is not configured", service.as_str()),
            )
        })?;
        let resolved_addr = self.resolve_upstream_addr(&target.addr).await?;

        let mut peer = if self.upstream_tls {
            let identity = self.upstream_identity.as_ref().ok_or_else(|| {
                PingoraError::explain(
                    ErrorType::InternalError,
                    "upstream_tls=true requires an installed ClusterTlsSlot",
                )
            })?;
            let mut mtls_peer = identity.peer(resolved_addr, &target.sni).map_err(|e| {
                PingoraError::explain(
                    ErrorType::InternalError,
                    format!("upstream cluster mTLS identity: {e}"),
                )
            })?;
            mtls_peer.options.h2_ping_interval =
                Some(Duration::from_secs(self.limits.h2_ping_interval_secs));
            mtls_peer.options.max_h2_streams = self.limits.max_h2_streams;
            mtls_peer
        } else {
            let mut plain_peer = HttpPeer::new(resolved_addr, false, String::new());
            plain_peer.options.alpn = ALPN::H1;
            plain_peer
        };

        peer.options.connection_timeout =
            Some(Duration::from_secs(self.limits.connect_timeout_secs));
        peer.options.total_connection_timeout =
            Some(Duration::from_secs(self.limits.total_connect_timeout_secs));
        peer.options.read_timeout = self.limits.read_timeout_for(service, is_sse);
        peer.options.write_timeout = Some(self.limits.write_timeout_for(service));
        Ok(Box::new(peer))
    }
}

#[async_trait]
impl ProxyHttp for EdgeProxy {
    type CTX = EdgeCtx;

    fn new_ctx(&self) -> Self::CTX {
        EdgeCtx::default()
    }

    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<bool> {
        self.metrics.inc_requests();
        let request_id = RequestId::try_new().map_err(|err| {
            model::log::error("edge", "request ID entropy unavailable", &[]);
            PingoraError::explain(ErrorType::HTTPStatus(503), err.to_string())
        })?;
        ctx.request_id = Some(request_id);
        ctx.client_request_id = sanitize_client_request_id(
            session
                .req_header()
                .headers
                .get(headers::REQUEST_ID)
                .map(http::HeaderValue::as_bytes),
        );
        ctx.peer_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map(std::net::SocketAddr::ip);

        // Control-plane IP allowlist (403 fail-closed) and bounded per-IP rate limiter (429).
        // Derive the effective end-client IP from the trusted proxy chain while keeping
        // `ctx.peer_ip` as the direct TCP peer for `X-Forwarded-*` trust sanitization.
        let mut control_client = None;
        if self.role == EdgeRole::Control {
            let incoming_xff = header_str(session.req_header(), "x-forwarded-for");
            let effective_ip =
                resolve_effective_client_ip(ctx.peer_ip, &self.trusted_outer_cidrs, incoming_xff);
            control_client = effective_ip;
            if !self
                .control_allowed_cidrs
                .allows_control_client(effective_ip)
            {
                self.metrics.inc_denied();
                write_simple_response(session, 403, "forbidden\n", None, ctx.request_id).await?;
                return Ok(true);
            }
            if let Some(ip) = effective_ip.or(ctx.peer_ip)
                && !self.control_rate_limiter.check(ip)
            {
                self.metrics.inc_rate_limited();
                write_simple_response(session, 429, "too many requests\n", None, ctx.request_id)
                    .await?;
                return Ok(true);
            }
        }

        let req = session.req_header();
        let meta = request_meta(req);
        ctx.original_host = meta.host.map(str::to_string);

        match route(self.role, &self.router, &meta) {
            RouteTarget::Deny { status, reason } => {
                self.metrics.inc_denied();
                model::log::debug(
                    "gamja-edge",
                    "request denied by edge router",
                    &[
                        model::log::Field::str("role", self.role.as_str()),
                        model::log::Field::u64("status", u64::from(status)),
                        model::log::Field::str("reason", reason),
                        model::log::Field::str("method", meta.method),
                        model::log::Field::str("path", meta.path),
                    ],
                );
                write_simple_response(session, status, reason, None, ctx.request_id).await?;
                Ok(true)
            }
            RouteTarget::Redirect { status, location } => {
                write_simple_response(session, status, "", Some(location), ctx.request_id).await?;
                Ok(true)
            }
            RouteTarget::Proxy(service)
                if !admits_control_service(
                    self.role,
                    service,
                    &self.id_vault_admin_cidrs,
                    control_client,
                ) =>
            {
                self.metrics.inc_denied();
                write_simple_response(session, 403, "forbidden\n", None, ctx.request_id).await?;
                Ok(true)
            }
            RouteTarget::Proxy(service) => {
                let max_body = self.limits.max_body_bytes_for(service);
                if let Some(cl) =
                    header_str(req, "content-length").and_then(|v| v.parse::<u64>().ok())
                    && cl > max_body
                {
                    write_simple_response(
                        session,
                        413,
                        "payload too large\n",
                        None,
                        ctx.request_id,
                    )
                    .await?;
                    return Ok(true);
                }
                ctx.service = Some(service);
                ctx.is_sse = is_sse_request(service, meta.method, meta.path);
                ctx.max_body_bytes = max_body;
                Ok(false)
            }
        }
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        if let Some(chunk) = body.as_ref() {
            ctx.body_bytes_seen = ctx.body_bytes_seen.saturating_add(chunk.len() as u64);
            if ctx.max_body_bytes > 0 && ctx.body_bytes_seen > ctx.max_body_bytes {
                return Err(PingoraError::explain(
                    ErrorType::HTTPStatus(413),
                    "request body exceeds configured route limit",
                ));
            }
        }
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Box<HttpPeer>> {
        let service = ctx.service.ok_or_else(|| {
            PingoraError::explain(ErrorType::InternalError, "missing routed service in ctx")
        })?;
        self.build_upstream_peer(service, ctx.is_sse).await
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let sanitized = self.forwarded_headers(upstream_request, ctx);
        if sanitized.strip_forwarded {
            upstream_request.remove_header("forwarded");
        }
        if !sanitized.x_forwarded_for.is_empty() {
            upstream_request.insert_header("x-forwarded-for", sanitized.x_forwarded_for)?;
        } else {
            upstream_request.remove_header("x-forwarded-for");
        }
        upstream_request.insert_header("x-forwarded-proto", sanitized.x_forwarded_proto)?;
        if let Some(xfh) = sanitized.x_forwarded_host {
            upstream_request.insert_header("x-forwarded-host", xfh)?;
        } else {
            upstream_request.remove_header("x-forwarded-host");
        }

        // Preserve canonical client Host / :authority verbatim (critical for SigV4).
        if let Some(ref host) = ctx.original_host {
            upstream_request.insert_header("host", host.as_str())?;
        }

        // Request-ID SSOT (#1489): overwrite x-gamja-request-id with edge's minted ULID and
        // forward any sanitized inbound client value under x-gamja-client-request-id.
        upstream_request.remove_header(headers::CLIENT_REQUEST_ID);
        if let Some(ref client_id) = ctx.client_request_id {
            upstream_request.insert_header(headers::CLIENT_REQUEST_ID, client_id.as_str())?;
        }
        upstream_request.remove_header(headers::REQUEST_ID);
        let request_id = ctx.request_id.ok_or_else(|| {
            PingoraError::explain(ErrorType::InternalError, "missing admitted request ID")
        })?;
        upstream_request.insert_header(headers::REQUEST_ID, request_id.to_string())?;
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        let request_id = ctx.request_id.ok_or_else(|| {
            PingoraError::explain(ErrorType::InternalError, "missing admitted request ID")
        })?;
        upstream_response.insert_header(headers::REQUEST_ID, request_id.to_string())?;
        let is_event_stream = upstream_response
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));

        if ctx.is_sse || is_event_stream {
            ctx.is_sse = true;
            // Ensure intermediaries and browsers never buffer SSE frames.
            upstream_response.insert_header("x-accel-buffering", "no")?;
            if upstream_response.headers.get("cache-control").is_none() {
                upstream_response.insert_header("cache-control", "no-cache")?;
            }
        }
        Ok(())
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        _digest: Option<&pingora_core::protocols::Digest>,
        _ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        if !reused && peer.client_cert_key.is_some() {
            self.metrics.inc_upstream_mtls_handshakes();
        }
        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        e: &PingoraError,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = status_for_proxy_error(e);
        model::log::warn(
            "gamja-edge",
            "proxy request failed",
            &[
                model::log::Field::str("role", self.role.as_str()),
                model::log::Field::u64("status", u64::from(code)),
                model::log::Field::debug("error_type", e.etype()),
                model::log::Field::debug("error_source", e.esource()),
                model::log::Field::str(
                    "service",
                    ctx.service.map_or("none", UpstreamService::as_str),
                ),
            ],
        );
        if code > 0 {
            let _ = write_simple_response(session, code, "", None, ctx.request_id).await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn logging(
        &self,
        _session: &mut Session,
        e: Option<&PingoraError>,
        _ctx: &mut Self::CTX,
    ) {
        self.record_http_result(e);
    }
}

fn status_for_proxy_error(e: &PingoraError) -> u16 {
    match e.etype() {
        ErrorType::HTTPStatus(code) => *code,
        _ => match e.esource() {
            ErrorSource::Upstream => 502,
            ErrorSource::Downstream => match e.etype() {
                ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                _ => 400,
            },
            ErrorSource::Internal | ErrorSource::Unset => 500,
        },
    }
}

pub(crate) fn request_meta(req: &RequestHeader) -> RequestMeta<'_> {
    let console_session_present = req
        .headers
        .get_all(http::header::COOKIE)
        .iter()
        .flat_map(|header| header.as_bytes().split(|&byte| byte == b';'))
        .any(|pair| {
            pair.iter()
                .position(|&byte| byte == b'=')
                .is_some_and(|end| {
                    pair[..end].trim_ascii() == headers::CONSOLE_SESSION_COOKIE.as_bytes()
                })
        });

    RequestMeta {
        host: extract_request_host(req),
        method: req.method.as_str(),
        path: req.uri.path(),
        query: req.uri.query(),
        authorization: header_str(req, "authorization"),
        amz_target: header_str(req, headers::amz::TARGET),
        console_session_present,
    }
}

fn header_str<'a>(req: &'a RequestHeader, name: &str) -> Option<&'a str> {
    req.headers.get(name).and_then(|v| v.to_str().ok())
}

/// id-vault management (vault lifecycle, IdP directory/settings, IAM) is internal-only: a
/// `--role control` edge dials gamja-id only for an effective client inside the non-empty
/// `id_vault_admin_cidrs` restricted entry point, so the public ingress (whose clients are
/// never in it) is rejected fail-closed even while it serves the Admin Console.
pub(crate) fn admits_control_service(
    role: EdgeRole,
    service: UpstreamService,
    id_vault_admin_cidrs: &CidrSet,
    client: Option<IpAddr>,
) -> bool {
    role != EdgeRole::Control
        || service != UpstreamService::IdVault
        || id_vault_admin_cidrs.restricts_to(client)
}

fn extract_request_host(req: &RequestHeader) -> Option<&str> {
    header_str(req, "host").or_else(|| req.uri.authority().map(http::uri::Authority::as_str))
}

async fn write_simple_response(
    session: &mut Session,
    status: u16,
    body: &str,
    location: Option<&str>,
    request_id: Option<RequestId>,
) -> PingoraResult<()> {
    let mut resp = ResponseHeader::build(status, Some(5))?;
    resp.insert_header("content-type", "text/plain; charset=utf-8")?;
    resp.insert_header("content-length", body.len().to_string())?;
    if let Some(id) = request_id {
        resp.insert_header(headers::REQUEST_ID, id.to_string())?;
    }
    if let Some(loc) = location {
        resp.insert_header("location", loc)?;
    }
    let end_of_stream = body.is_empty();
    session
        .write_response_header(Box::new(resp), end_of_stream)
        .await?;
    if !body.is_empty() {
        session
            .write_response_body(Some(Bytes::copy_from_slice(body.as_bytes())), true)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_client_request_id_enforces_printable_ascii_and_128_byte_cap() {
        assert_eq!(sanitize_client_request_id(None), None);
        assert_eq!(sanitize_client_request_id(Some(b"")), None);
        assert_eq!(
            sanitize_client_request_id(Some(b"client-req-123")),
            Some("client-req-123".to_owned())
        );
        let max_len = "a".repeat(MAX_CLIENT_REQUEST_ID_BYTES);
        assert_eq!(
            sanitize_client_request_id(Some(max_len.as_bytes())),
            Some(max_len)
        );
        let too_long = "a".repeat(MAX_CLIENT_REQUEST_ID_BYTES + 1);
        assert_eq!(sanitize_client_request_id(Some(too_long.as_bytes())), None);
        // Control chars and non-ASCII bytes are dropped.
        assert_eq!(sanitize_client_request_id(Some(b"bad\r\nid")), None);
        assert_eq!(sanitize_client_request_id(Some(b"bad\x7fid")), None);
        assert_eq!(sanitize_client_request_id(Some("bad-é".as_bytes())), None);
    }

    #[tokio::test]
    async fn resolve_upstream_addr_maps_dns_timeout_and_errors_to_502() {
        let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
        cfg.upstream_tls = false;
        let metrics = EdgeMetrics::new(true, None);
        let proxy = EdgeProxy::new(&cfg, None, Arc::clone(&metrics));

        let timeout_err = match proxy
            .resolve_upstream_addr_with("nonexistent.invalid:5000", Duration::ZERO, || {
                std::future::pending::<std::io::Result<std::iter::Empty<SocketAddr>>>()
            })
            .await
        {
            Err(err) => err,
            Ok(addr) => panic!("expected DNS timeout error, resolved to {addr}"),
        };
        assert_eq!(timeout_err.etype(), &ErrorType::ConnectTimedout);
        assert_eq!(timeout_err.esource(), &ErrorSource::Upstream);
        assert_eq!(status_for_proxy_error(&timeout_err), 502);

        let dns_err = match proxy
            .resolve_upstream_addr_with("nonexistent.invalid:5000", Duration::from_secs(1), || {
                std::future::ready(Err::<std::iter::Empty<SocketAddr>, _>(
                    std::io::Error::other("nxdomain"),
                ))
            })
            .await
        {
            Err(err) => err,
            Ok(addr) => panic!("expected DNS failure, resolved to {addr}"),
        };
        assert_eq!(status_for_proxy_error(&dns_err), 502);

        let empty_err = match proxy
            .resolve_upstream_addr_with("nonexistent.invalid:5000", Duration::from_secs(1), || {
                std::future::ready(Ok(std::iter::empty::<SocketAddr>()))
            })
            .await
        {
            Err(err) => err,
            Ok(addr) => panic!("expected empty DNS error, resolved to {addr}"),
        };
        assert_eq!(status_for_proxy_error(&empty_err), 502);

        let non_loopback_err = match proxy
            .resolve_upstream_addr_with("remote.invalid:5000", Duration::from_secs(1), || {
                let remote: SocketAddr = ([203, 0, 113, 10], 5000).into();
                std::future::ready(Ok(std::iter::once(remote)))
            })
            .await
        {
            Err(err) => err,
            Ok(addr) => panic!("expected non-loopback plaintext error, resolved to {addr}"),
        };
        assert_eq!(status_for_proxy_error(&non_loopback_err), 502);

        let internal_err = PingoraError::explain(ErrorType::InternalError, "internal");
        assert_eq!(status_for_proxy_error(&internal_err), 500);
        let errors = || {
            metrics
                .upstream_errors_total
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        assert_eq!(errors(), 0);
        let invalid = proxy
            .resolve_upstream_addr("bad")
            .await
            .expect_err("invalid endpoint");
        for err in [timeout_err, dns_err, empty_err, non_loopback_err, invalid] {
            let before = errors();
            assert_eq!(status_for_proxy_error(&err), 502);
            proxy.record_http_result(Some(&err));
            assert_eq!(errors(), before + 1);
        }
        let before = errors();
        let closed = PingoraError::explain(ErrorType::ConnectionClosed, "closed").into_down();
        proxy.record_http_result(Some(&closed));
        proxy.record_http_result(Some(&internal_err));
        proxy.record_http_result(None);
        assert_eq!(errors(), before);
    }

    #[test]
    fn forwarding_allocates_only_what_the_transformation_requires() {
        let mut cfg = EdgeConfig::for_role(EdgeRole::Data);
        cfg.trusted_outer_cidrs = vec!["127.0.0.0/8".parse().expect("cidr")];
        let proxy = EdgeProxy::new(&cfg, None, EdgeMetrics::new(true, None));
        let ctx = EdgeCtx {
            peer_ip: Some([127, 0, 0, 1].into()),
            original_host: Some("local.example".into()),
            ..EdgeCtx::default()
        };
        for fields in [
            [None, None, None],
            [Some("192.0.2.1"), Some("https"), Some("outer.example")],
            [Some("192.0.2.1"), None, Some("outer.example")],
        ] {
            let mut request = RequestHeader::build("GET", b"/", None).expect("request");
            for (name, value) in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"]
                .into_iter()
                .zip(fields)
            {
                if let Some(value) = value {
                    request.insert_header(name, value).expect("header");
                }
            }
            let [xff, xfp, xfh] = fields;
            let mut expected = None;
            let baseline = allocation_counter::measure(|| {
                expected = Some(compute_forwarded_headers(
                    ctx.peer_ip,
                    &proxy.trusted_outer_cidrs,
                    proxy.downstream_tls,
                    ctx.original_host.as_deref(),
                    xff,
                    xfp,
                    xfh,
                ));
            });
            let mut actual = None;
            let measured = allocation_counter::measure(|| {
                actual = Some(proxy.forwarded_headers(&request, &ctx));
            });
            assert_eq!(actual, expected);
            assert_eq!(measured.count_total, baseline.count_total, "{fields:?}");
        }
    }
}
