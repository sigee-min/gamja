//! Unified HTTP/2 + HTTP/1.1 connection server, hot-reloadable mTLS listener loop,
//! fail-closed `PeerRole` allowlist enforcement, and graceful drain.

#[cfg(feature = "http-mtls")]
use super::h2::read_h2_startup_bounded;
use super::h2::{
    DetectedProtocol, Http2Tuning, PrefixedIo, build_http1_builder, build_http2_builder,
    detect_protocol_bounded, normalize_h2_authority_host,
};
mod streams;
use bytes::Bytes;
use contracts::controller::PeerRole;
use http::{Request, Response, StatusCode};
use http_body_util::{Either, Full};
use hyper::{
    body::{Body, Incoming},
    service::{Service, service_fn},
};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
#[cfg(feature = "http-mtls")]
pub use streams::serve_probe_https;
use streams::serve_streams;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionProtocol {
    /// Plaintext listener supporting HTTP/1.1 and prior-knowledge HTTP/2 (`h2c`),
    /// bounded by a pre-detection deadline.
    Auto,
    /// Strictly HTTP/1.1 (used by `serve_http1`, TLS ALPN `http/1.1`,
    /// and TLS connections without ALPN).
    Http1Only,
    /// Strictly HTTP/2 (used by TLS ALPN `h2`), bounded by a preface startup deadline.
    #[cfg(feature = "http-mtls")]
    Http2Only,
}

/// Tuning parameters for the legacy plaintext [`serve_http1`] entrypoint.
#[derive(Clone, Copy, Debug)]
pub struct Http1ServerConfig {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub drain_timeout: Duration,
}

/// Unified HTTP/2 + HTTP/1.1 server configuration for [`serve_http`] and [`serve_http_mtls`].
#[derive(Clone, Debug)]
pub struct HttpServerConfig {
    pub max_connections: usize,
    pub header_timeout: Duration,
    pub drain_timeout: Duration,
    pub http2: Http2Tuning,
    /// Fail closed when starting plaintext [`serve_http`] on a non-loopback listener.
    pub require_tls_on_non_loopback: bool,
    /// Optional mTLS client certificate [`PeerRole`] allowlist enforced fail-closed with `403`.
    pub allowed_roles: Option<Vec<PeerRole>>,
    /// HTTP/1.1 idle-reuse reserve: at most this many HTTP/1.1 connections keep their socket
    /// slot alive between requests; every other HTTP/1.1 connection serves one request and
    /// closes (`Connection: close`) so the slot rotates to the next client under connection
    /// pressure. HTTP/2 connections multiplex and never rotate. `None` = unlimited reuse.
    pub http1_reuse_reserve: Option<usize>,
}

impl HttpServerConfig {
    /// Construct a server config using the bounded [`Http2Tuning::api`] preset.
    pub fn api(max_connections: usize, header_timeout: Duration, drain_timeout: Duration) -> Self {
        Self {
            max_connections,
            header_timeout,
            drain_timeout,
            http2: Http2Tuning::api(),
            require_tls_on_non_loopback: true,
            allowed_roles: None,
            http1_reuse_reserve: None,
        }
    }

    /// Construct a server config using the bounded [`Http2Tuning::streaming`] preset.
    pub fn streaming(
        max_connections: usize,
        header_timeout: Duration,
        drain_timeout: Duration,
    ) -> Self {
        Self {
            max_connections,
            header_timeout,
            drain_timeout,
            http2: Http2Tuning::streaming(),
            require_tls_on_non_loopback: true,
            allowed_roles: None,
            http1_reuse_reserve: None,
        }
    }

    /// Convert an [`Http1ServerConfig`] into an [`HttpServerConfig`] with bounded API HTTP/2 tuning.
    pub fn from_http1(cfg: Http1ServerConfig) -> Self {
        Self {
            max_connections: cfg.max_connections,
            header_timeout: cfg.header_timeout,
            drain_timeout: cfg.drain_timeout,
            http2: Http2Tuning::api(),
            require_tls_on_non_loopback: false,
            allowed_roles: None,
            http1_reuse_reserve: None,
        }
    }

    /// Restrict accepted mTLS peers to the specified [`PeerRole`] allowlist (fail-closed `403`).
    pub fn with_allowed_roles(mut self, roles: impl Into<Vec<PeerRole>>) -> Self {
        self.allowed_roles = Some(roles.into());
        self
    }

    /// Bound HTTP/1.1 keep-alive reuse to `reserve` connections (see
    /// [`Self::http1_reuse_reserve`]).
    pub fn with_http1_reuse_reserve(mut self, reserve: usize) -> Self {
        self.http1_reuse_reserve = Some(reserve);
        self
    }

    /// Override whether plaintext [`serve_http`] rejects non-loopback listeners.
    pub fn with_require_tls_on_non_loopback(mut self, require: bool) -> Self {
        self.require_tls_on_non_loopback = require;
        self
    }
}

fn reject_response<B>(status: StatusCode, msg: &'static [u8]) -> Response<Either<B, Full<Bytes>>> {
    let mut resp = Response::new(Either::Right(Full::new(Bytes::from_static(msg))));
    *resp.status_mut() = status;
    resp
}

/// One HTTP/1.1 connection's reuse decision under [`HttpServerConfig::http1_reuse_reserve`]:
/// it keeps the socket alive only while it holds a reserve slot (or with no reserve at all).
struct Http1Reuse {
    keep_alive: bool,
    _slot: Option<OwnedSemaphorePermit>,
}

impl Http1Reuse {
    fn acquire(reserve: Option<&Arc<Semaphore>>) -> Self {
        match reserve {
            None => Self {
                keep_alive: true,
                _slot: None,
            },
            Some(reserve) => {
                let slot = Arc::clone(reserve).try_acquire_owned().ok();
                Self {
                    keep_alive: slot.is_some(),
                    _slot: slot,
                }
            }
        }
    }
}

async fn serve_http1_connection<I, S, B>(
    stream: I,
    header_timeout: Duration,
    drain_timeout: Duration,
    reuse: Http1Reuse,
    mut conn_stop: watch::Receiver<bool>,
    svc: S,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = std::convert::Infallible>,
    S::Future:
        Future<Output = std::result::Result<Response<B>, std::convert::Infallible>> + 'static,
    B: Body<Data = Bytes> + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut builder = build_http1_builder(header_timeout);
    builder.keep_alive(reuse.keep_alive);
    let conn = builder.serve_connection(TokioIo::new(stream), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
        }
    }
}

async fn serve_http2_connection<I, S, B>(
    stream: I,
    tuning: &Http2Tuning,
    drain_timeout: Duration,
    mut conn_stop: watch::Receiver<bool>,
    svc: S,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = std::convert::Infallible>,
    S::Future: Future<Output = std::result::Result<Response<B>, std::convert::Infallible>>
        + Send
        + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let conn = build_http2_builder(tuning).serve_connection(TokioIo::new(stream), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
        }
    }
}

async fn serve_http_connection<I, F, Fut, B>(
    mut stream: I,
    protocol: ConnectionProtocol,
    config: &HttpServerConfig,
    http1_reserve: Option<&Arc<Semaphore>>,
    mut conn_stop: watch::Receiver<bool>,
    make_resp: F,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Either<B, Full<Bytes>>>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let handler = Arc::new(make_resp);
    let svc = service_fn(move |req: Request<Incoming>| {
        let h = Arc::clone(&handler);
        async move { Ok::<_, std::convert::Infallible>(h(req).await) }
    });

    match protocol {
        ConnectionProtocol::Http1Only => {
            serve_http1_connection(
                stream,
                config.header_timeout,
                config.drain_timeout,
                Http1Reuse::acquire(http1_reserve),
                conn_stop,
                svc,
            )
            .await;
        }
        #[cfg(feature = "http-mtls")]
        ConnectionProtocol::Http2Only => {
            let Some(prefix) =
                read_h2_startup_bounded(&mut stream, config.header_timeout, &mut conn_stop).await
            else {
                return;
            };
            let io = PrefixedIo::new(prefix, stream);
            serve_http2_connection(io, &config.http2, config.drain_timeout, conn_stop, svc).await;
        }
        ConnectionProtocol::Auto => {
            let started = tokio::time::Instant::now();
            let Some((detected, prefix)) =
                detect_protocol_bounded(&mut stream, config.header_timeout, &mut conn_stop).await
            else {
                return;
            };
            let io = PrefixedIo::new(prefix, stream);
            match detected {
                DetectedProtocol::Http1 => {
                    let remaining = config.header_timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        return;
                    }
                    serve_http1_connection(
                        io,
                        remaining,
                        config.drain_timeout,
                        Http1Reuse::acquire(http1_reserve),
                        conn_stop,
                        svc,
                    )
                    .await;
                }
                DetectedProtocol::Http2 => {
                    serve_http2_connection(io, &config.http2, config.drain_timeout, conn_stop, svc)
                        .await;
                }
            }
        }
    }
}

/// One listener-wide HTTP/1.1 reuse reserve per [`HttpServerConfig::http1_reuse_reserve`].
fn http1_reserve(config: &HttpServerConfig) -> Option<Arc<Semaphore>> {
    config
        .http1_reuse_reserve
        .map(|reserve| Arc::new(Semaphore::new(reserve)))
}

async fn run_accept_loop<F, Fut>(
    listener: TcpListener,
    max_connections: usize,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
    on_conn: F,
) -> Result<()>
where
    F: Fn(tokio::net::TcpStream, SocketAddr, watch::Receiver<bool>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    if *stopping.borrow() {
        return Ok(());
    }
    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let on_conn = Arc::new(on_conn);
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            res = stopping.changed() => {
                if res.is_err() || *stopping.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (stream, peer) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cb = Arc::clone(&on_conn);
                let conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    cb(stream, peer, conn_stop).await;
                });
            }
        }
        while conns.try_join_next().is_some() {}
    }

    let _ = tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    conns.abort_all();
    while conns.join_next().await.is_some() {}
    Ok(())
}

async fn serve_http_inner<H, Fut, B>(
    listener: TcpListener,
    config: HttpServerConfig,
    protocol: ConnectionProtocol,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if config.require_tls_on_non_loopback {
        let local = listener.local_addr().map_err(Error::backend)?;
        if !local.ip().is_loopback() {
            return Err(Error::InvalidArgument(
                "plaintext serve_http requires a loopback bind when mTLS is required".into(),
            ));
        }
    }

    serve_streams(
        listener,
        config,
        protocol,
        stopping,
        handler,
        |stream| async { Some(stream) },
    )
    .await
}

/// Serve hardened HTTP/2 + HTTP/1.1 plaintext connections (strictly loopback-only when
/// `config.require_tls_on_non_loopback` is `true`) with RFC 9113 `:authority` -> `Host`
/// normalization, peer [`SocketAddr`] injection, and graceful shutdown drain.
pub async fn serve_http<H, Fut, B>(
    listener: TcpListener,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    serve_http_inner(
        listener,
        config,
        ConnectionProtocol::Auto,
        stopping,
        handler,
    )
    .await
}

/// Serve hardened HTTP/1.1-only plaintext connections using [`Http1ServerConfig`].
pub async fn serve_http1<H, Fut>(
    listener: TcpListener,
    config: Http1ServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    serve_http_inner(
        listener,
        HttpServerConfig::from_http1(config),
        ConnectionProtocol::Http1Only,
        stopping,
        handler,
    )
    .await
}

/// Pin the HTTP parser strictly to the negotiated TLS ALPN protocol, with an explicit
/// RFC 9113 §3.3 HTTP/1.1 fallback when the client offers no ALPN.
#[cfg(feature = "http-mtls")]
fn select_tls_protocol(alpn: Option<&[u8]>) -> Option<ConnectionProtocol> {
    match alpn {
        Some(b"h2") => Some(ConnectionProtocol::Http2Only),
        Some(b"http/1.1") | None => Some(ConnectionProtocol::Http1Only),
        Some(_) => None,
    }
}

#[cfg(feature = "http-mtls")]
async fn serve_http_mtls_inner<H, Fut, B>(
    listener: TcpListener,
    tls: super::ClusterTlsSlot,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, pki::PeerPrincipal, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let max_conns = config.max_connections;
    let drain_timeout = config.drain_timeout;
    let http1_reserve = http1_reserve(&config);
    let config = Arc::new(config);
    let handler = Arc::new(handler);
    run_accept_loop(
        listener,
        max_conns,
        drain_timeout,
        stopping,
        move |stream, peer, mut conn_stop| {
            let h = Arc::clone(&handler);
            let tls = Arc::clone(&tls);
            let cfg = Arc::clone(&config);
            let reserve = http1_reserve.clone();
            async move {
                let acceptor = tls.load().acceptor.clone();
                let tls_stream = tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut conn_stop) => return,
                    res = tokio::time::timeout(cfg.header_timeout, acceptor.accept(stream)) => {
                        match res {
                            Ok(Ok(s)) => s,
                            _ => return,
                        }
                    }
                };
                let Some(protocol) = select_tls_protocol(tls_stream.get_ref().1.alpn_protocol())
                else {
                    return;
                };
                let Some(cert) = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|chain| chain.first())
                else {
                    return;
                };
                let Ok(principal) = pki::extract_peer_principal(cert.as_ref()) else {
                    return;
                };
                let role_allowed = cfg
                    .allowed_roles
                    .as_ref()
                    .is_none_or(|allowed| allowed.contains(&principal.role));

                serve_http_connection(
                    tls_stream,
                    protocol,
                    &cfg,
                    reserve.as_ref(),
                    conn_stop,
                    move |mut req| {
                        let h = Arc::clone(&h);
                        let principal = principal.clone();
                        async move {
                            if !role_allowed {
                                return reject_response(
                                    StatusCode::FORBIDDEN,
                                    b"unauthorized client peer role",
                                );
                            }
                            if let Err(status) = normalize_h2_authority_host(&mut req) {
                                return reject_response(status, b"invalid host or :authority");
                            }
                            req.extensions_mut().insert(peer);
                            req.extensions_mut().insert(principal.clone());
                            h(req, principal, peer).await.map(Either::Left)
                        }
                    },
                )
                .await;
            }
        },
    )
    .await
}

/// Serve hardened HTTP/2 (`h2`) + HTTP/1.1 (`http/1.1`) over hot-reloadable cluster mTLS
/// ([`super::ClusterTlsSlot`]), pinning the HTTP parser to the negotiated TLS ALPN,
/// extracting verified SPIFFE [`pki::PeerPrincipal`] into request extensions, enforcing
/// `config.allowed_roles` fail-closed (`403 Forbidden`), normalizing HTTP/2 `:authority` ->
/// `Host` (`400 Bad Request` on mismatch/duplicate), and draining gracefully on shutdown.
#[cfg(feature = "http-mtls")]
pub async fn serve_http_mtls<H, Fut, B>(
    listener: TcpListener,
    tls: super::ClusterTlsSlot,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, pki::PeerPrincipal, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    serve_http_mtls_inner(listener, tls, config, stopping, handler).await
}
