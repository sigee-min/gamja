//! Shared plaintext and server-authenticated HTTP listener dispatch.
use super::{
    ConnectionProtocol, HttpServerConfig, http1_reserve, normalize_h2_authority_host,
    reject_response, run_accept_loop, serve_http_connection,
};
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Either;
use hyper::body::{Body, Incoming};
use model::Result;
use std::{future::Future, net::SocketAddr, sync::Arc};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::watch,
};

/// Server-authenticated HTTPS for public HTTP/1.1 health and metrics endpoints.
/// Cluster API routes must use serve_api_http for verified peer identities.
#[cfg(feature = "http-mtls")]
pub async fn serve_probe_https<H, Fut, B>(
    listener: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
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
    if config.allowed_roles.is_some() {
        return Err(model::Error::InvalidArgument(
            "peer roles require cluster mTLS".into(),
        ));
    }
    serve_streams(
        listener,
        config,
        ConnectionProtocol::Http1Only,
        stopping,
        handler,
        move |stream| {
            let acceptor = acceptor.clone();
            async move { acceptor.accept(stream).await.ok() }
        },
    )
    .await
}

pub(super) async fn serve_streams<H, Fut, B, A, I>(
    listener: TcpListener,
    config: HttpServerConfig,
    protocol: ConnectionProtocol,
    stopping: watch::Receiver<bool>,
    handler: H,
    accept: impl Fn(tokio::net::TcpStream) -> A + Send + Sync + 'static,
) -> Result<()>
where
    A: Future<Output = Option<I>> + Send + 'static,
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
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
            let handshake = accept(stream);
            let h = Arc::clone(&handler);
            let cfg = Arc::clone(&config);
            let reserve = http1_reserve.clone();
            async move {
                let stream = tokio::select! {
                    biased;
                    _ = transport::wait_for_shutdown_signal(&mut conn_stop) => return,
                    result = tokio::time::timeout(cfg.header_timeout, handshake) => match result {
                        Ok(Some(stream)) => stream,
                        _ => return,
                    },
                };
                let peer_addr = Some(peer);
                serve_http_connection(
                    stream,
                    protocol,
                    &cfg,
                    reserve.as_ref(),
                    conn_stop,
                    move |mut req| {
                        let h = Arc::clone(&h);
                        async move {
                            if let Err(status) = normalize_h2_authority_host(&mut req) {
                                return reject_response(status, b"invalid host or :authority");
                            }
                            req.extensions_mut().insert(peer);
                            h(req, peer_addr).await.map(Either::Left)
                        }
                    },
                )
                .await;
            }
        },
    )
    .await
}
