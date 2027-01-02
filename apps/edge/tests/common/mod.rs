#![forbid(unsafe_code)]
#![allow(dead_code, clippy::expect_used, clippy::unwrap_used)]

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use gamja_edge::config::{EdgeConfig, UpstreamEndpoints, UpstreamTarget};
use gamja_edge::probes::EdgeMetrics;
use gamja_edge::{build_proxy_server, serve_with_shutdown_on_bound};
use gateway_kit::http::ClusterTlsSlot;
use http::{Request, Response, StatusCode};
use http_body_util::Empty;
use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use pingora_core::server::{RunArgs, ShutdownSignal, ShutdownSignalWatch};
use pki::{CaAuthority, PeerRole};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;

pub struct NotifyShutdown(pub Arc<Notify>);

#[async_trait]
impl ShutdownSignalWatch for NotifyShutdown {
    async fn recv(&self) -> ShutdownSignal {
        self.0.notified().await;
        ShutdownSignal::FastShutdown
    }
}

pub fn free_loopback_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr")
}

pub fn loopback_upstreams(addr: SocketAddr) -> UpstreamEndpoints {
    let target = UpstreamTarget::new(addr.to_string(), "localhost");
    UpstreamEndpoints {
        admin_console: target.clone(),
        user_console: target.clone(),
        id_vault: target.clone(),
        gw_s3: target.clone(),
        gw_registry: target.clone(),
        gw_webdav: target.clone(),
        gw_table: target.clone(),
        gw_sqs: target.clone(),
        gw_function: target.clone(),
        gw_rdb: target,
        gw_kvstore: None,
        gw_rdb_mgmt: None,
    }
}

pub async fn wait_for_tcp(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {addr} to accept connections");
}

pub async fn wait_for_readyz(probe_addr: SocketAddr, expected: StatusCode) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let req = Request::builder()
            .uri("/readyz")
            .header("host", "localhost")
            .body(Empty::<Bytes>::new())
            .expect("req");
        if let Ok(stream) = TcpStream::connect(probe_addr).await {
            let io = TokioIo::new(stream);
            if let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(io).await {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                if let Ok(resp) = sender.send_request(req).await
                    && resp.status() == expected
                {
                    return;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {probe_addr}/readyz to return {expected}");
}

pub fn issue_cert(
    ca: &CaAuthority,
    role: PeerRole,
    serial: u64,
    node_id: &str,
    dns_names: &[String],
    ip_addrs: &[IpAddr],
) -> (String, String, [u8; 16]) {
    let (cert, key, fp) = pki::test_support::sign_test_leaf(
        ca,
        serial,
        role,
        node_id,
        dns_names,
        ip_addrs,
        model::time::now_secs(),
    )
    .expect("sign leaf");
    (cert, key.to_string(), fp)
}

pub struct H1Client {
    sender: hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
}

impl H1Client {
    pub async fn connect(addr: SocketAddr) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect edge");
        let io = TokioIo::new(stream);
        let (sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .expect("h1 handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Self { sender }
    }

    pub async fn send(&mut self, req: Request<Empty<Bytes>>) -> Response<Incoming> {
        self.sender.ready().await.expect("h1 sender ready");
        self.sender
            .send_request(req)
            .await
            .expect("send h1 request")
    }
}

pub async fn send_h1_request(addr: SocketAddr, req: Request<Empty<Bytes>>) -> Response<Incoming> {
    H1Client::connect(addr).await.send(req).await
}

pub async fn send_h2c_request(addr: SocketAddr, req: Request<Empty<Bytes>>) -> Response<Incoming> {
    let stream = TcpStream::connect(addr).await.expect("connect edge");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .expect("h2c handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.expect("send h2c request")
}

/// What an [`Upstream`] handler sees of the connection that carried its request.
#[derive(Clone)]
pub struct UpstreamConn {
    /// Accept order, from 1.
    pub id: u64,
    /// Verified client leaf (DER) of a TLS connection.
    pub leaf: Option<Vec<u8>>,
}

/// Loopback HTTP/1.1 + HTTP/2 upstream answering every request with `handler`, over mTLS when
/// `tls` is set. Dropping it closes the listener.
pub struct Upstream {
    pub addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Upstream {
    pub async fn start<F, Fut, B>(tls: Option<TlsAcceptor>, handler: F) -> Self
    where
        F: Fn(UpstreamConn, Request<Incoming>) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = Response<B>> + Send + 'static,
        B: Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            for id in 1..=u64::MAX {
                let (tcp, _) = streaming::net::accept_resilient(&listener).await;
                let (tls, handler) = (tls.clone(), handler.clone());
                tokio::spawn(async move {
                    let Some(tls) = tls else {
                        return serve_upstream(tcp, UpstreamConn { id, leaf: None }, handler).await;
                    };
                    let Ok(stream) = tls.accept(tcp).await else {
                        return;
                    };
                    let certs = stream.get_ref().1.peer_certificates();
                    let leaf = certs.and_then(|c| c.first()).map(|c| c.to_vec());
                    serve_upstream(stream, UpstreamConn { id, leaf }, handler).await;
                });
            }
        });
        Self { addr, task }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_upstream<S, F, Fut, B>(stream: S, conn: UpstreamConn, handler: F)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(UpstreamConn, Request<Incoming>) -> Fut,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let svc = service_fn(move |req| {
        let response = handler(conn.clone(), req);
        async move { Ok::<_, Infallible>(response.await) }
    });
    let _ = AutoHttpBuilder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(stream), svc)
        .await;
}

pub struct RunningEdge {
    pub addr: SocketAddr,
    shutdown: Arc<Notify>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl RunningEdge {
    pub async fn start(
        cfg: EdgeConfig,
        upstream_tls: Option<ClusterTlsSlot>,
        metrics: Arc<EdgeMetrics>,
    ) -> Self {
        let addr = cfg.bind;
        let shutdown = Arc::new(Notify::new());
        let shutdown_clone = Arc::clone(&shutdown);
        let thread = std::thread::spawn(move || {
            let server = build_proxy_server(&cfg, upstream_tls, metrics).expect("build server");
            server.run(RunArgs {
                shutdown_signal: Box::new(NotifyShutdown(shutdown_clone)),
            });
        });
        wait_for_tcp(addr).await;
        Self {
            addr,
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn stop(mut self) {
        self.shutdown.notify_one();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

pub struct RunningDaemon {
    pub addr: SocketAddr,
    pub probe_addr: Option<SocketAddr>,
    pub shutdown: Arc<Notify>,
    thread: Option<std::thread::JoinHandle<model::Result<()>>>,
}

impl RunningDaemon {
    pub async fn start(cfg: EdgeConfig, upstream_tls: Option<ClusterTlsSlot>) -> Self {
        let shutdown = Arc::new(Notify::new());
        let shutdown_clone = Arc::clone(&shutdown);
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            serve_with_shutdown_on_bound(cfg, upstream_tls, Some(shutdown_clone), |addr, probe| {
                let _ = bound_tx.send((addr, probe));
            })
        });
        let (addr, probe_addr) = bound_rx
            .await
            .expect("daemon exited before binding listener");
        if let Some(probe) = probe_addr {
            wait_for_readyz(probe, StatusCode::OK).await;
        } else {
            wait_for_tcp(addr).await;
        }
        Self {
            addr,
            probe_addr,
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn stop(mut self) -> model::Result<()> {
        self.shutdown.notify_one();
        self.thread
            .take()
            .expect("daemon thread")
            .join()
            .expect("daemon join")
    }
}
