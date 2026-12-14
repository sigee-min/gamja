use super::super::{ServerState, block};
use super::tls::accept_tls_connection;
use crate::rpc::{quic, tcp_mux};
use arc_swap::{ArcSwap, ArcSwapOption};
use model::Result;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot, watch};

/// Pre-bound TCP listener (and optional matching-port UDP socket for QUIC) so callers can
/// discover an OS-assigned ephemeral `SocketAddr` before peer registration without a
/// bind-drop-rebind TOCTOU window.
pub struct PreboundListener {
    tcp: TcpListener,
    addr: SocketAddr,
    udp: Option<UdpSocket>,
}

impl PreboundListener {
    /// Bind an OS-assigned ephemeral port on `127.0.0.1:0` (and matching UDP port when `with_udp`).
    pub fn bind_loopback_ephemeral(with_udp: bool) -> Result<Self> {
        let (tcp, addr, udp) =
            bind_tcp_and_optional_udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), with_udp)?;
        Ok(Self { tcp, addr, udp })
    }

    /// Return the bound socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[cfg(test)]
    pub(crate) fn duplicate_sockets(&self) -> Result<(TcpListener, Option<UdpSocket>)> {
        Ok((
            self.tcp.try_clone()?,
            self.udp.as_ref().map(UdpSocket::try_clone).transpose()?,
        ))
    }

    pub(super) fn into_parts(self) -> (TcpListener, SocketAddr, Option<UdpSocket>) {
        (self.tcp, self.addr, self.udp)
    }
}

pub(super) struct ServerLoopParams {
    pub(super) runtime: tokio::runtime::Runtime,
    pub(super) listener: TcpListener,
    pub(super) udp_socket: Option<UdpSocket>,
    pub(super) quic_tls: Option<Arc<rustls::ServerConfig>>,
    pub(super) shared_tls: Option<Arc<ArcSwap<tokio_rustls::TlsAcceptor>>>,
    pub(super) shared_quic: Arc<ArcSwapOption<quinn::Endpoint>>,
    pub(super) state: Arc<ServerState>,
    pub(super) stopped: oneshot::Receiver<()>,
    pub(super) shutdown_timeout: Duration,
    pub(super) checkpoint_interval: Option<Duration>,
    pub(super) has_catalog: bool,
    pub(super) is_http_controller: bool,
    pub(super) allow_unauthenticated_client: bool,
}

pub(super) fn bind_tcp_and_optional_udp(
    bind: SocketAddr,
    bind_udp: bool,
) -> Result<(TcpListener, SocketAddr, Option<UdpSocket>)> {
    if !bind_udp {
        let tcp = TcpListener::bind(bind)?;
        tcp.set_nonblocking(true)?;
        let addr = tcp.local_addr()?;
        return Ok((tcp, addr, None));
    }
    let attempts = if bind.port() == 0 { 4 } else { 1 };
    for idx in 0..attempts {
        let tcp = TcpListener::bind(bind)?;
        tcp.set_nonblocking(true)?;
        let addr = tcp.local_addr()?;
        match UdpSocket::bind(addr) {
            Ok(udp) => return Ok((tcp, addr, Some(udp))),
            Err(err) if err.kind() == io::ErrorKind::AddrInUse && idx + 1 < attempts => {
                drop(tcp);
                continue;
            }
            Err(err) => return Err(err.into()),
        }
    }
    unreachable!()
}

pub(super) fn spawn_server_thread(
    params: ServerLoopParams,
) -> Result<thread::JoinHandle<Result<()>>> {
    // Sync readiness handshake from the dedicated gamja-rpc-owner OS thread.
    #[allow(clippy::disallowed_methods)]
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    let thread = thread::Builder::new()
        .name("gamja-rpc-owner".into())
        .spawn(move || {
            run_server_thread(params, move |status| {
                let _ = ready_tx.send(status);
            })
        })?;
    if let Ok(Err(err)) = ready_rx.recv() {
        let _ = thread.join();
        return Err(err);
    }
    Ok(thread)
}

fn run_server_thread(params: ServerLoopParams, on_ready: impl FnOnce(Result<()>)) -> Result<()> {
    let shutdown_timeout = params.shutdown_timeout;
    let runtime = params.runtime;
    let loop_ctx = ServerLoopContext {
        listener: params.listener,
        udp_socket: params.udp_socket,
        quic_tls: params.quic_tls,
        shared_tls: params.shared_tls,
        shared_quic: params.shared_quic,
        state: params.state,
        stopped: params.stopped,
        shutdown_timeout,
        checkpoint_interval: params.checkpoint_interval,
        has_catalog: params.has_catalog,
        is_http_controller: params.is_http_controller,
        allow_unauthenticated_client: params.allow_unauthenticated_client,
    };
    let result = runtime.block_on(run_server_loop(loop_ctx, on_ready));
    runtime.shutdown_timeout(shutdown_timeout);
    result
}

struct ServerLoopContext {
    listener: TcpListener,
    udp_socket: Option<UdpSocket>,
    quic_tls: Option<Arc<rustls::ServerConfig>>,
    shared_tls: Option<Arc<ArcSwap<tokio_rustls::TlsAcceptor>>>,
    shared_quic: Arc<ArcSwapOption<quinn::Endpoint>>,
    state: Arc<ServerState>,
    stopped: oneshot::Receiver<()>,
    shutdown_timeout: Duration,
    checkpoint_interval: Option<Duration>,
    has_catalog: bool,
    is_http_controller: bool,
    allow_unauthenticated_client: bool,
}

async fn run_server_loop(
    mut ctx: ServerLoopContext,
    on_ready: impl FnOnce(Result<()>),
) -> Result<()> {
    let quic_endpoint = match init_quic_endpoint(
        ctx.udp_socket.take(),
        ctx.quic_tls.take(),
        &ctx.shared_quic,
        ctx.state.config.request_timeout,
        ctx.state.config.quic_profile,
    ) {
        Ok(ep) => {
            on_ready(Ok(()));
            ep
        }
        Err(err) => {
            on_ready(Err(err));
            return Ok(());
        }
    };

    let listener = tokio::net::TcpListener::from_std(ctx.listener)?;
    let connections = Arc::new(Semaphore::new(ctx.state.config.max_connections));
    let (stopping_tx, stopping_rx) = watch::channel(false);
    let mut tasks = tokio::task::JoinSet::new();
    let mut background = None;
    let mut checkpoint_timer = ctx.checkpoint_interval.map(make_periodic_timer);
    let mut lease_prune_timer = ctx
        .has_catalog
        .then(|| make_periodic_timer(Duration::from_secs(5)));

    let loop_result = loop {
        tokio::select! {
            _ = &mut ctx.stopped => break Ok(()),
            _ = opt_notified(ctx.state.block_checkpoint.as_deref()),
                if ctx.state.block_checkpoint.is_some() && background.is_none() => {
                    background = block::start_checkpoint(&ctx.state);
                }
            _ = opt_tick(checkpoint_timer.as_mut()),
                if checkpoint_timer.is_some() && background.is_none() => {
                    background = block::start_checkpoint(&ctx.state);
                }
            _ = opt_notified(ctx.state.attachment_recovery.as_deref()),
                if ctx.state.attachment_recovery.is_some() && background.is_none() => {
                    background = block::start_attachment_recovery(&ctx.state);
                }
            _ = opt_tick(lease_prune_timer.as_mut()),
                if lease_prune_timer.is_some() => {
                    ctx.state.catalog_leases.prune_expired();
                }
            Some(done) = opt_join(background.as_mut()), if background.is_some() => {
                background = None;
                if let Err(error) = block::background_result(done) {
                    break Err(error);
                }
            }
            incoming_quic = opt_accept_quic(quic_endpoint.as_ref()),
                if quic_endpoint.is_some() => {
                    spawn_quic_connection(
                        &mut tasks,
                        &connections,
                        incoming_quic,
                        &ctx.state,
                        ctx.allow_unauthenticated_client,
                        stopping_rx.clone(),
                    );
                }
            (stream, peer_addr) = streaming::net::accept_resilient(&listener) => {
                spawn_tcp_connection(
                    &mut tasks,
                    stream,
                    peer_addr,
                    AcceptConnCtx {
                        connections: &connections,
                        shared_tls: ctx.shared_tls.as_deref(),
                        state: &ctx.state,
                        is_http_controller: ctx.is_http_controller,
                        allow_unauthenticated_client: ctx.allow_unauthenticated_client,
                        stopping: stopping_rx.clone(),
                    },
                );
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    };

    drop(listener);
    let _ = stopping_tx.send(true);
    shutdown_server_loop(
        quic_endpoint,
        tasks,
        background,
        ctx.shutdown_timeout,
        loop_result,
    )
    .await
}

fn init_quic_endpoint(
    udp_socket: Option<UdpSocket>,
    quic_tls: Option<Arc<rustls::ServerConfig>>,
    shared_quic: &ArcSwapOption<quinn::Endpoint>,
    request_timeout: Duration,
    quic_profile: quic::QuicProfile,
) -> Result<Option<quinn::Endpoint>> {
    let (Some(udp), Some(q_tls)) = (udp_socket, quic_tls) else {
        return Ok(None);
    };
    let endpoint = quic::bind_server_endpoint(udp, q_tls, request_timeout, quic_profile)?;
    shared_quic.store(Some(Arc::new(endpoint.clone())));
    Ok(Some(endpoint))
}

fn make_periodic_timer(period: Duration) -> tokio::time::Interval {
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer
}

fn spawn_quic_connection(
    tasks: &mut tokio::task::JoinSet<()>,
    connections: &Arc<Semaphore>,
    incoming: Option<quinn::Incoming>,
    state: &Arc<ServerState>,
    allow_unauthenticated_client: bool,
    stopping: watch::Receiver<bool>,
) {
    while tasks.try_join_next().is_some() {}
    let Some(incoming) = incoming else {
        return;
    };
    let Ok(permit) = connections.clone().try_acquire_owned() else {
        return;
    };
    let state = state.clone();
    tasks.spawn(async move {
        let _permit = permit;
        quic::accept_connection(incoming, state, allow_unauthenticated_client, stopping).await;
    });
}

struct AcceptConnCtx<'a> {
    connections: &'a Arc<Semaphore>,
    shared_tls: Option<&'a ArcSwap<tokio_rustls::TlsAcceptor>>,
    state: &'a Arc<ServerState>,
    is_http_controller: bool,
    allow_unauthenticated_client: bool,
    stopping: watch::Receiver<bool>,
}

fn spawn_tcp_connection(
    tasks: &mut tokio::task::JoinSet<()>,
    stream: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    ctx: AcceptConnCtx<'_>,
) {
    while tasks.try_join_next().is_some() {}
    let Ok(permit) = ctx.connections.clone().try_acquire_owned() else {
        return;
    };
    let state = ctx.state.clone();
    let acceptor = ctx.shared_tls.map(|slot| (**slot.load()).clone());
    let is_http_controller = ctx.is_http_controller;
    let allow_unauthenticated_client = ctx.allow_unauthenticated_client;
    let stopping = ctx.stopping;
    tasks.spawn(async move {
        let _permit = permit;
        serve_accepted_tcp(
            stream,
            peer_addr,
            acceptor,
            state,
            is_http_controller,
            allow_unauthenticated_client,
            stopping,
        )
        .await;
    });
}

async fn serve_accepted_tcp(
    stream: tokio::net::TcpStream,
    peer_addr: std::net::SocketAddr,
    acceptor: Option<tokio_rustls::TlsAcceptor>,
    state: Arc<ServerState>,
    is_http_controller: bool,
    allow_unauthenticated_client: bool,
    stopping: watch::Receiver<bool>,
) {
    let Some(tls) = acceptor else {
        tcp_mux::serve_connection(stream, state, None, stopping).await;
        return;
    };
    accept_tls_connection(
        stream,
        peer_addr,
        tls,
        state,
        is_http_controller,
        allow_unauthenticated_client,
        stopping,
    )
    .await;
}

async fn shutdown_server_loop(
    quic_endpoint: Option<quinn::Endpoint>,
    mut tasks: tokio::task::JoinSet<()>,
    background: Option<tokio::task::JoinHandle<Result<()>>>,
    shutdown_timeout: Duration,
    loop_result: Result<()>,
) -> Result<()> {
    if tokio::time::timeout(shutdown_timeout, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    if let Some(ep) = quic_endpoint {
        ep.close(0u32.into(), b"shutdown");
    }
    let Some(job) = background else {
        return loop_result;
    };
    let completed = block::background_result(job.await);
    loop_result.and(completed)
}

async fn opt_notified(notify: Option<&tokio::sync::Notify>) {
    match notify {
        Some(n) => n.notified().await,
        None => std::future::pending().await,
    }
}

async fn opt_tick(interval: Option<&mut tokio::time::Interval>) {
    match interval {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending().await,
    }
}

async fn opt_join<T>(
    handle: Option<&mut tokio::task::JoinHandle<T>>,
) -> Option<std::result::Result<T, tokio::task::JoinError>> {
    match handle {
        Some(h) => Some(h.await),
        None => std::future::pending().await,
    }
}

async fn opt_accept_quic(endpoint: Option<&quinn::Endpoint>) -> Option<quinn::Incoming> {
    match endpoint {
        Some(ep) => ep.accept().await,
        None => std::future::pending().await,
    }
}
