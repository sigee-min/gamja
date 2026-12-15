use super::super::{ServerState, block};
use super::tls::accept_tls_connection;
use crate::rpc::tcp_mux;
use arc_swap::ArcSwap;
use model::Result;
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot, watch};

/// Reserve a loopback TCP port before peer registration without a rebind race.
pub struct PreboundListener {
    tcp: TcpListener,
    addr: SocketAddr,
}

impl PreboundListener {
    pub fn bind_loopback_ephemeral() -> Result<Self> {
        Self::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    }

    pub(super) fn bind(bind: SocketAddr) -> Result<Self> {
        let tcp = TcpListener::bind(bind)?;
        tcp.set_nonblocking(true)?;
        let addr = tcp.local_addr()?;
        Ok(Self { tcp, addr })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[cfg(test)]
    pub(crate) fn duplicate_listener(&self) -> Result<TcpListener> {
        Ok(self.tcp.try_clone()?)
    }

    pub(super) fn into_listener(self) -> TcpListener {
        self.tcp
    }
}

pub(super) struct ServerLoopParams {
    pub(super) listener: tokio::net::TcpListener,
    pub(super) shared_tls: Option<Arc<ArcSwap<tokio_rustls::TlsAcceptor>>>,
    pub(super) state: Arc<ServerState>,
    pub(super) stopped: oneshot::Receiver<()>,
    pub(super) shutdown_timeout: Duration,
    pub(super) checkpoint_interval: Option<Duration>,
    pub(super) has_catalog: bool,
    pub(super) is_http_controller: bool,
    pub(super) allow_unauthenticated_client: bool,
}

pub(super) fn spawn_server_thread(
    runtime: tokio::runtime::Runtime,
    params: ServerLoopParams,
) -> Result<thread::JoinHandle<Result<()>>> {
    Ok(thread::Builder::new()
        .name("gamja-rpc-owner".into())
        .spawn(move || {
            let timeout = params.shutdown_timeout;
            let result = runtime.block_on(run_server_loop(params));
            runtime.shutdown_timeout(timeout);
            result
        })?)
}

async fn run_server_loop(mut ctx: ServerLoopParams) -> Result<()> {
    let listener = ctx.listener;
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
    shutdown_server_loop(tasks, background, ctx.shutdown_timeout, loop_result).await
}

fn make_periodic_timer(period: Duration) -> tokio::time::Interval {
    let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    timer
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
