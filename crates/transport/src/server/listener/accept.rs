use super::super::ServerState;
#[cfg(feature = "block")]
use super::super::block;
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
    let mut background: Option<tokio::task::JoinHandle<Result<()>>> = None;
    let mut checkpoint_timer = ctx.checkpoint_interval.map(make_periodic_timer);
    let mut lease_prune_timer = ctx
        .has_catalog
        .then(|| make_periodic_timer(Duration::from_secs(5)));

    let loop_result = loop {
        tokio::select! {
            _ = &mut ctx.stopped => break Ok(()),
            Some(job) = next_background_job(&ctx.state, checkpoint_timer.as_mut()),
                if background.is_none() => {
                    background = Some(job);
                }
            _ = opt_tick(lease_prune_timer.as_mut()),
                if lease_prune_timer.is_some() => {
                    ctx.state.catalog_leases.prune_expired();
                }
            Some(done) = opt_join(background.as_mut()), if background.is_some() => {
                background = None;
                if let Err(error) = finish_background(done) {
                    break Err(error);
                }
            }
            (stream, peer_addr) = streaming::net::accept_resilient(&listener) => {
                while tasks.try_join_next().is_some() {}
                if let Ok(permit) = connections.clone().try_acquire_owned() {
                    let state = ctx.state.clone();
                    let acceptor = ctx.shared_tls.as_deref().map(|slot| (**slot.load()).clone());
                    let is_http = ctx.is_http_controller;
                    let allow_unauth = ctx.allow_unauthenticated_client;
                    let stopping = stopping_rx.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        match acceptor {
                            Some(tls) => {
                                accept_tls_connection(
                                    stream, peer_addr, tls, state, is_http, allow_unauth, stopping,
                                )
                                .await;
                            }
                            None => tcp_mux::serve_connection(stream, state, None, stopping).await,
                        }
                    });
                }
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
    loop_result.and(finish_background(job.await))
}

type BgJoin = std::result::Result<Result<()>, tokio::task::JoinError>;
#[cfg(not(feature = "block"))]
fn finish_background(_: BgJoin) -> Result<()> {
    Ok(())
}
#[cfg(not(feature = "block"))]
async fn next_background_job(
    _: &Arc<ServerState>,
    _: Option<&mut tokio::time::Interval>,
) -> Option<tokio::task::JoinHandle<Result<()>>> {
    std::future::pending().await
}
crate::cfg_items! {
    feature = "block" => {
        fn finish_background(done: BgJoin) -> Result<()> {
            block::background_result(done)
        }
        async fn opt_notified(notify: Option<&tokio::sync::Notify>) {
            match notify {
                Some(n) => n.notified().await,
                None => std::future::pending().await,
            }
        }
        async fn next_background_job(
            state: &Arc<ServerState>,
            timer: Option<&mut tokio::time::Interval>,
        ) -> Option<tokio::task::JoinHandle<Result<()>>> {
            let (ckpt, recov) = (
                state.block_checkpoint.as_deref(),
                state.attachment_recovery.as_deref(),
            );
            let has_timer = timer.is_some();
            if ckpt.is_none() && !has_timer && recov.is_none() {
                return std::future::pending().await;
            }
            tokio::select! {
                _ = opt_notified(ckpt), if ckpt.is_some() => block::start_checkpoint(state),
                _ = opt_tick(timer), if has_timer => block::start_checkpoint(state),
                _ = opt_notified(recov), if recov.is_some() => block::start_attachment_recovery(state),
            }
        }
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
