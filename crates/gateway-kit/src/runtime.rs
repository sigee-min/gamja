//! Tokio runtime construction, OS shutdown signal handling, and async/sync gateway runners.

use crate::config::GatewayConfig;
use model::{Error, JitterSchedule, Result, env};
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
};

pub(crate) const DEFAULT_IO_WORKER_MIN: usize = 2;
pub(crate) const DEFAULT_IO_WORKER_MAX: usize = 16;
pub(crate) const ENV_IO_WORKER_MAX: usize = 64;

/// Compute the CPU-aware default Tokio multi-thread I/O worker count.
///
/// Defaults to `std::thread::available_parallelism().clamp(2, 16)` (falling back to `2` when
/// unavailable) and honors a valid `GAMJA_IO_WORKER_THREADS` override (`>= 1`, clamped to `1..=64`).
pub fn default_io_worker_threads() -> usize {
    resolve_io_worker_threads(std::env::var(env::IO_WORKER_THREADS).ok().as_deref())
}

pub(crate) fn resolve_io_worker_threads(env_override: Option<&str>) -> usize {
    if let Some(raw) = env_override.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(parsed) = raw.parse::<usize>()
        && parsed >= 1
    {
        return parsed.clamp(1, ENV_IO_WORKER_MAX);
    }
    std::thread::available_parallelism()
        .map_or(DEFAULT_IO_WORKER_MIN, |n| n.get())
        .clamp(DEFAULT_IO_WORKER_MIN, DEFAULT_IO_WORKER_MAX)
}

/// Multi-thread Tokio runtime configuration for async stateless gateways.
#[derive(Clone, Copy, Debug)]
pub enum GatewayRuntime {
    MultiThread {
        worker_threads: usize,
        max_blocking_workers: Option<usize>,
        thread_keep_alive: Option<Duration>,
        shutdown_timeout: Duration,
    },
}

impl GatewayRuntime {
    /// Multi-thread Tokio runtime matching `gamja-console`.
    pub const fn multi_thread(worker_threads: usize) -> Self {
        Self::MultiThread {
            worker_threads,
            max_blocking_workers: None,
            thread_keep_alive: None,
            shutdown_timeout: Duration::from_secs(10),
        }
    }

    /// Multi-thread Tokio runtime with explicit I/O worker and blocking-pool limits.
    pub const fn multi_thread_with_blocking(
        worker_threads: usize,
        max_blocking_workers: Option<usize>,
    ) -> Self {
        Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            thread_keep_alive: None,
            shutdown_timeout: Duration::from_secs(10),
        }
    }

    /// Configure the idle keep-alive duration for blocking pool threads.
    pub const fn with_thread_keep_alive(self, keep_alive: Duration) -> Self {
        let Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            shutdown_timeout,
            ..
        } = self;
        Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            thread_keep_alive: Some(keep_alive),
            shutdown_timeout,
        }
    }

    /// CPU-aware multi-thread Tokio runtime using [`default_io_worker_threads`].
    pub fn auto_multi_thread(max_blocking_workers: Option<usize>) -> Self {
        Self::multi_thread_with_blocking(default_io_worker_threads(), max_blocking_workers)
    }

    /// Build a multi-thread runtime from optional explicit I/O worker count and blocking pool cap.
    pub fn from_io_limits(io_worker_threads: Option<usize>, max_blocking_workers: usize) -> Self {
        match io_worker_threads {
            Some(workers) => Self::multi_thread_with_blocking(workers, Some(max_blocking_workers)),
            None => Self::auto_multi_thread(Some(max_blocking_workers)),
        }
    }

    /// Configured Tokio I/O worker thread count.
    pub const fn worker_threads(&self) -> usize {
        let Self::MultiThread { worker_threads, .. } = *self;
        worker_threads
    }

    /// Optional Tokio blocking worker cap.
    pub const fn max_blocking_workers(&self) -> Option<usize> {
        let Self::MultiThread {
            max_blocking_workers,
            ..
        } = *self;
        max_blocking_workers
    }

    /// Optional idle keep-alive duration for Tokio blocking pool threads.
    pub const fn thread_keep_alive(&self) -> Option<Duration> {
        let Self::MultiThread {
            thread_keep_alive, ..
        } = *self;
        thread_keep_alive
    }

    pub(crate) fn shutdown_timeout(self) -> Duration {
        let Self::MultiThread {
            shutdown_timeout, ..
        } = self;
        shutdown_timeout
    }

    pub(crate) fn build(self) -> Result<tokio::runtime::Runtime> {
        let Self::MultiThread {
            worker_threads,
            max_blocking_workers,
            thread_keep_alive,
            ..
        } = self;
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(worker_threads.max(1));
        if let Some(workers) = max_blocking_workers {
            builder.max_blocking_threads(workers.max(1));
        }
        if let Some(keep_alive) = thread_keep_alive {
            builder.thread_keep_alive(keep_alive);
        }
        builder.enable_all();
        builder.build().map_err(Error::Io)
    }
}

/// Wait asynchronously for `SIGINT` (Ctrl-C) or `SIGTERM` (on Unix).
pub async fn wait_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = terminate.recv() => Ok(()),
            res = tokio::signal::ctrl_c() => res.map_err(Error::Io),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.map_err(Error::Io)
    }
}

/// Run an async gateway lifecycle: build runtime, start node, await shutdown signal, drain node.
pub fn run_async_gateway<N, Start, StartFut, Shutdown, ShutFut>(
    runtime_spec: GatewayRuntime,
    start: Start,
    shutdown: Shutdown,
) -> Result<()>
where
    Start: FnOnce() -> StartFut,
    StartFut: Future<Output = Result<N>>,
    Shutdown: FnOnce(N) -> ShutFut,
    ShutFut: Future<Output = Result<()>>,
{
    let runtime = runtime_spec.build()?;
    let result = runtime.block_on(async move {
        let node = start().await?;
        let signal_result = wait_shutdown_signal().await;
        let drain_result = shutdown(node).await;
        signal_result.and(drain_result)
    });
    runtime.shutdown_timeout(runtime_spec.shutdown_timeout());
    result
}

/// Run an async gateway lifecycle that also monitors an unexpected listener/node exit future.
pub fn run_async<N, Start, StartFut, WaitExit, ExitFut, Shutdown, ShutFut>(
    runtime_spec: GatewayRuntime,
    start: Start,
    wait_exit: WaitExit,
    shutdown: Shutdown,
) -> Result<()>
where
    Start: FnOnce() -> StartFut,
    StartFut: Future<Output = Result<N>>,
    WaitExit: FnOnce(&mut N) -> ExitFut,
    ExitFut: Future<Output = Result<()>>,
    Shutdown: FnOnce(N) -> ShutFut,
    ShutFut: Future<Output = Result<()>>,
{
    let runtime = runtime_spec.build()?;
    let result = runtime.block_on(async move {
        let signal = wait_shutdown_signal();
        tokio::pin!(signal);
        let mut node = tokio::select! {
            biased;
            res = &mut signal => return res,
            res = start() => res?,
        };
        let signal_result = tokio::select! {
            biased;
            res = &mut signal => res,
            res = wait_exit(&mut node) => res,
        };
        let drain_result = shutdown(node).await;
        signal_result.and(drain_result)
    });
    runtime.shutdown_timeout(runtime_spec.shutdown_timeout());
    result
}

/// Run a synchronous/blocking-node gateway lifecycle (e.g. `gamja-gw-nfs`), awaiting
/// OS shutdown signals on a lightweight single-threaded runtime before draining the node.
pub fn run_sync_gateway<N, Start, Shutdown>(start: Start, shutdown: Shutdown) -> Result<()>
where
    Start: FnOnce() -> Result<N>,
    Shutdown: FnOnce(N) -> Result<()>,
{
    let node = start()?;
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            let _ = shutdown(node);
            return Err(err.into());
        }
    };
    let signal_result = runtime.block_on(wait_shutdown_signal());
    runtime.shutdown_timeout(Duration::from_secs(5));
    let shutdown_result = shutdown(node);
    signal_result.and(shutdown_result)
}

/// Emit the canonical structured `"ready"` startup log line for a gateway daemon.
pub fn log_gateway_ready(
    service: &str,
    endpoint_label: &str,
    endpoint_addr: &SocketAddr,
    metrics_addr: Option<SocketAddr>,
) {
    model::log::info(
        service,
        "ready",
        &[
            model::log::Field::display(endpoint_label, endpoint_addr),
            model::log::Field::debug("metrics", &metrics_addr),
        ],
    );
}

/// Future resolving with [`Error::ResourceExhausted`] if a gateway's listener stops unexpectedly.
pub fn listener_exit_future(
    exited: Option<oneshot::Receiver<()>>,
    msg: &'static str,
) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
    Box::pin(async move {
        match exited {
            Some(rx) => {
                let _ = rx.await;
            }
            None => std::future::pending::<()>().await,
        }
        Err(Error::ResourceExhausted(msg.into()))
    })
}

/// Lifecycle contract for an async stateless gateway node driven by [`serve_async_gateway`].
pub trait AsyncGateway: Sized {
    type Config: GatewayConfig;
    const SERVICE_NAME: &'static str;
    const ENDPOINT_LABEL: &'static str;

    /// Construct the Tokio runtime settings for `config`.
    fn runtime(config: &Self::Config) -> GatewayRuntime;

    /// Start the gateway node and bind its listeners.
    fn start(config: Self::Config) -> impl Future<Output = Result<Self>> + Send;

    /// Primary protocol listener address reported in the startup log.
    fn endpoint_addr(&self) -> SocketAddr;

    /// Optional Prometheus/probe HTTP listener address reported in the startup log.
    fn metrics_addr(&self) -> Option<SocketAddr>;

    /// Optional future resolving if the primary listener exits before shutdown.
    fn exit_future(&mut self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(std::future::pending())
    }

    /// Gracefully drain and shut down the gateway node.
    fn shutdown(self) -> impl Future<Output = Result<()>> + Send;
}

/// Blocking CLI entrypoint for any [`AsyncGateway`]: build runtime, start, log ready, await exit/signal, drain.
pub fn serve_async_gateway<G: AsyncGateway>(config: G::Config) -> Result<()> {
    let runtime = G::runtime(&config);
    run_async(
        runtime,
        || async move {
            let node = G::start(config).await?;
            let endpoint = node.endpoint_addr();
            let metrics = node.metrics_addr();
            log_gateway_ready(G::SERVICE_NAME, G::ENDPOINT_LABEL, &endpoint, metrics);
            Ok(node)
        },
        G::exit_future,
        G::shutdown,
    )
}

/// Lifecycle contract for a synchronous/blocking-node gateway driven by [`serve_sync_gateway`].
pub trait SyncGateway: Sized {
    type Config: GatewayConfig;
    const SERVICE_NAME: &'static str;
    const ENDPOINT_LABEL: &'static str;

    /// Start the gateway node and bind its listeners.
    fn start(config: Self::Config) -> Result<Self>;

    /// Primary protocol listener address reported in the startup log.
    fn endpoint_addr(&self) -> SocketAddr;

    /// Optional Prometheus/probe HTTP listener address reported in the startup log.
    fn metrics_addr(&self) -> Option<SocketAddr>;

    /// Gracefully drain and shut down the gateway node.
    fn shutdown(self) -> Result<()>;
}

/// Blocking CLI entrypoint for any [`SyncGateway`]: start, log ready, await OS signal, drain.
pub fn serve_sync_gateway<G: SyncGateway>(config: G::Config) -> Result<()> {
    run_sync_gateway(
        || {
            let node = G::start(config)?;
            let endpoint = node.endpoint_addr();
            let metrics = node.metrics_addr();
            log_gateway_ready(G::SERVICE_NAME, G::ENDPOINT_LABEL, &endpoint, metrics);
            Ok(node)
        },
        G::shutdown,
    )
}

async fn spawn_blocking_policy<T, F>(context: &'static str, is_mutation: bool, op: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(op).await {
        Ok(res) => res,
        Err(join_err) => {
            let kind = if join_err.is_cancelled() {
                "cancelled"
            } else {
                "panicked"
            };
            let msg = format!("{context}: worker {kind}");
            if is_mutation {
                Err(Error::outcome_unknown(msg))
            } else {
                Err(Error::ResourceExhausted(msg.into()))
            }
        }
    }
}

/// Execute a read-only blocking operation on Tokio's blocking thread pool.
///
/// Maps worker `JoinError` (panic or cancellation) to retryable [`Error::ResourceExhausted`].
pub async fn spawn_blocking_read<T, F>(context: &'static str, op: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    spawn_blocking_policy(context, false, op).await
}

/// Execute a mutating blocking operation on Tokio's blocking thread pool.
///
/// Maps worker `JoinError` (panic or cancellation) fail-closed to [`Error::OutcomeUnknown`]
/// (never retryable [`Error::ResourceExhausted`]).
pub async fn spawn_blocking_mutation<T, F>(context: &'static str, op: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    spawn_blocking_policy(context, true, op).await
}

/// Spawn a periodic background task that runs `tick` on Tokio's blocking thread pool,
/// logs transient errors via structured [`model::log::warn`] while preserving last-known state,
/// and exits cooperatively as soon as `stopping` becomes `true` (or its sender is dropped).
pub fn spawn_periodic_blocking_task<F>(
    component: &'static str,
    task_name: &'static str,
    interval: Duration,
    stopping: watch::Receiver<bool>,
    tick: F,
) -> JoinHandle<()>
where
    F: Fn() -> Result<()> + Send + Sync + 'static,
{
    spawn_periodic_blocking_task_with_schedule(
        component,
        task_name,
        JitterSchedule::new_default(interval),
        stopping,
        tick,
    )
}

fn spawn_periodic_blocking_task_with_schedule<F>(
    component: &'static str,
    task_name: &'static str,
    mut schedule: JitterSchedule,
    mut stopping: watch::Receiver<bool>,
    tick: F,
) -> JoinHandle<()>
where
    F: Fn() -> Result<()> + Send + Sync + 'static,
{
    let tick = Arc::new(tick);
    tokio::spawn(async move {
        let mut first_wait = true;
        loop {
            if *stopping.borrow() {
                break;
            }
            let tick_fn = Arc::clone(&tick);
            if let Err(err) =
                spawn_blocking_read("periodic background sync worker", move || tick_fn()).await
            {
                model::log::warn(
                    component,
                    "periodic background sync failed; preserving last-known state",
                    &[
                        model::log::Field::display("task", &task_name),
                        model::log::Field::display("error", &err),
                    ],
                );
            }
            if *stopping.borrow() {
                break;
            }
            let wait_dur = next_periodic_wait(&mut schedule, &mut first_wait);
            tokio::select! {
                biased;
                changed = stopping.changed() => {
                    if changed.is_err() || *stopping.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(wait_dur) => {}
            }
        }
    })
}

fn next_periodic_wait(schedule: &mut JitterSchedule, first_wait: &mut bool) -> Duration {
    if *first_wait {
        *first_wait = false;
        schedule.initial_phase()
    } else {
        schedule.next_bounded_interval()
    }
}

