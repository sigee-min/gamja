//! `:6379` TCP/TLS RESP2/RESP3 server with bounded concurrency, `PreAuthMemoryBudget`,
//! pipelining caps, and graceful connection drain.

mod commands;
mod pipeline;
mod preauth;
mod session;

pub use preauth::{PREAUTH_MAX_REQUEST_BYTES, PREAUTH_MIN_CONN_CHARGE};

use crate::{
    auth::KvAuthVerifier,
    executor::PlaneExecutors,
    tls::{RespTlsAcceptor, verified_edge_peer},
};
use gateway_kit::plane::PlaneIsolation;
use kvstore::{KvEngine, PubSubBroker};
use model::{Error, Result};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::timeout,
};

/// Default aggregate pre-auth buffering cap across all unauthenticated RESP sockets (`1 MiB`).
pub const DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES: usize = 1024 * 1024;

/// Default maximum commands decoded and batched per read cycle (`64`).
pub const DEFAULT_MAX_PIPELINE_COMMANDS: usize = 64;

/// Default maximum pipelined request bytes buffered per connection (`1 MiB`).
pub const DEFAULT_MAX_PIPELINE_BYTES: usize = 1024 * 1024;

/// Default per-connection outbound buffer high-water mark (`256 KiB`): replies and pushed
/// frames are flushed (with backpressure) once buffered output reaches it, and the engine
/// worker stops executing a pipeline chunk once its encoded replies reach it, so buffered
/// output never exceeds this mark plus one reply.
pub const DEFAULT_MAX_OUTPUT_BUFFER_BYTES: usize = 256 * 1024;

/// Lock-free process-wide memory budget for in-flight unauthenticated RESP buffers.
#[derive(Debug)]
pub struct PreAuthMemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl PreAuthMemoryBudget {
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub fn lease(self: &Arc<Self>) -> PreAuthLease {
        PreAuthLease {
            budget: Arc::clone(self),
            reserved: 0,
        }
    }
}

/// Owned RAII reservation against a [`PreAuthMemoryBudget`]; releases remaining bytes on drop.
#[derive(Debug)]
pub struct PreAuthLease {
    budget: Arc<PreAuthMemoryBudget>,
    reserved: usize,
}

impl PreAuthLease {
    pub fn reserved(&self) -> usize {
        self.reserved
    }

    /// Resize this lease's reservation to exactly `target` bytes. Growth fails closed
    /// (returning `false`, reservation unchanged) if it would exceed the shared limit;
    /// shrinking always succeeds.
    #[must_use]
    pub fn try_resize(&mut self, target: usize) -> bool {
        if target <= self.reserved {
            self.shrink_to(target);
            return true;
        }
        let delta = target - self.reserved;
        let updated = self
            .budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(delta)
                    .filter(|&next| next <= self.budget.limit)
            });
        if updated.is_ok() {
            self.reserved = target;
            true
        } else {
            false
        }
    }

    /// Release reservation down to `target` bytes (no-op if already at or below it).
    pub fn shrink_to(&mut self, target: usize) {
        if target < self.reserved {
            let to_release = self.reserved - target;
            self.reserved = target;
            self.budget.used.fetch_sub(to_release, Ordering::AcqRel);
        }
    }

    pub fn release_all(&mut self) {
        self.shrink_to(0);
    }
}

impl Drop for PreAuthLease {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// Resource bounds applied to every accepted `:6379` RESP connection.
#[derive(Clone, Debug)]
pub struct RespServerLimits {
    pub preauth_memory_budget: Arc<PreAuthMemoryBudget>,
    pub max_pipeline_commands: usize,
    pub max_pipeline_bytes: usize,
    pub max_output_buffer_bytes: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
}

impl RespServerLimits {
    pub fn new(
        preauth_budget_bytes: usize,
        max_pipeline_commands: usize,
        max_pipeline_bytes: usize,
        handshake_timeout: Duration,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            preauth_memory_budget: Arc::new(PreAuthMemoryBudget::new(preauth_budget_bytes.max(1))),
            max_pipeline_commands: max_pipeline_commands.max(1),
            max_pipeline_bytes: max_pipeline_bytes.max(1024),
            max_output_buffer_bytes: DEFAULT_MAX_OUTPUT_BUFFER_BYTES,
            handshake_timeout,
            idle_timeout,
        }
    }
}

/// Configuration for the RESP listener and its connections.
pub struct RespServerConfig {
    pub tls: RespTlsAcceptor,
    pub limits: RespServerLimits,
}

/// Shared immutable state for the `:6379` RESP2/RESP3 TCP/TLS listener.
pub struct RespServer {
    pub(crate) engine: Arc<KvEngine>,
    pub(crate) pubsub: Arc<PubSubBroker>,
    pub(crate) auth: Arc<KvAuthVerifier>,
    pub(crate) tls: RespTlsAcceptor,
    pub(crate) limits: RespServerLimits,
    pub(crate) plane: Arc<PlaneIsolation>,
    pub(crate) executors: Arc<PlaneExecutors>,
    next_client_id: AtomicU64,
}

impl RespServer {
    pub fn new(
        engine: Arc<KvEngine>,
        pubsub: Arc<PubSubBroker>,
        auth: Arc<KvAuthVerifier>,
        config: RespServerConfig,
        plane: Arc<PlaneIsolation>,
        executors: Arc<PlaneExecutors>,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine,
            pubsub,
            auth,
            tls: config.tls,
            limits: config.limits,
            plane,
            executors,
            next_client_id: AtomicU64::new(1),
        })
    }

    pub const fn requires_tls(&self) -> bool {
        self.tls.requires_tls()
    }

    pub fn preauth_budget(&self) -> &Arc<PreAuthMemoryBudget> {
        &self.limits.preauth_memory_budget
    }

    pub fn plane(&self) -> &Arc<PlaneIsolation> {
        &self.plane
    }

    fn allocate_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Serve RESP2/RESP3 TCP/TLS connections until `stopping` fires, bounding shutdown drain.
pub async fn serve_resp(
    listener: TcpListener,
    server: Arc<RespServer>,
    max_connections: usize,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    if !server.requires_tls() && !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "direct kvstore mode is restricted to loopback; use server_tls or edge_mtls".into(),
        ));
    }

    let max_conns = max_connections.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));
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
            (stream, _) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let srv = Arc::clone(&server);
                let conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _ = stream.set_nodelay(true);
                    handle_connection(stream, srv, conn_stop).await;
                });
            }
        }
    }

    if tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        drop(conns);
        return Err(Error::ResourceExhausted(
            "RESP listener exceeded drain deadline".into(),
        ));
    }
    Ok(())
}

async fn handle_connection(
    stream: TcpStream,
    server: Arc<RespServer>,
    stopping: watch::Receiver<bool>,
) {
    let peer_ip: Option<IpAddr> = stream.peer_addr().ok().map(|a| a.ip());
    let client_id = server.allocate_client_id();

    if let Some((acceptor, require_edge_role)) = server.tls.acceptor() {
        let Ok(Ok(tls_stream)) =
            timeout(server.limits.handshake_timeout, acceptor.accept(stream)).await
        else {
            return;
        };
        if require_edge_role && !verified_edge_peer(tls_stream.get_ref().1.peer_certificates()) {
            return;
        }
        session::run_session(tls_stream, server, client_id, peer_ip, true, stopping).await;
    } else {
        session::run_session(stream, server, client_id, peer_ip, false, stopping).await;
    }
}
