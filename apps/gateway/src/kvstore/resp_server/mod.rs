//! `:6379` TCP/TLS RESP2/RESP3 server with bounded concurrency, `ByteBudget`,
//! pipelining caps, and graceful connection drain.

mod commands;
mod pipeline;
mod preauth;
mod session;

pub use preauth::PREAUTH_MIN_CONN_CHARGE;

use crate::kvstore::{auth::KvAuthVerifier, executor::PlaneExecutors};
use gateway_kit::{
    ByteBudget,
    http::{ListenerTlsAcceptor, verified_edge_peer},
    plane::PlaneIsolation,
};
use kvstore::{KvEngine, PubSubBroker};
use model::{Error, Result};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};

/// Default aggregate pre-auth buffering cap across all unauthenticated RESP sockets (`1 MiB`).
pub(crate) const DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES: usize = 1024 * 1024;

/// Default maximum commands decoded and batched per read cycle (`64`).
pub(crate) const DEFAULT_MAX_PIPELINE_COMMANDS: usize = 64;

/// Default maximum pipelined request bytes buffered per connection (`1 MiB`).
pub(crate) const DEFAULT_MAX_PIPELINE_BYTES: usize = 1024 * 1024;

/// Default per-connection outbound buffer high-water mark (`256 KiB`): replies and pushed
/// frames are flushed (with backpressure) once buffered output reaches it, and the engine
/// worker stops executing a pipeline chunk once its encoded replies reach it, so buffered
/// output never exceeds this mark plus one reply.
const DEFAULT_MAX_OUTPUT_BUFFER_BYTES: usize = 256 * 1024;

/// Resource bounds applied to every accepted `:6379` RESP connection.
#[derive(Clone, Debug)]
pub(crate) struct RespServerLimits {
    pub(crate) preauth_memory_budget: Arc<ByteBudget>,
    pub(crate) max_pipeline_commands: usize,
    pub(crate) max_pipeline_bytes: usize,
    pub(crate) max_output_buffer_bytes: usize,
    pub(crate) handshake_timeout: Duration,
    pub(crate) idle_timeout: Duration,
}

impl RespServerLimits {
    pub(crate) fn new(
        preauth_budget_bytes: usize,
        max_pipeline_commands: usize,
        max_pipeline_bytes: usize,
        handshake_timeout: Duration,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            preauth_memory_budget: Arc::new(ByteBudget::new(preauth_budget_bytes.max(1))),
            max_pipeline_commands: max_pipeline_commands.max(1),
            max_pipeline_bytes: max_pipeline_bytes.max(1024),
            max_output_buffer_bytes: DEFAULT_MAX_OUTPUT_BUFFER_BYTES,
            handshake_timeout,
            idle_timeout,
        }
    }
}

/// Shared immutable state for the `:6379` RESP2/RESP3 TCP/TLS listener.
pub(crate) struct RespServer {
    pub(crate) engine: Arc<KvEngine>,
    pub(crate) pubsub: Arc<PubSubBroker>,
    pub(crate) auth: Arc<KvAuthVerifier>,
    pub(crate) tls: ListenerTlsAcceptor,
    pub(crate) limits: RespServerLimits,
    pub(crate) plane: Arc<PlaneIsolation>,
    pub(crate) executors: Arc<PlaneExecutors>,
    next_client_id: AtomicU64,
}

impl RespServer {
    pub(crate) fn new(
        engine: Arc<KvEngine>,
        pubsub: Arc<PubSubBroker>,
        auth: Arc<KvAuthVerifier>,
        tls: ListenerTlsAcceptor,
        limits: RespServerLimits,
        plane: Arc<PlaneIsolation>,
        executors: Arc<PlaneExecutors>,
    ) -> Arc<Self> {
        Arc::new(Self {
            engine,
            pubsub,
            auth,
            tls,
            limits,
            plane,
            executors,
            next_client_id: AtomicU64::new(1),
        })
    }

    pub(crate) const fn requires_tls(&self) -> bool {
        self.tls.requires_tls()
    }

    pub(crate) fn preauth_budget(&self) -> &Arc<ByteBudget> {
        &self.limits.preauth_memory_budget
    }

    fn allocate_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Serve RESP2/RESP3 TCP/TLS connections until `stopping` fires, bounding shutdown drain.
pub(crate) async fn serve_resp(
    listener: TcpListener,
    server: Arc<RespServer>,
    max_connections: usize,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    if !server.requires_tls() && !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "direct kvstore mode is restricted to loopback; use server_tls or edge_mtls".into(),
        ));
    }
    if !gateway_kit::http::serve_tcp_connections(
        listener,
        max_connections,
        drain_timeout,
        stopping,
        move |stream, _peer, conn_stop| {
            let srv = Arc::clone(&server);
            async move {
                let _ = stream.set_nodelay(true);
                handle_connection(stream, srv, conn_stop).await;
            }
        },
    )
    .await
    {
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
