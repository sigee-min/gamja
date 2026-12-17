//! `:5432` PostgreSQL v3 `pgwire` TCP listener with optional TLS (`SSLRequest`) upgrade.

pub mod auth_flow;
pub mod backend_buf;
pub mod codec;
pub mod extended;
mod frame_reader;
pub mod preauth;
pub mod session;
pub mod sql_util;
pub mod types;

pub use preauth::{
    DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES, MAX_AUTH_FRAME_BYTES, MAX_STARTUP_PACKET_BYTES,
    PgWireLimits, PreAuthBytes, PreAuthLease, PreAuthMemoryBudget,
    STARTUP_PARAM_ENTRY_OVERHEAD_BYTES, STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES,
    startup_param_entry_bytes, startup_param_map_bytes,
};

use crate::rdb::{PgTlsMode, auth::RdsIamVerifier};
use backend_buf::BackendBuf;
use codec::{StartupPacket, read_startup_packet};
use contracts::rdb::{RdbError, RdbErrorCode, RdbPort};
use gateway_kit::http::{ClusterTlsSlot, ListenerTlsAcceptor, verified_edge_peer};
use model::{Error, Result};
use preauth::run_before_deadline;
use session::{PgConnContext, run_session};
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicI32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::Instant,
};

/// Shared immutable state for the `:5432` PostgreSQL v3 listener.
pub struct PgWireServer {
    pub backend: Arc<dyn RdbPort>,
    pub iam_verifier: Arc<RdsIamVerifier>,
    pub cluster: String,
    tls: ListenerTlsAcceptor,
    pub limits: PgWireLimits,
    next_pid: AtomicI32,
}

impl PgWireServer {
    pub fn new(
        backend: Arc<dyn RdbPort>,
        iam_verifier: Arc<RdsIamVerifier>,
        cluster: impl Into<String>,
        tls_mode: PgTlsMode,
        cluster_tls: Option<ClusterTlsSlot>,
        limits: PgWireLimits,
    ) -> Result<Arc<Self>> {
        let tls = match tls_mode {
            PgTlsMode::EdgeMtls => ListenerTlsAcceptor::edge_mtls(cluster_tls, "pgwire")?,
            PgTlsMode::Direct => ListenerTlsAcceptor::PlaintextLoopback,
        };
        Ok(Arc::new(Self {
            backend,
            iam_verifier,
            cluster: cluster.into(),
            tls,
            limits,
            next_pid: AtomicI32::new(1000),
        }))
    }

    /// Returns `true` when the listener must reject plaintext startup and require TLS upgrade.
    pub fn requires_tls(&self) -> bool {
        self.tls.requires_tls()
    }

    fn conn_context(&self, peer_ip: Option<IpAddr>, is_tls: bool) -> PgConnContext {
        let (pid, secret) = self.next_backend_key();
        PgConnContext {
            backend: Arc::clone(&self.backend),
            iam_verifier: Arc::clone(&self.iam_verifier),
            preauth_memory_budget: Arc::clone(&self.limits.preauth_memory_budget),
            max_frame_bytes: self.limits.max_frame_bytes,
            frame_read_timeout: self.limits.frame_read_timeout,
            frame_memory_budget: Arc::clone(&self.limits.frame_memory_budget),
            cluster: self.cluster.clone(),
            peer_ip,
            is_tls,
            pid,
            secret,
        }
    }

    fn next_backend_key(&self) -> (i32, i32) {
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let mut raw = [0u8; 4];
        let _ = getrandom::fill(&mut raw);
        (pid, i32::from_be_bytes(raw))
    }
}

/// Serve PostgreSQL v3 TCP connections until `stopping` fires, bounding shutdown drain.
pub async fn serve_pgwire(
    listener: TcpListener,
    server: Arc<PgWireServer>,
    max_connections: usize,
    drain_timeout: Duration,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    if !server.requires_tls() && !listener.local_addr()?.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "direct pgwire mode is restricted to loopback; use edge_mtls".into(),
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
                let mut conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _ = stream.set_nodelay(true);
                    tokio::select! {
                        _ = handle_connection(stream, srv) => {}
                        _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {}
                    }
                });
            }
        }
    }

    let _ = tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn handle_connection(mut stream: TcpStream, server: Arc<PgWireServer>) {
    let peer_ip = stream.peer_addr().ok().map(|a| a.ip());
    let deadline = Instant::now() + server.limits.handshake_timeout;
    let budget = &server.limits.preauth_memory_budget;

    let Some(Ok(first)) =
        run_before_deadline(deadline, read_startup_packet(&mut stream, budget)).await
    else {
        return;
    };

    match first {
        StartupPacket::CancelRequest { .. } => {}
        StartupPacket::SslRequest => {
            if let Some((acceptor, require_edge_role)) = server.tls.acceptor() {
                let write_res = run_before_deadline(deadline, async {
                    stream.write_all(b"S").await?;
                    stream.flush().await
                })
                .await;
                if !matches!(write_res, Some(Ok(()))) {
                    return;
                }
                let Some(Ok(mut tls_stream)) =
                    run_before_deadline(deadline, acceptor.accept(stream)).await
                else {
                    return;
                };
                if require_edge_role
                    && !verified_edge_peer(tls_stream.get_ref().1.peer_certificates())
                {
                    return;
                }
                let Some(Ok(StartupPacket::Startup { params, lease })) =
                    run_before_deadline(deadline, read_startup_packet(&mut tls_stream, budget))
                        .await
                else {
                    return;
                };
                let ctx = server.conn_context(peer_ip, true);
                run_session(tls_stream, ctx, params, lease, deadline).await;
            } else {
                let write_res = run_before_deadline(deadline, async {
                    stream.write_all(b"N").await?;
                    stream.flush().await
                })
                .await;
                if !matches!(write_res, Some(Ok(()))) {
                    return;
                }
                let Some(Ok(StartupPacket::Startup { params, lease })) =
                    run_before_deadline(deadline, read_startup_packet(&mut stream, budget)).await
                else {
                    return;
                };
                let ctx = server.conn_context(peer_ip, false);
                run_session(stream, ctx, params, lease, deadline).await;
            }
        }
        StartupPacket::Startup { params, lease } => {
            if server.requires_tls() {
                drop(lease);
                reject_plaintext_startup(&mut stream, deadline).await;
                return;
            }
            let ctx = server.conn_context(peer_ip, false);
            run_session(stream, ctx, params, lease, deadline).await;
        }
    }
}

async fn reject_plaintext_startup(stream: &mut TcpStream, deadline: Instant) {
    let mut out = BackendBuf::new();
    out.reset_for_fatal_error(&RdbError::new(
        RdbErrorCode::InvalidAuthorization,
        "TLS is required for PostgreSQL connections in edge_mtls mode",
    ));
    let _ = run_before_deadline(deadline, out.flush_to(stream)).await;
    let _ = run_before_deadline(deadline, stream.shutdown()).await;
}
