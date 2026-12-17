use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

/// Backoff duration applied after resource-exhaustion or non-transient accept errors.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Socket abstraction for applying low-latency TCP options across `tokio` and `std` streams.
pub trait LowLatencyTcpStream {
    /// Enable or disable `TCP_NODELAY` (Nagle's algorithm).
    fn set_tcp_nodelay(&self, nodelay: bool) -> std::io::Result<()>;
}

impl LowLatencyTcpStream for TcpStream {
    #[inline]
    fn set_tcp_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        self.set_nodelay(nodelay)
    }
}

impl LowLatencyTcpStream for std::net::TcpStream {
    #[inline]
    fn set_tcp_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        self.set_nodelay(nodelay)
    }
}

/// Apply low-latency socket tuning (`TCP_NODELAY`) to an accepted or dialed TCP stream.
#[inline]
pub fn configure_low_latency_tcp<S: LowLatencyTcpStream + ?Sized>(
    stream: &S,
) -> std::io::Result<()> {
    stream.set_tcp_nodelay(true)
}

/// Classification of a TCP `accept()` failure for resilient server loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcceptErrorAction {
    /// Transient per-connection error (e.g. client RST before accept); retry immediately.
    RetryImmediate,
    /// Resource-pressure or OS-level error (e.g. `EMFILE`/`ENFILE`); sleep briefly before retrying.
    Backoff,
}

/// Classify a TCP `accept()` `std::io::Error` into immediate retry vs short backoff.
fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    match err.kind() {
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::Interrupted => AcceptErrorAction::RetryImmediate,
        _ => AcceptErrorAction::Backoff,
    }
}

/// Accept a TCP connection without propagating transient socket errors or `TCP_NODELAY`
/// failures caused by abrupt peer resets, keeping server accept loops alive.
pub async fn accept_resilient(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        // Canonical resilient accept wrapper; all other TCP accept loops must call accept_resilient.
        #[allow(clippy::disallowed_methods)]
        match listener.accept().await {
            Ok((stream, peer)) => {
                if configure_low_latency_tcp(&stream).is_err() {
                    continue;
                }
                return (stream, peer);
            }
            Err(err) => match classify_accept_error(&err) {
                AcceptErrorAction::RetryImmediate => continue,
                AcceptErrorAction::Backoff => tokio::time::sleep(ACCEPT_BACKOFF).await,
            },
        }
    }
}

