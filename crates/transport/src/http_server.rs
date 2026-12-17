//! Hardened Hyper HTTP/1.1 server connection builder defaults and graceful-stop helper.

use hyper::server::conn::http1;
use hyper_util::rt::TokioTimer;
use std::time::Duration;
use tokio::sync::watch;

/// Default maximum HTTP/1.1 header read timeout before closing a slowloris connection.
pub const DEFAULT_HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum HTTP/1.1 read buffer size (64 KiB), bounding per-connection header memory.
pub const DEFAULT_HTTP1_MAX_BUF_SIZE: usize = 64 * 1024;

/// Default maximum number of HTTP/1.1 headers accepted per request.
pub const DEFAULT_HTTP1_MAX_HEADERS: usize = 64;

/// Compact HTTP/1.1 read buffer cap (16 KiB) for control-plane and JSON API listeners.
pub const COMPACT_HTTP1_MAX_BUF_SIZE: usize = 16 * 1024;

/// Compact HTTP/1.1 header count cap (32) for control-plane and JSON API listeners.
pub const COMPACT_HTTP1_MAX_HEADERS: usize = 32;

/// Return a hardened [`http1::Builder`] pre-configured with [`TokioTimer`],
/// [`DEFAULT_HTTP1_HEADER_READ_TIMEOUT`], [`DEFAULT_HTTP1_MAX_BUF_SIZE`],
/// `max_header_size(DEFAULT_HTTP1_MAX_BUF_SIZE)`, and [`DEFAULT_HTTP1_MAX_HEADERS`].
///
/// Callers may further customize `keep_alive`, `header_read_timeout`, `max_buf_size`,
/// `max_header_size`, or `max_headers` on the returned builder.
pub fn hardened_http1_builder() -> http1::Builder {
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(DEFAULT_HTTP1_HEADER_READ_TIMEOUT)
        .max_buf_size(DEFAULT_HTTP1_MAX_BUF_SIZE)
        .max_header_size(DEFAULT_HTTP1_MAX_BUF_SIZE)
        .max_headers(DEFAULT_HTTP1_MAX_HEADERS);
    builder
}

/// Return a hardened [`http1::Builder`] tuned for single-request control-plane/API
/// listeners (`keep_alive(false)`, 16 KiB buffer & header cap, 32 header cap, 10s header timeout).
pub fn hardened_http1_api_builder() -> http1::Builder {
    let mut builder = hardened_http1_builder();
    builder
        .keep_alive(false)
        .max_buf_size(COMPACT_HTTP1_MAX_BUF_SIZE)
        .max_header_size(COMPACT_HTTP1_MAX_BUF_SIZE)
        .max_headers(COMPACT_HTTP1_MAX_HEADERS);
    builder
}

/// Wait until a graceful-shutdown `watch` channel transitions to `true` (or its sender drops).
pub async fn wait_for_shutdown_signal(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    while stop.changed().await.is_ok() {
        if *stop.borrow_and_update() {
            return;
        }
    }
}

