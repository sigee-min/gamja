//! Bounded HTTP/2 server tuning presets, hardened HTTP/1.1 and HTTP/2 Hyper builder factories,
//! and RFC 9113 §8.3.1 `:authority` -> `Host` header normalization for SigV4 and front-door parity.

use http::{HeaderValue, Request, StatusCode, Version, header};
use hyper::server::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::watch,
};

pub(super) const H2_CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const H2_FRAME_HEADER_LEN: usize = 9;
const H2_FRAME_TYPE_SETTINGS: u8 = 0x04;
const H2_FLAG_ACK: u8 = 0x01;
/// RFC 9113 §4.2 initial default `SETTINGS_MAX_FRAME_SIZE` before server SETTINGS are received.
const H2_MAX_INITIAL_SETTINGS_PAYLOAD: usize = 16_384;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DetectedProtocol {
    Http1,
    Http2,
}

/// IO wrapper that replays already-read protocol startup bytes (preface + initial SETTINGS frame)
/// before delegating directly to the underlying stream and releasing the prefix buffer.
pub(super) struct PrefixedIo<I> {
    prefix: Vec<u8>,
    pos: usize,
    inner: I,
}

impl<I> PrefixedIo<I> {
    pub(super) fn new(prefix: Vec<u8>, inner: I) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for PrefixedIo<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Read and validate the client's mandatory initial HTTP/2 SETTINGS frame (RFC 9113 §3.4 & §6.5)
/// immediately following the 24-byte preface magic, returning `magic || settings_header || payload`.
async fn read_h2_initial_settings_frame<I: AsyncRead + Unpin>(stream: &mut I) -> Option<Vec<u8>> {
    let mut hdr = [0u8; H2_FRAME_HEADER_LEN];
    stream.read_exact(&mut hdr).await.ok()?;

    let payload_len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;

    if frame_type != H2_FRAME_TYPE_SETTINGS
        || (flags & H2_FLAG_ACK) != 0
        || stream_id != 0
        || payload_len > H2_MAX_INITIAL_SETTINGS_PAYLOAD
        || !payload_len.is_multiple_of(6)
    {
        return None;
    }

    let mut prefix =
        Vec::with_capacity(H2_CLIENT_PREFACE.len() + H2_FRAME_HEADER_LEN + payload_len);
    prefix.extend_from_slice(H2_CLIENT_PREFACE);
    prefix.extend_from_slice(&hdr);
    if payload_len > 0 {
        let payload_start = prefix.len();
        prefix.resize(payload_start + payload_len, 0);
        stream.read_exact(&mut prefix[payload_start..]).await.ok()?;
    }
    Some(prefix)
}

/// Read under `deadline` to validate the 24-byte HTTP/2 client preface and complete initial
/// SETTINGS frame. When `allow_http1` is `true`, a non-matching prefix is returned as
/// [`DetectedProtocol::Http1`] instead of closing the connection.
pub(super) async fn read_startup_bounded<I: AsyncRead + Unpin>(
    stream: &mut I,
    deadline: Duration,
    conn_stop: &mut watch::Receiver<bool>,
    allow_http1: bool,
) -> Option<(DetectedProtocol, Vec<u8>)> {
    tokio::select! {
        biased;
        _ = transport::wait_for_shutdown_signal(conn_stop) => None,
        res = tokio::time::timeout(deadline, async {
            let mut buf = [0u8; H2_CLIENT_PREFACE.len()];
            let mut filled = 0usize;
            while filled < H2_CLIENT_PREFACE.len() {
                let n = stream.read(&mut buf[filled..]).await.ok()?;
                if n == 0 {
                    return None;
                }
                filled += n;
                if buf[..filled] != H2_CLIENT_PREFACE[..filled] {
                    return allow_http1
                        .then(|| (DetectedProtocol::Http1, buf[..filled].to_vec()));
                }
            }
            let prefix = read_h2_initial_settings_frame(stream).await?;
            Some((DetectedProtocol::Http2, prefix))
        }) => res.ok().flatten(),
    }
}

/// OOM-proof HTTP/2 flow-control and frame bounds for gateway containers.
///
/// Both canonical presets ([`Self::streaming`] and [`Self::api`]) explicitly disable
/// `adaptive_window` (`false`) so per-connection and per-stream receive buffers stay
/// strictly bounded on 128–192 MiB stateless gateway pods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http2Tuning {
    pub initial_stream_window_size: u32,
    pub initial_connection_window_size: u32,
    pub max_frame_size: u32,
    pub max_concurrent_streams: u32,
    pub max_header_list_size: u32,
    pub keep_alive_interval: Option<Duration>,
    pub keep_alive_timeout: Duration,
    pub adaptive_window: bool,
}

impl Http2Tuning {
    /// Bounded HTTP/2 preset for bulk streaming gateways (`gw-s3`, `gw-registry`, `gw-webdav`).
    pub const fn streaming() -> Self {
        Self {
            initial_stream_window_size: 1_048_576,
            initial_connection_window_size: 4_194_304,
            max_frame_size: 65_536,
            max_concurrent_streams: 64,
            max_header_list_size: 65_536,
            keep_alive_interval: Some(Duration::from_secs(20)),
            keep_alive_timeout: Duration::from_secs(10),
            adaptive_window: false,
        }
    }

    /// Bounded HTTP/2 preset for control/API gateways (`gw-table`, `gw-sqs`, `gw-rdb`,
    /// `gw-function`, `id-vault`, `console`, `autopilot`).
    pub const fn api() -> Self {
        Self {
            initial_stream_window_size: 262_144,
            initial_connection_window_size: 2_097_152,
            max_frame_size: 16_384,
            max_concurrent_streams: 128,
            max_header_list_size: 32_768,
            keep_alive_interval: Some(Duration::from_secs(20)),
            keep_alive_timeout: Duration::from_secs(10),
            adaptive_window: false,
        }
    }
}

impl Default for Http2Tuning {
    fn default() -> Self {
        Self::api()
    }
}

pub(super) fn build_http1_builder(header_timeout: Duration) -> http1::Builder {
    let mut builder = transport::hardened_http1_builder();
    builder.keep_alive(true).header_read_timeout(header_timeout);
    builder
}

pub(super) fn build_http2_builder(tuning: &Http2Tuning) -> http2::Builder<TokioExecutor> {
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .adaptive_window(tuning.adaptive_window)
        .initial_stream_window_size(Some(tuning.initial_stream_window_size))
        .initial_connection_window_size(Some(tuning.initial_connection_window_size))
        .max_frame_size(Some(tuning.max_frame_size))
        .max_concurrent_streams(Some(tuning.max_concurrent_streams))
        .max_header_list_size(tuning.max_header_list_size)
        .keep_alive_interval(tuning.keep_alive_interval)
        .keep_alive_timeout(tuning.keep_alive_timeout);
    builder
}

/// RFC 9113 §8.3.1 `:authority` -> `Host` normalizer for HTTP/2 requests.
///
/// Guarantees 100% parity with HTTP/1.1 `Host`-based verifiers (SigV4, edge forwarded trust,
/// `CsrfOriginGuard`, `s3s`, `dav-server`) while failing closed against host smuggling:
/// - No-op for non-HTTP/2 requests.
/// - Rejects duplicate `Host` headers with `400 Bad Request`.
/// - Rejects `:authority` containing deprecated userinfo (`@`) with `400 Bad Request`.
/// - If `Host` is absent and `:authority` is present, injects `Host: <authority>`.
/// - If both `Host` and `:authority` are present and differ case-insensitively,
///   rejects with `400 Bad Request`.
pub(super) fn normalize_h2_authority_host<B>(
    req: &mut Request<B>,
) -> std::result::Result<(), StatusCode> {
    if req.version() != Version::HTTP_2 {
        return Ok(());
    }

    let mut host_values = req.headers().get_all(header::HOST).iter();
    let first_host = host_values.next();
    if host_values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let authority = req.uri().authority().map(http::uri::Authority::as_str);
    if authority.is_some_and(|a| a.is_empty() || a.contains('@')) {
        return Err(StatusCode::BAD_REQUEST);
    }

    match (first_host, authority) {
        (Some(host_val), Some(auth)) => {
            let host_str = host_val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if !host_str.eq_ignore_ascii_case(auth) {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(())
        }
        (Some(host_val), None) => {
            let host_str = host_val.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if host_str.is_empty() || host_str.contains('@') {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(())
        }
        (None, Some(auth)) => {
            let header_val = HeaderValue::from_str(auth).map_err(|_| StatusCode::BAD_REQUEST)?;
            req.headers_mut().insert(header::HOST, header_val);
            Ok(())
        }
        (None, None) => Ok(()),
    }
}
