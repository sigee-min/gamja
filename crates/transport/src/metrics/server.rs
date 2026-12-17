use super::{MAX_METRICS_REPLY_BYTES, MetricsSource, PROMETHEUS_CONTENT_TYPE, render_prometheus};
use model::{Error, Result};
use std::{
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    task::JoinSet,
};

const MAX_HEADER: usize = 4096;
const MAX_CONNECTIONS: usize = 16;
const TIMEOUT: Duration = Duration::from_secs(2);

fn run_in_place_if_multithread<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Handle to a running `:9090` plain-text probe & Prometheus metrics server.
pub struct MetricsServerHandle {
    address: SocketAddr,
    ready_override: Arc<AtomicBool>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl MetricsServerHandle {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Flip the server-local readiness gate (`false` immediately makes `/readyz` return 503).
    pub fn set_ready(&self, ready: bool) {
        self.ready_override.store(ready, Ordering::Release);
    }

    pub fn shutdown(mut self) -> Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> Result<()> {
        self.set_ready(false);
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            run_in_place_if_multithread(|| thread.join())
                .map_err(|_| Error::backend_message("metrics server thread failed"))??;
        }
        Ok(())
    }
}

impl Drop for MetricsServerHandle {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

/// Start a bounded plain-text HTTP/1.1 `:9090` server exposing `/livez`, `/readyz`, and `/metrics`.
pub fn start_metrics_server(
    bind: SocketAddr,
    source: Arc<dyn MetricsSource>,
) -> Result<MetricsServerHandle> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let ready_override = Arc::new(AtomicBool::new(true));
    let gate = ready_override.clone();
    let (stop, mut stopped) = oneshot::channel();
    // Sync startup handshake so the dedicated current-thread Tokio runtime is constructed and
    // dropped strictly on `gamja-metrics`, never on an async caller thread.
    #[allow(clippy::disallowed_methods)]
    let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
    let thread = thread::Builder::new()
        .name("gamja-metrics".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(err) => {
                    let _ = init_tx.send(Err(err.into()));
                    return Ok(());
                }
            };
            let _ = init_tx.send(Ok(()));
            let result = runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let mut connections = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut stopped => break,
                        (socket, _) = streaming::net::accept_resilient(&listener), if connections.len() < MAX_CONNECTIONS => {
                            let source = source.clone();
                            let gate = gate.clone();
                            connections.spawn(async move {
                                let _ = tokio::time::timeout(
                                    TIMEOUT,
                                    respond(socket, source.as_ref(), gate.as_ref()),
                                ).await;
                            });
                        }
                        Some(_) = connections.join_next(), if !connections.is_empty() => {}
                    }
                }
                connections.abort_all();
                while connections.join_next().await.is_some() {}
                Ok::<(), Error>(())
            });
            runtime.shutdown_timeout(TIMEOUT);
            result
        })?;
    match run_in_place_if_multithread(|| init_rx.recv()) {
        Ok(Ok(())) => Ok(MetricsServerHandle {
            address,
            ready_override,
            stop: Some(stop),
            thread: Some(thread),
        }),
        Ok(Err(err)) => {
            let _ = run_in_place_if_multithread(|| thread.join());
            Err(err)
        }
        Err(_) => {
            let _ = run_in_place_if_multithread(|| thread.join());
            Err(Error::backend_message(
                "metrics server failed during runtime initialization",
            ))
        }
    }
}

async fn respond(
    mut socket: TcpStream,
    source: &dyn MetricsSource,
    ready_gate: &AtomicBool,
) -> Result<()> {
    let mut header = [0u8; MAX_HEADER];
    let mut used = 0;
    loop {
        let read = socket.read(&mut header[used..]).await?;
        if read == 0 {
            return Ok(());
        }
        used += read;
        if header[..used]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            break;
        }
        if used == header.len() {
            return Ok(());
        }
    }
    let Some(line) = header[..used].split(|byte| *byte == b'\n').next() else {
        return Ok(());
    };
    let Ok(line) = std::str::from_utf8(line) else {
        return Ok(());
    };
    let mut parts = line.split_ascii_whitespace();
    let (method, path, version) = (parts.next(), parts.next(), parts.next());
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) || parts.next().is_some() {
        return Ok(());
    }
    let is_head = method == Some("HEAD");
    let (code, reason, content_type, body) = if !matches!(method, Some("GET" | "HEAD")) {
        (
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n".to_owned(),
        )
    } else {
        match path {
            Some("/livez") => (200, "OK", "text/plain; charset=utf-8", "alive\n".to_owned()),
            Some("/readyz") => {
                let snap = source.snapshot();
                if ready_gate.load(Ordering::Acquire) && snap.is_ready() {
                    (200, "OK", "text/plain; charset=utf-8", "ready\n".to_owned())
                } else {
                    (
                        503,
                        "Service Unavailable",
                        "text/plain; charset=utf-8",
                        "not ready\n".to_owned(),
                    )
                }
            }
            Some("/metrics") => {
                let snap = source.snapshot();
                let mut rendered = render_prometheus(&snap);
                if let Some(extra) = source.extra_openmetrics()
                    && !extra.is_empty()
                {
                    if !rendered.ends_with('\n') {
                        rendered.push('\n');
                    }
                    rendered.push_str(&extra);
                    if !rendered.ends_with('\n') {
                        rendered.push('\n');
                    }
                }
                if rendered.len() > MAX_METRICS_REPLY_BYTES {
                    // Truncate cleanly at a newline boundary inside the 256 KiB cap.
                    let mut end = MAX_METRICS_REPLY_BYTES;
                    while end > 0 && !rendered.is_char_boundary(end) {
                        end -= 1;
                    }
                    if let Some(nl) = rendered[..end].rfind('\n') {
                        rendered.truncate(nl + 1);
                    } else {
                        rendered.truncate(end);
                    }
                }
                (200, "OK", PROMETHEUS_CONTENT_TYPE, rendered)
            }
            _ => (
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                "not found\n".to_owned(),
            ),
        }
    };
    let head = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).await?;
    if !is_head {
        socket.write_all(body.as_bytes()).await?;
    }
    Ok(())
}

/// Bounded 2-second loopback HTTP probe for container `/livez` and `/readyz` healthchecks.
pub fn probe_loopback(url: &str) -> Result<()> {
    use std::io::{Read, Write};
    use std::time::Instant;

    let (host, route) = url
        .strip_prefix("http://")
        .and_then(|value| value.split_once('/'))
        .ok_or(Error::InvalidArgument(
            "probe requires an HTTP loopback URL".into(),
        ))?;
    let address: SocketAddr = host.parse().map_err(|_| {
        Error::InvalidArgument("probe requires a literal loopback IP and port".into())
    })?;
    if !address.ip().is_loopback() || !matches!(route, "livez" | "readyz") {
        return Err(Error::InvalidArgument(
            "probe supports only loopback /livez and /readyz".into(),
        ));
    }
    run_in_place_if_multithread(|| {
        let deadline = Instant::now() + TIMEOUT;
        let remaining = || -> Result<Duration> {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(Error::ResourceExhausted("process probe timed out".into()));
            }
            Ok(rem)
        };
        let mut socket = std::net::TcpStream::connect_timeout(&address, remaining()?)?;
        let _ = streaming::net::configure_low_latency_tcp(&socket);
        socket.set_write_timeout(Some(remaining()?))?;
        write!(
            socket,
            "GET /{route} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
        let mut line = [0u8; 129];
        let mut used = 0;
        let end = loop {
            socket.set_read_timeout(Some(remaining()?))?;
            let read = socket.read(&mut line[used..])?;
            if read == 0 {
                return Err(Error::ResourceExhausted(
                    "incomplete process probe response".into(),
                ));
            }
            used += read;
            if let Some(end) = line[..used].iter().position(|b| *b == b'\n') {
                break end + 1;
            }
            if used == line.len() {
                return Err(Error::ResourceExhausted(
                    "oversized process probe response".into(),
                ));
            }
        };
        if end > 128 || !line[..end].starts_with(b"HTTP/1.1 200 ") {
            return Err(Error::ResourceExhausted(
                "process probe is not healthy".into(),
            ));
        }
        Ok(())
    })
}

