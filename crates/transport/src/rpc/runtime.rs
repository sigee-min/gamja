//! Dedicated `GJRPC01` client Tokio runtime and sync/async request/response body bridges.

use super::frame::STREAM_CHUNK_BYTES;
use bytes::Bytes;
use hyper::HeaderMap;
use model::{Error, Result};
use std::{
    any::Any,
    future::Future,
    io::{self, Read},
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

tokio::task_local! {
    static RPC_LIFETIME_TOKEN: Arc<dyn Any + Send + Sync>;
}

/// Attach an RAII token to any `GJRPC01` client transport tasks spawned while `fut` is polled.
///
/// The token is cloned into spawned `RPC_RUNTIME` tasks (and any streaming response pumps they
/// spawn) and is dropped only after those tasks drop their transport futures and buffers.
pub async fn scope_rpc_lifetime<T, F>(token: Arc<T>, fut: F) -> F::Output
where
    T: Send + Sync + 'static,
    F: Future,
{
    let erased: Arc<dyn Any + Send + Sync> = token;
    RPC_LIFETIME_TOKEN.scope(erased, fut).await
}

pub(crate) fn current_rpc_lifetime_token() -> Option<Arc<dyn Any + Send + Sync>> {
    RPC_LIFETIME_TOKEN.try_with(Arc::clone).ok()
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Drops `fut` (field 1) strictly before `_token` (field 2) on completion, abort, or unwind.
struct HoldTokenAfter<F, T> {
    fut: Pin<Box<F>>,
    _token: T,
}

impl<F: Future, T: Unpin> Future for HoldTokenAfter<F, T> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.fut.as_mut().poll(cx)
    }
}

static RPC_RUNTIME: OnceLock<std::result::Result<tokio::runtime::Runtime, String>> =
    OnceLock::new();

pub(crate) fn rpc_io_worker_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 8)
}

pub(crate) fn rpc_runtime() -> Result<&'static tokio::runtime::Runtime> {
    let entry = RPC_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(rpc_io_worker_threads())
            .thread_name("gamja-rpc-client")
            .enable_all()
            .build()
            .map_err(|err| format!("failed to initialize GJRPC01 client Tokio runtime: {err}"))
    });
    // Nothing has been sent when the runtime cannot start, so this is a
    // definite failure rather than an indeterminate outcome.
    entry
        .as_ref()
        .map_err(|msg| Error::backend_message(msg.clone()))
}

/// Run a blocking closure inside `tokio::task::block_in_place` when invoked on a
/// multi-thread Tokio runtime, or run it directly on non-Tokio / current-thread runtimes.
pub(super) fn run_in_place_if_multithread<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Execute an async RPC future safely from either a sync thread or inside an existing Tokio runtime.
pub(crate) fn block_on_rpc<F, T>(fut: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let rt = rpc_runtime()?;
    match tokio::runtime::Handle::try_current() {
        Err(_) => rt.block_on(fut),
        Ok(handle) => {
            // Sync-to-async bridge onto dedicated RPC_RUNTIME when invoked from sync traits.
            #[allow(clippy::disallowed_methods)]
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            rt.spawn(async move {
                let _ = tx.send(fut.await);
            });
            let recv = if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                tokio::task::block_in_place(|| rx.recv())
            } else {
                rx.recv()
            };
            recv.map_err(|_| Error::OutcomeUnknown("GJRPC01 runtime task dropped".into()))?
        }
    }
}

/// Spawn an async RPC future onto the dedicated `RPC_RUNTIME` and await it without blocking caller threads.
///
/// Dropping the returned future aborts the spawned `RPC_RUNTIME` task. Any token installed via
/// [`scope_rpc_lifetime`] stays alive until the spawned task drops `fut` and its transport buffers.
pub(crate) async fn spawn_on_rpc<F, T>(fut: F) -> Result<T>
where
    F: Future<Output = Result<T>> + Send + 'static,
    T: Send + 'static,
{
    let rt = rpc_runtime()?;
    let lifetime_token = current_rpc_lifetime_token();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = rt.spawn(async move {
        let res = match lifetime_token {
            Some(token) => {
                let scoped = RPC_LIFETIME_TOKEN.scope(Arc::clone(&token), fut);
                HoldTokenAfter {
                    fut: Box::pin(scoped),
                    _token: token,
                }
                .await
            }
            None => fut.await,
        };
        let _ = tx.send(res);
    });
    let _abort_on_drop = AbortOnDrop(handle);
    rx.await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 runtime task dropped".into()))?
}

pub(crate) enum RpcRequestBody<'a> {
    Bytes(&'a [u8]),
    #[cfg(test)]
    Owned(Bytes),
    Reader(&'a mut dyn Read),
}

pub(crate) struct RpcResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: RpcResponseBody,
}

impl RpcResponse {
    pub(crate) fn buffered(status: u16, headers: HeaderMap, bytes: Bytes) -> Self {
        Self {
            status,
            headers,
            body: RpcResponseBody::Buffered { bytes, pos: 0 },
        }
    }

    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(crate) fn into_reader(self) -> RpcResponseBody {
        self.body
    }
}

const CURRENT_THREAD_RECV_TIMEOUT: Duration = Duration::from_millis(100);

pub(crate) enum RpcResponseBody {
    Buffered {
        bytes: Bytes,
        pos: usize,
    },
    Stream {
        rx: Option<tokio::sync::mpsc::Receiver<Result<Bytes>>>,
        current: Bytes,
        pos: usize,
        ended: bool,
    },
}

impl RpcResponseBody {
    pub(crate) fn stream(rx: tokio::sync::mpsc::Receiver<Result<Bytes>>) -> Self {
        Self::Stream {
            rx: Some(rx),
            current: Bytes::new(),
            pos: 0,
            ended: false,
        }
    }

    pub(crate) async fn read_all_limited(self, limit: usize) -> Result<Vec<u8>> {
        match self {
            Self::Buffered { bytes, pos } => {
                let slice = bytes.get(pos..).unwrap_or(&[]);
                if slice.len() > limit {
                    return Err(Error::Corruption("RPC reply exceeds limit".into()));
                }
                Ok(slice.to_vec())
            }
            Self::Stream {
                rx: Some(mut rx),
                current,
                pos,
                ..
            } => {
                let mut out = Vec::new();
                let head = current.get(pos..).unwrap_or(&[]);
                if head.len() > limit {
                    return Err(Error::Corruption("RPC reply exceeds limit".into()));
                }
                out.extend_from_slice(head);
                while let Some(chunk_res) = rx.recv().await {
                    let chunk = chunk_res?;
                    let needed = out.len().saturating_add(chunk.len());
                    if needed > limit {
                        return Err(Error::Corruption("RPC reply exceeds limit".into()));
                    }
                    if needed > out.capacity() {
                        let target = out.capacity().saturating_mul(2).max(needed).min(limit);
                        out.reserve_exact(target - out.len());
                    }
                    out.extend_from_slice(&chunk);
                }
                Ok(out)
            }
            Self::Stream { rx: None, .. } => Ok(Vec::new()),
        }
    }
}

fn recv_stream_chunk(
    rx_slot: &mut Option<tokio::sync::mpsc::Receiver<Result<Bytes>>>,
) -> io::Result<Option<Result<Bytes>>> {
    let Some(rx) = rx_slot.as_mut() else {
        return Ok(None);
    };
    match tokio::runtime::Handle::try_current() {
        Err(_) => Ok(rx.blocking_recv()),
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| rx.blocking_recv()))
        }
        Ok(_) => {
            // Fast path: drain an already-buffered chunk or EOF without runtime handoff.
            match rx.try_recv() {
                Ok(item) => return Ok(Some(item)),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => return Ok(None),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
            }
            // `blocking_recv` and `block_in_place` panic inside a `CurrentThread` runtime.
            // Offload a bounded async `recv()` onto the dedicated multi-thread `RPC_RUNTIME`
            // so producers on `RPC_RUNTIME` wake this reader immediately with zero sleep polling,
            // while same-runtime producers still return `WouldBlock` without dropping `rx`.
            let rt = rpc_runtime().map_err(|err| io::Error::other(err.to_string()))?;
            let Some(mut rx) = rx_slot.take() else {
                return Ok(None);
            };
            // Sync-to-async bridge onto dedicated RPC_RUNTIME when invoked from CurrentThread runtime.
            #[allow(clippy::disallowed_methods)]
            let (tx, wait_rx) = std::sync::mpsc::sync_channel(1);
            rt.spawn(async move {
                let outcome = tokio::time::timeout(CURRENT_THREAD_RECV_TIMEOUT, rx.recv()).await;
                let _ = tx.send((rx, outcome));
            });
            let (rx, outcome) = wait_rx
                .recv()
                .map_err(|_| io::Error::other("GJRPC01 runtime stream receive task dropped"))?;
            *rx_slot = Some(rx);
            match outcome {
                Ok(item) => Ok(item),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "cannot block on streaming RPC response from a current-thread Tokio runtime",
                )),
            }
        }
    }
}

impl Read for RpcResponseBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self {
            Self::Buffered { bytes, pos } => {
                if *pos >= bytes.len() {
                    return Ok(0);
                }
                let n = buf.len().min(bytes.len() - *pos);
                buf[..n].copy_from_slice(&bytes[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
            Self::Stream {
                rx,
                current,
                pos,
                ended,
            } => {
                while *pos >= current.len() && !*ended {
                    match recv_stream_chunk(rx)? {
                        Some(Ok(next)) => {
                            *current = next;
                            *pos = 0;
                        }
                        Some(Err(err)) => {
                            *ended = true;
                            return Err(io::Error::other(err.to_string()));
                        }
                        None => {
                            *ended = true;
                            return Ok(0);
                        }
                    }
                }
                if *pos >= current.len() {
                    return Ok(0);
                }
                let n = buf.len().min(current.len() - *pos);
                buf[..n].copy_from_slice(&current[*pos..*pos + n]);
                *pos += n;
                Ok(n)
            }
        }
    }
}

pub(super) fn pump_reader_chunks(
    reader: &mut dyn Read,
    mut send_chunk: impl FnMut(Result<Bytes>) -> bool,
) {
    // Feed 64 KiB chunks synchronously without buffering the whole upload in memory.
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if !send_chunk(Ok(Bytes::copy_from_slice(&buf[..n]))) {
                    break;
                }
            }
            Err(err) => {
                let _ = send_chunk(Err(Error::Io(err)));
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn current_thread_stream_read_wakes_without_polling_and_preserves_rx_on_wouldblock() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(4);
        let mut body = RpcResponseBody::stream(rx);

        // No producer yet -> returns WouldBlock cleanly while keeping `rx` intact.
        let mut buf = [0u8; 16];
        let err = body.read(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        // Producer running on RPC_RUNTIME delivers chunks asynchronously without sleep polling.
        let rt = rpc_runtime().unwrap();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let _ = tx.send(Ok(Bytes::from_static(b"hello "))).await;
            let _ = tx.send(Ok(Bytes::from_static(b"stream"))).await;
        });

        let mut collected = Vec::new();
        body.read_to_end(&mut collected).unwrap();
        assert_eq!(collected, b"hello stream");
    }

    #[test]
    fn block_on_rpc_does_not_starve_multithread_workers_or_nested_rpc_runtime() -> Result<()> {
        // 1. Multi-thread caller runtime with fewer workers than concurrent block_on_rpc tasks.
        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        mt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..8usize {
                set.spawn(async move {
                    block_on_rpc(async move {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Ok(i * 2)
                    })
                });
            }
            let mut values = Vec::new();
            while let Some(res) = set.join_next().await {
                values.push(res.unwrap().unwrap());
            }
            values.sort_unstable();
            assert_eq!(values, vec![0, 2, 4, 6, 8, 10, 12, 14]);
        });

        // 2. Current-thread caller runtime still bridges cleanly onto RPC_RUNTIME.
        let ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let val = ct.block_on(async { block_on_rpc(async { Ok(99usize) }) })?;
        assert_eq!(val, 99);

        // 3. Nested invocation from inside RPC_RUNTIME itself completes without deadlock.
        let nested = block_on_rpc(async { block_on_rpc(async { Ok(7usize) }) })?;
        assert_eq!(nested, 7);
        Ok(())
    }

    struct BufferGuard(Arc<AtomicBool>);

    impl Drop for BufferGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    struct LifetimeToken {
        buffer_dropped: Arc<AtomicBool>,
        completion: Option<oneshot::Sender<bool>>,
    }

    impl Drop for LifetimeToken {
        fn drop(&mut self) {
            // Snapshot the order here. A later buffer drop cannot repair an early release.
            let dropped = self.buffer_dropped.load(Ordering::Acquire);
            let _ = self.completion.take().unwrap().send(dropped);
        }
    }

    fn observe_release() -> (BufferGuard, Arc<LifetimeToken>, oneshot::Receiver<bool>) {
        let buffer = BufferGuard(Arc::new(AtomicBool::new(false)));
        let (tx, rx) = oneshot::channel();
        let token = Arc::new(LifetimeToken {
            buffer_dropped: buffer.0.clone(),
            completion: Some(tx),
        });
        (buffer, token, rx)
    }

    #[tokio::test]
    async fn release_before_first_poll_retains_the_observed_drop_order() {
        let (buffer, token, released) = observe_release();
        drop(token);
        drop(buffer);
        assert!(!released.await.expect("missing early release observation"));

        let (buffer, token, released) = observe_release();
        drop(buffer);
        drop(token);
        assert!(released.await.expect("missing release observation"));
    }

    #[tokio::test]
    async fn spawn_on_rpc_aborts_on_drop_and_releases_lifetime_token_after_future_drops() {
        let (buffer, token, released) = observe_release();
        let (started_tx, started) = oneshot::channel();
        let call = tokio::spawn(scope_rpc_lifetime(
            token,
            spawn_on_rpc(async move {
                let _buffer = buffer;
                started_tx.send(()).unwrap();
                std::future::pending::<Result<()>>().await
            }),
        ));

        started.await.expect("RPC dropped before start");
        // Poll the receiver before triggering cancellation on the caller runtime.
        let (observed, ()) = tokio::join!(biased;
            released,
            async {
                call.abort();
                assert!(call.await.unwrap_err().is_cancelled());
            }
        );
        assert!(
            observed.expect("lifetime token closed without reporting cleanup"),
            "lifetime token released before the RPC buffer dropped"
        );
    }
}
