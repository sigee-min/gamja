//! `GJRPC01` 16-byte binary multiplexed mTLS over TCP Mux,
//! plus `hyper` + `tokio-rustls` HTTP/1.1 client for `:7443` `gamja-controller`.

pub mod frame;
pub mod http_ctrl;
pub mod http_json;
pub mod protocol;
pub mod qos;
pub(crate) mod runtime;
pub mod tcp_mux;

pub(crate) use runtime::{
    RpcRequestBody, RpcResponse, RpcResponseBody, block_on_rpc, rpc_runtime, spawn_on_rpc,
};

use self::{
    frame::{QosTier, RequestHead},
    qos::{opcode_for_route, tier_for_request},
    runtime::{pump_reader_chunks, run_in_place_if_multithread},
    tcp_mux::TcpMuxClient,
};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use hyper::HeaderMap;
use model::{Error, Result};
use parking_lot::Mutex;
use pki::tls::ClientTlsConfig;
use std::{
    io::Read,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct SendSpec {
    lane_idx: usize,
    session: Arc<TcpMuxClient>,
    opcode: u8,
    qos: QosTier,
    head_bytes: Bytes,
    timeout: Duration,
}

struct RpcLane {
    session: ArcSwapOption<TcpMuxClient>,
    connect_lock: Mutex<()>,
}

impl RpcLane {
    fn new() -> Self {
        Self {
            session: ArcSwapOption::empty(),
            connect_lock: Mutex::new(()),
        }
    }
}

fn default_rpc_lanes(has_tls: bool) -> usize {
    if !has_tls {
        // Plaintext loopback preserves single-socket multiplexing for single-accept servers/tests.
        return 1;
    }
    std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 4)
}

struct RpcClientInner {
    target: SocketAddr,
    server_name: String,
    tls: Option<ClientTlsConfig>,
    timeout: Duration,
    lanes: Box<[RpcLane]>,
    next_lane: AtomicUsize,
}

/// Persistent striped TCP Mux sessions for GJRPC01.
#[derive(Clone)]
pub(crate) struct RpcClient {
    inner: Arc<RpcClientInner>,
}

impl RpcClientInner {
    async fn connect(&self, timeout: Duration) -> Result<Arc<TcpMuxClient>> {
        TcpMuxClient::connect(
            self.target,
            &self.server_name,
            self.tls.as_ref().map(|tls| tls.rpc_config.clone()),
            timeout,
        )
        .await
    }
}

impl RpcClient {
    pub(crate) fn new(
        target: SocketAddr,
        server_name: String,
        tls: Option<ClientTlsConfig>,
        timeout: Duration,
    ) -> Self {
        let lane_count = default_rpc_lanes(tls.is_some());
        Self::with_lanes(target, server_name, tls, timeout, lane_count)
    }

    pub(crate) fn with_lanes(
        target: SocketAddr,
        server_name: String,
        tls: Option<ClientTlsConfig>,
        timeout: Duration,
        lane_count: usize,
    ) -> Self {
        let count = lane_count.clamp(1, 16);
        let lanes = (0..count)
            .map(|_| RpcLane::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            inner: Arc::new(RpcClientInner {
                target,
                server_name,
                tls,
                timeout,
                lanes,
                next_lane: AtomicUsize::new(0),
            }),
        }
    }

    pub(crate) fn shares_transport(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub(crate) fn close_sessions(&self) {
        for lane in &self.inner.lanes {
            if let Some(session) = lane.session.swap(None) {
                session.close();
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn is_connected(&self) -> bool {
        self.inner
            .lanes
            .iter()
            .any(|lane| lane.session.load().as_ref().is_some_and(|s| !s.is_closed()))
    }

    fn select_lane(&self) -> usize {
        let count = self.inner.lanes.len();
        if count <= 1 {
            0
        } else {
            self.inner.next_lane.fetch_add(1, Ordering::Relaxed) % count
        }
    }

    fn get_or_connect(&self, lane_idx: usize, timeout: Duration) -> Result<Arc<TcpMuxClient>> {
        let lane = &self.inner.lanes[lane_idx];
        if let Some(session) = lane.session.load_full()
            && !session.is_closed()
        {
            return Ok(session);
        }

        run_in_place_if_multithread(|| {
            let _guard = lane.connect_lock.lock();
            if let Some(session) = lane.session.load_full() {
                if !session.is_closed() {
                    return Ok(session);
                }
                lane.session.store(None);
            }

            let inner = self.inner.clone();
            let connected = block_on_rpc(async move { inner.connect(timeout).await })?;
            lane.session.store(Some(Arc::clone(&connected)));
            Ok(connected)
        })
    }

    #[cfg(test)]
    pub(crate) fn send(
        &self,
        path: &str,
        headers: &HeaderMap,
        body: RpcRequestBody<'_>,
        declared_len: Option<u64>,
    ) -> Result<RpcResponse> {
        self.send_with_timeout(path, headers, body, declared_len, None)
    }

    pub(crate) fn send_with_timeout(
        &self,
        path: &str,
        headers: &HeaderMap,
        body: RpcRequestBody<'_>,
        declared_len: Option<u64>,
        timeout_override: Option<Duration>,
    ) -> Result<RpcResponse> {
        let timeout = timeout_override.unwrap_or(self.inner.timeout);
        let lane_idx = self.select_lane();
        let session = self.get_or_connect(lane_idx, timeout)?;
        let head_bytes = RequestHead::encode_parts(path, declared_len, headers)?;
        let opcode = opcode_for_route(path);

        match body {
            RpcRequestBody::Bytes(slice) => {
                let qos = tier_for_request(path, slice);
                let inline = Bytes::copy_from_slice(slice);
                self.send_inline(
                    SendSpec {
                        lane_idx,
                        session,
                        opcode,
                        qos,
                        head_bytes,
                        timeout,
                    },
                    inline,
                )
            }
            #[cfg(test)]
            RpcRequestBody::Owned(inline) => {
                let qos = tier_for_request(path, &inline);
                self.send_inline(
                    SendSpec {
                        lane_idx,
                        session,
                        opcode,
                        qos,
                        head_bytes,
                        timeout,
                    },
                    inline,
                )
            }
            RpcRequestBody::Reader(reader) => {
                let qos = qos::tier_for_route(path);
                self.send_reader(
                    SendSpec {
                        lane_idx,
                        session,
                        opcode,
                        qos,
                        head_bytes,
                        timeout,
                    },
                    reader,
                )
            }
        }
    }

    fn send_inline(&self, spec: SendSpec, inline: Bytes) -> Result<RpcResponse> {
        let SendSpec {
            lane_idx,
            session,
            opcode,
            qos,
            head_bytes,
            timeout,
        } = spec;
        let session_call = Arc::clone(&session);
        let res = block_on_rpc(async move {
            session_call
                .execute(opcode, qos, head_bytes, None, Some(inline), timeout)
                .await
        });
        evict_after(
            &self.inner.lanes[lane_idx].session,
            &session,
            TcpMuxClient::is_closed,
            res,
        )
    }

    pub(crate) async fn send_bytes_async(
        &self,
        path: &str,
        headers: &HeaderMap,
        body: Bytes,
        timeout_override: Option<Duration>,
    ) -> Result<RpcResponse> {
        let timeout = timeout_override.unwrap_or(self.inner.timeout);
        let lane_idx = self.select_lane();
        let declared_len = Some(body.len() as u64);
        let head_bytes = RequestHead::encode_parts(path, declared_len, headers)?;
        let opcode = opcode_for_route(path);
        let qos = tier_for_request(path, &body);

        let inner = Arc::clone(&self.inner);
        let session_existing = self.inner.lanes[lane_idx]
            .session
            .load_full()
            .filter(|s| !s.is_closed());
        let (session, res) = spawn_on_rpc(async move {
            let session = match session_existing {
                Some(s) => s,
                None => {
                    let arc = inner.connect(timeout).await?;
                    inner.lanes[lane_idx].session.store(Some(Arc::clone(&arc)));
                    arc
                }
            };
            let call_res = session
                .execute(opcode, qos, head_bytes, None, Some(body), timeout)
                .await;
            Ok((session, call_res))
        })
        .await?;
        evict_after(
            &self.inner.lanes[lane_idx].session,
            &session,
            TcpMuxClient::is_closed,
            res,
        )
    }

    fn send_reader(&self, spec: SendSpec, reader: &mut dyn Read) -> Result<RpcResponse> {
        let SendSpec {
            lane_idx,
            session,
            opcode,
            qos,
            head_bytes,
            timeout,
        } = spec;
        let rt = rpc_runtime()?;
        let (tokio_tx, tokio_rx) = tokio::sync::mpsc::channel::<Result<Bytes>>(4);

        // Sync completion rendez-vous with RPC_RUNTIME task.
        #[allow(clippy::disallowed_methods)]
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<Result<RpcResponse>>(1);
        let session_call = Arc::clone(&session);
        rt.spawn(async move {
            let res = session_call
                .execute(opcode, qos, head_bytes, Some(tokio_rx), None, timeout)
                .await;
            let _ = done_tx.send(res);
        });

        let res = match tokio::runtime::Handle::try_current() {
            Err(_) => {
                // Outside Tokio we can pump directly via blocking_send without spawning a bridge task.
                pump_reader_chunks(reader, |item| tokio_tx.blocking_send(item).is_ok());
                drop(tokio_tx);
                done_rx.recv()
            }
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                // On multi-thread Tokio runtimes, use `block_in_place` so neither reader I/O,
                // channel backpressure, nor waiting for the RPC reply stalls an async worker.
                tokio::task::block_in_place(|| {
                    pump_reader_chunks(reader, |item| tokio_tx.blocking_send(item).is_ok());
                    drop(tokio_tx);
                    done_rx.recv()
                })
            }
            Ok(_) => {
                // Sync `&mut dyn Read` caller-thread bridge into RPC_RUNTIME on CurrentThread runtimes.
                #[allow(clippy::disallowed_methods)]
                let (std_tx, std_rx) = std::sync::mpsc::sync_channel::<Result<Bytes>>(4);
                rt.spawn_blocking(move || {
                    while let Ok(item) = std_rx.recv() {
                        if tokio_tx.blocking_send(item).is_err() {
                            return;
                        }
                    }
                });
                pump_reader_chunks(reader, |item| std_tx.send(item).is_ok());
                drop(std_tx);
                done_rx.recv()
            }
        }
        .unwrap_or_else(|_| {
            Err(Error::OutcomeUnknown(
                "GJRPC01 upload task terminated unexpectedly".into(),
            ))
        });
        evict_after(
            &self.inner.lanes[lane_idx].session,
            &session,
            TcpMuxClient::is_closed,
            res,
        )
    }
}

/// Single session-eviction rule for every RPC call path: after any failure,
/// drop the lane's cached session if the transport reports it closed.
///
/// Reusability depends only on the connection state, never on the domain
/// error kind the call returned (a closed session can surface as
/// `Unauthorized`, `Io` or a remote typed error as well as `OutcomeUnknown`).
fn evict_after<S, R>(
    slot: &ArcSwapOption<S>,
    failed: &Arc<S>,
    is_closed: impl Fn(&S) -> bool,
    res: Result<R>,
) -> Result<R> {
    if res.is_err() && is_closed(failed) {
        slot.compare_and_swap(failed, None::<Arc<S>>);
    }
    res
}

#[cfg(test)]
mod tests {
    use self::{
        frame::{
            FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, ResponseHead,
            STREAM_CHUNK_BYTES,
        },
        runtime::rpc_io_worker_threads,
    };
    use super::*;
    use std::io::{self, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;

    #[test]
    fn rpc_runtime_scales_io_workers_within_bounds() -> Result<()> {
        let exp = std::thread::available_parallelism()
            .map_or(2, |n| n.get())
            .clamp(2, 8);
        assert_eq!(rpc_io_worker_threads(), exp);
        assert_eq!(rpc_runtime()?.metrics().num_workers(), exp);
        assert_eq!(block_on_rpc(async { Ok(42usize) })?, 42);
        Ok(())
    }

    #[test]
    fn any_failure_on_a_closed_session_evicts_it_from_the_lane() {
        let closed = |s: &AtomicBool| s.load(std::sync::atomic::Ordering::SeqCst);
        for err in [
            Error::OutcomeUnknown("reset".into()),
            Error::Unauthorized,
            Error::Io(io::Error::from(io::ErrorKind::BrokenPipe)),
            Error::ResourceExhausted("overloaded".into()),
            Error::conflict("remote typed"),
        ] {
            let session = Arc::new(AtomicBool::new(true));
            let slot = ArcSwapOption::from(Some(Arc::clone(&session)));
            assert!(evict_after::<_, ()>(&slot, &session, closed, Err(err)).is_err());
            assert!(slot.load().is_none());
        }

        // A failure on an open session keeps it; success never evicts.
        let session = Arc::new(AtomicBool::new(false));
        let slot = ArcSwapOption::from(Some(Arc::clone(&session)));
        let _ = evict_after::<_, ()>(&slot, &session, closed, Err(Error::NotFound));
        assert!(slot.load().is_some());
        session.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(evict_after(&slot, &session, closed, Ok(())).is_ok());
        assert!(slot.load().is_some());

        // A newer session installed by another caller is never evicted.
        let newer = Arc::new(AtomicBool::new(false));
        slot.store(Some(Arc::clone(&newer)));
        let _ = evict_after::<_, ()>(&slot, &session, closed, Err(Error::NotFound));
        assert!(Arc::ptr_eq(&slot.load_full().unwrap(), &newer));
    }

    struct ChunkedReader {
        data: Vec<u8>,
        pos: usize,
        step: usize,
    }
    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = (self.data.len().saturating_sub(self.pos))
                .min(self.step)
                .min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    fn write_mux_resp(
        conn: &mut std::net::TcpStream,
        hdr: FrameHeader,
        body: &[u8],
        split_large: bool,
    ) -> bool {
        let rh = ResponseHead {
            status: 200,
            headers: vec![],
        }
        .encode()
        .unwrap();
        let send = |c: &mut std::net::TcpStream, flags, p: &[u8]| -> bool {
            let fh = FrameHeader::new(
                QosTier::P1,
                flags,
                hdr.opcode,
                hdr.stream_id,
                p.len() as u32,
                1024,
            )
            .unwrap();
            c.write_all(&fh.encode()).is_ok() && c.write_all(p).is_ok()
        };
        if split_large && body.len() > STREAM_CHUNK_BYTES {
            let mid = body.len() / 2;
            let mut first = rh;
            first.extend_from_slice(&body[..mid]);
            send(conn, FLAG_RESPONSE, &first)
                && send(conn, FLAG_RESPONSE | FLAG_FIN, &body[mid..])
                && conn.flush().is_ok()
        } else {
            let mut out = rh;
            out.extend_from_slice(body);
            send(conn, FLAG_RESPONSE | FLAG_FIN, &out) && conn.flush().is_ok()
        }
    }

    fn spawn_echo_server(
        split_large: bool,
        drop_first_after_one: bool,
    ) -> (
        SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepts, stop) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (ac, sc) = (accepts.clone(), stop.clone());
        let handle = std::thread::spawn(move || {
            let mut conns = Vec::new();
            while !sc.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        let cid = ac.fetch_add(1, Ordering::AcqRel);
                        let _ = (
                            conn.set_nonblocking(false),
                            conn.set_nodelay(true),
                            conn.set_read_timeout(Some(Duration::from_millis(50))),
                        );
                        let s = sc.clone();
                        conns.push(std::thread::spawn(move || {
                            let (mut pending, mut handled) =
                                (std::collections::HashMap::<u32, Vec<u8>>::new(), 0usize);
                            while !s.load(Ordering::Acquire) {
                                let mut raw = [0u8; HEADER_BYTES];
                                match conn.read_exact(&mut raw) {
                                    Ok(()) => {}
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let hdr = FrameHeader::decode(&raw).unwrap();
                                let mut payload = vec![0u8; hdr.payload_len as usize];
                                if !payload.is_empty() && conn.read_exact(&mut payload).is_err() {
                                    break;
                                }
                                if hdr.is_credit() {
                                    continue;
                                }
                                if let Some(acc) = pending.get_mut(&hdr.stream_id) {
                                    acc.extend_from_slice(&payload);
                                } else {
                                    let (_, n) = RequestHead::decode(&payload).unwrap();
                                    pending.insert(hdr.stream_id, payload.split_off(n));
                                }
                                if hdr.is_fin() {
                                    let body = pending.remove(&hdr.stream_id).unwrap_or_default();
                                    if !write_mux_resp(&mut conn, hdr, &body, split_large) {
                                        break;
                                    }
                                    handled += 1;
                                    if drop_first_after_one && cid == 0 && handled == 1 {
                                        break;
                                    }
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        #[allow(clippy::disallowed_methods)]
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for c in conns {
                let _ = c.join();
            }
        });
        (addr, accepts, stop, handle)
    }

    fn read_all(r: RpcResponse) -> Vec<u8> {
        let mut out = Vec::new();
        r.into_reader().read_to_end(&mut out).unwrap();
        out
    }

    fn hdrs() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("application/x-gamja-rpc"),
        );
        h
    }

    #[test]
    fn rpc_owned_and_reader_roundtrip_across_sync_and_async_contexts() -> Result<()> {
        let (addr, _, stop, srv) = spawn_echo_server(true, false);
        let rpc = RpcClient::new(addr, "localhost".into(), None, Duration::from_secs(5));
        let h = hdrs();

        for len in [
            0usize,
            1024,
            STREAM_CHUNK_BYTES,
            STREAM_CHUNK_BYTES * 3 + 17,
        ] {
            let exp: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let r1 = rpc.send(
                "/v1/objects/write",
                &h,
                RpcRequestBody::Owned(Bytes::from(exp.clone())),
                Some(len as u64),
            )?;
            assert_eq!((r1.status, read_all(r1)), (200, exp.clone()));
            assert!(tokio::runtime::Handle::try_current().is_err());
            let mut rdr = ChunkedReader {
                data: exp.clone(),
                pos: 0,
                step: 7777,
            };
            let r2 = rpc.send(
                "/v1/objects/write",
                &h,
                RpcRequestBody::Reader(&mut rdr),
                Some(len as u64),
            )?;
            assert_eq!((r2.status, read_all(r2)), (200, exp));
        }

        for rt in [
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap(),
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        ] {
            rt.block_on(async {
                for len in [0usize, STREAM_CHUNK_BYTES + 13] {
                    let exp: Vec<u8> = (0..len).map(|i| ((i * 7) % 251) as u8).collect();
                    let mut rdr = ChunkedReader {
                        data: exp.clone(),
                        pos: 0,
                        step: 4099,
                    };
                    let r = rpc
                        .send(
                            "/v1/objects/write",
                            &h,
                            RpcRequestBody::Reader(&mut rdr),
                            Some(len as u64),
                        )
                        .unwrap();
                    assert_eq!((r.status, read_all(r)), (200, exp));
                }
            });
        }
        stop.store(true, Ordering::Release);
        drop(rpc);
        let _ = srv.join();
        Ok(())
    }

    #[test]
    fn rpc_striped_lanes_round_robin_and_reconnect_independently() -> Result<()> {
        assert_eq!(default_rpc_lanes(false), 1);
        assert!((2..=4).contains(&default_rpc_lanes(true)));
        let (addr, accepts, stop, srv) = spawn_echo_server(false, true);
        let rpc = RpcClient::with_lanes(addr, "localhost".into(), None, Duration::from_secs(3), 4);
        let h = hdrs();

        let send4 = |base: u8| -> Result<()> {
            for i in base..base + 4 {
                let p = [i; 32];
                let r = rpc.send("/v1/objects/write", &h, RpcRequestBody::Bytes(&p), Some(32))?;
                assert_eq!((r.status, read_all(r)), (200, p.to_vec()));
            }
            Ok(())
        };
        send4(0)?;
        assert_eq!(accepts.load(Ordering::Acquire), 4);
        assert!(rpc.is_connected());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !rpc.inner.lanes[0]
            .session
            .load()
            .as_deref()
            .is_some_and(TcpMuxClient::is_closed)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "lane 0 did not observe server close"
            );
            std::thread::yield_now();
        }
        send4(4)?;
        assert_eq!(accepts.load(Ordering::Acquire), 5);
        send4(8)?;
        assert_eq!(accepts.load(Ordering::Acquire), 5);

        stop.store(true, Ordering::Release);
        drop(rpc);
        let _ = srv.join();
        Ok(())
    }
}
