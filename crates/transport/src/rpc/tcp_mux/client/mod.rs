//! Client-side persistent multiplexed `GJRPC01` TCP / TCP mTLS connection.

mod io;
mod stream;

use super::run_writer;
use crate::rpc::{
    RpcResponse,
    frame::{DEFAULT_WINDOW_BYTES, FrameHeader, QosTier},
    protocol::FrameParts,
    qos::{CreditGate, QosScheduler},
};
use bytes::Bytes;
use model::{CachePadded, Result};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
};

const ISOLATED_NONE: u8 = 0;
const ISOLATED_BACKPRESSURE: u8 = 1;
const ISOLATED_WRITER_CLOSED: u8 = 2;

const IN_FLIGHT_SHARDS: usize = 16;
const IN_FLIGHT_SHARD_MASK: usize = IN_FLIGHT_SHARDS - 1;

#[derive(Clone)]
struct InFlightEntry {
    tx: mpsc::Sender<Result<(FrameHeader, Bytes)>>,
    isolated: Arc<AtomicU8>,
}

struct TcpMuxInner {
    next_stream_id: AtomicU32,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    in_flight: [CachePadded<Mutex<HashMap<u32, InFlightEntry>>>; IN_FLIGHT_SHARDS],
    closed: AtomicBool,
}

impl TcpMuxInner {
    #[inline]
    fn shard_for(&self, stream_id: u32) -> &Mutex<HashMap<u32, InFlightEntry>> {
        &self.in_flight[(stream_id as usize) & IN_FLIGHT_SHARD_MASK]
    }
}

/// Client-side persistent multiplexed `GJRPC01` TCP (or TCP mTLS) connection.
pub(crate) struct TcpMuxClient {
    inner: Arc<TcpMuxInner>,
}

impl TcpMuxClient {
    pub(crate) async fn connect(
        addr: SocketAddr,
        server_name: &str,
        tls: Option<Arc<rustls::ClientConfig>>,
        timeout: Duration,
    ) -> Result<Arc<Self>> {
        let tcp = io::connect_tcp(addr, timeout).await?;
        if let Some(tls_cfg) = tls {
            let tls_stream = io::connect_tls(tcp, server_name, tls_cfg, timeout).await?;
            Ok(Self::spawn_parts(tls_stream, timeout))
        } else {
            Ok(Self::spawn_parts(tcp, timeout))
        }
    }

    fn spawn_parts<S>(stream: S, timeout: Duration) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(stream);
        let sched = Arc::new(QosScheduler::<FrameParts>::new());
        let credit_gate = Arc::new(CreditGate::new(DEFAULT_WINDOW_BYTES, None));
        let inner = Arc::new(TcpMuxInner {
            next_stream_id: AtomicU32::new(1),
            sched: sched.clone(),
            credit_gate: credit_gate.clone(),
            in_flight: std::array::from_fn(|_| CachePadded::new(Mutex::new(HashMap::new()))),
            closed: AtomicBool::new(false),
        });

        let w_inner = inner.clone();
        let writer_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(async move {
            run_writer(writer, sched, credit_gate, writer_timeout).await;
            io::fail_all_in_flight(&w_inner, "GJRPC01 TCP mux writer terminated");
        });

        let r_inner = inner.clone();
        let idle_timeout = timeout.max(Duration::from_secs(30));
        tokio::spawn(io::run_reader(reader, r_inner, idle_timeout));

        Arc::new(Self { inner })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire) || self.inner.sched.is_closed()
    }

    pub(crate) fn close(&self) {
        io::fail_all_in_flight(&self.inner, "GJRPC01 TCP mux peer evicted");
    }

    #[cfg(test)]
    pub(crate) fn in_flight_len(&self) -> usize {
        self.inner
            .in_flight
            .iter()
            .map(|shard| shard.lock().len())
            .sum()
    }

    pub(crate) async fn execute(
        self: &Arc<Self>,
        opcode: u8,
        qos: QosTier,
        head_bytes: Bytes,
        upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
        inline_body: Option<Bytes>,
        timeout: Duration,
    ) -> Result<RpcResponse> {
        stream::execute(
            &self.inner,
            opcode,
            qos,
            head_bytes,
            upload_rx,
            inline_body,
            timeout,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::{
        frame::{FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, RequestHead, ResponseHead, opcode},
        tcp_mux::read_frame,
    };
    use bytes::BytesMut;
    use model::Error;
    use tokio::io::AsyncWriteExt;

    fn req_head(path: &str, decl: u64) -> Bytes {
        Bytes::from(
            RequestHead {
                path: path.to_owned(),
                declared_len: Some(decl),
                headers: vec![],
            }
            .encode()
            .unwrap(),
        )
    }

    fn resp_head(status: u16) -> Vec<u8> {
        ResponseHead {
            status,
            headers: vec![],
        }
        .encode()
        .unwrap()
    }

    async fn send_f<W: AsyncWrite + Unpin>(
        w: &mut W,
        qos: QosTier,
        flags: u8,
        op: u8,
        sid: u32,
        p: &[u8],
    ) {
        let h = FrameHeader::new(qos, flags, op, sid, p.len() as u32, 64).unwrap();
        w.write_all(&h.encode()).await.unwrap();
        if !p.is_empty() {
            w.write_all(p).await.unwrap();
        }
        w.flush().await.unwrap();
    }

    async fn read_f<R: AsyncRead + Unpin>(r: &mut R, buf: &mut BytesMut) -> FrameHeader {
        read_frame(r, buf, Duration::from_secs(2)).await.unwrap().0
    }

    async fn exec(
        c: &Arc<TcpMuxClient>,
        op: u8,
        qos: QosTier,
        head: Bytes,
        up: Option<mpsc::Receiver<Result<Bytes>>>,
        secs: u64,
    ) -> Result<RpcResponse> {
        c.execute(op, qos, head, up, None, Duration::from_secs(secs))
            .await
    }

    #[tokio::test]
    async fn early_drop_and_open_stream_error_clear_in_flight() {
        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let (mut sr, mut sw) = tokio::io::split(srv_io);
        let cli = TcpMuxClient::spawn_parts(cli_io, Duration::from_secs(5));
        let head = req_head("/v1/objects/read", 0);

        let srv = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            let h1 = read_f(&mut sr, &mut buf).await;
            let mut first = resp_head(200);
            first.extend_from_slice(b"chunk-0");
            send_f(
                &mut sw,
                QosTier::P1,
                FLAG_RESPONSE,
                h1.opcode,
                h1.stream_id,
                &first,
            )
            .await;
            let h2 = read_f(&mut sr, &mut buf).await;
            send_f(
                &mut sw,
                QosTier::P1,
                FLAG_RESPONSE,
                h2.opcode,
                h2.stream_id,
                b"bad",
            )
            .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        drop(
            exec(
                &cli,
                opcode::OBJECTS_READ,
                QosTier::P1,
                head.clone(),
                None,
                2,
            )
            .await
            .unwrap(),
        );
        tokio::time::timeout(Duration::from_millis(200), async {
            while cli.in_flight_len() > 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        assert!(
            exec(&cli, opcode::OBJECTS_READ, QosTier::P1, head, None, 2)
                .await
                .is_err()
        );
        assert_eq!(cli.in_flight_len(), 0);
        srv.await.unwrap();
    }

    struct FailWrite(tokio::io::DuplexStream);
    impl AsyncRead for FailWrite {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            b: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, b)
        }
    }
    impl AsyncWrite for FailWrite {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "boom",
            )))
        }
        fn poll_write_vectored(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &[std::io::IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "boom",
            )))
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn writer_termination_and_early_server_error_clean_up() {
        let (cli_io, _keep) = tokio::io::duplex(4096);
        let cli = TcpMuxClient::spawn_parts(FailWrite(cli_io), Duration::from_secs(10));
        let t0 = tokio::time::Instant::now();
        let res = exec(
            &cli,
            opcode::AGENT_STATUS,
            QosTier::P0,
            req_head("/v1/agent/status", 0),
            None,
            10,
        )
        .await;
        assert!(matches!(res, Err(Error::OutcomeUnknown(_))));
        assert!(t0.elapsed() < Duration::from_millis(500) && cli.in_flight_len() == 0);

        let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
        let (mut sr, mut sw) = tokio::io::split(srv_io);
        let cli = TcpMuxClient::spawn_parts(cli_io, Duration::from_secs(5));
        let (up_tx, up_rx) = mpsc::channel::<Result<Bytes>>(1);
        up_tx.send(Ok(Bytes::from(vec![1u8; 64]))).await.unwrap();
        let srv = tokio::spawn(async move {
            let h = read_f(&mut sr, &mut BytesMut::new()).await;
            send_f(
                &mut sw,
                QosTier::P1,
                FLAG_RESPONSE | FLAG_ERROR | FLAG_FIN,
                h.opcode,
                h.stream_id,
                &resp_head(401),
            )
            .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        });
        let resp = exec(
            &cli,
            opcode::OBJECTS_WRITE,
            QosTier::P1,
            req_head("/v1/objects/write", 1024 * 1024),
            Some(up_rx),
            2,
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 401);
        tokio::time::timeout(Duration::from_millis(200), up_tx.closed())
            .await
            .unwrap();
        assert_eq!(cli.in_flight_len(), 0);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn slow_client_stream_does_not_hol_block_p0_or_credit_frames() {
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let (mut sr, mut sw) = tokio::io::split(srv_io);
        let cli = TcpMuxClient::spawn_parts(cli_io, Duration::from_secs(5));
        let (sh, p0h) = (
            req_head("/v1/objects/read", 0),
            req_head("/v1/agent/status", 0),
        );

        let srv = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            let mut slow = Vec::new();
            let mut first = resp_head(200);
            first.extend_from_slice(b"init");
            for _ in 0..4 {
                let h = read_f(&mut sr, &mut buf).await;
                send_f(
                    &mut sw,
                    QosTier::P1,
                    FLAG_RESPONSE,
                    h.opcode,
                    h.stream_id,
                    &first,
                )
                .await;
                slow.push(h);
            }
            for i in 0..16u8 {
                for h in &slow {
                    send_f(
                        &mut sw,
                        QosTier::P1,
                        FLAG_RESPONSE,
                        h.opcode,
                        h.stream_id,
                        &[i; 64],
                    )
                    .await;
                }
            }
            let p0 = loop {
                let h = read_f(&mut sr, &mut buf).await;
                if !h.is_credit() && h.qos == QosTier::P0 {
                    break h;
                }
            };
            send_f(
                &mut sw,
                QosTier::P0,
                FLAG_RESPONSE | FLAG_FIN,
                p0.opcode,
                p0.stream_id,
                &resp_head(200),
            )
            .await;
        });

        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(
                exec(&cli, opcode::OBJECTS_READ, QosTier::P1, sh.clone(), None, 5)
                    .await
                    .unwrap(),
            );
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let t0 = tokio::time::Instant::now();
        assert_eq!(
            exec(&cli, opcode::AGENT_STATUS, QosTier::P0, p0h, None, 2)
                .await
                .unwrap()
                .status,
            200
        );
        assert!(t0.elapsed() < Duration::from_millis(500));
        drop(held);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn in_flight_shards_distribute_concurrent_streams_and_drain_on_close() {
        const N: usize = 32;
        let (cli_io, srv_io) = tokio::io::duplex(256 * 1024);
        let (mut sr, mut sw) = tokio::io::split(srv_io);
        let cli = TcpMuxClient::spawn_parts(cli_io, Duration::from_secs(5));
        let head = req_head("/v1/agent/status", 0);

        let srv = tokio::spawn(async move {
            let mut buf = BytesMut::new();
            let mut reqs = Vec::with_capacity(N);
            for _ in 0..N {
                reqs.push(read_f(&mut sr, &mut buf).await);
            }
            let ok = resp_head(200);
            for h in reqs {
                send_f(
                    &mut sw,
                    QosTier::P0,
                    FLAG_RESPONSE | FLAG_FIN,
                    h.opcode,
                    h.stream_id,
                    &ok,
                )
                .await;
            }
            (sr, sw)
        });
        let hs: Vec<_> = (0..N)
            .map(|_| {
                let (c, h) = (cli.clone(), head.clone());
                tokio::spawn(async move {
                    exec(&c, opcode::AGENT_STATUS, QosTier::P0, h, None, 5).await
                })
            })
            .collect();
        for h in hs {
            assert_eq!(h.await.unwrap().unwrap().status, 200);
        }
        assert_eq!(cli.in_flight_len(), 0);
        let (mut sr, sw) = srv.await.unwrap();

        let ((seen_tx, seen_rx), (close_tx, close_rx)) = (
            tokio::sync::oneshot::channel(),
            tokio::sync::oneshot::channel(),
        );
        let drain = tokio::spawn(async move {
            let (mut buf, mut seen) = (BytesMut::new(), [false; IN_FLIGHT_SHARDS]);
            for _ in 0..N {
                seen[(read_f(&mut sr, &mut buf).await.stream_id as usize) & IN_FLIGHT_SHARD_MASK] =
                    true;
            }
            assert!(seen.iter().all(|&s| s));
            let _ = seen_tx.send(());
            let _ = close_rx.await;
            drop((sr, sw));
        });
        let pending: Vec<_> = (0..N)
            .map(|_| {
                let (c, h) = (cli.clone(), head.clone());
                tokio::spawn(async move {
                    exec(&c, opcode::AGENT_STATUS, QosTier::P0, h, None, 10).await
                })
            })
            .collect();
        seen_rx.await.unwrap();
        assert_eq!(cli.in_flight_len(), N);
        assert!(cli.inner.in_flight.iter().all(|s| !s.lock().is_empty()));
        let _ = close_tx.send(());
        drain.await.unwrap();
        for h in pending {
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(2), h)
                    .await
                    .unwrap()
                    .unwrap(),
                Err(Error::OutcomeUnknown(_))
            ));
        }
        assert_eq!(cli.in_flight_len(), 0);
        assert!(cli.inner.in_flight.iter().all(|s| s.lock().is_empty()));
    }

    #[tokio::test]
    async fn a55_outbound_and_inbound_queue_full_emit_fin_error_resets() {
        use crate::rpc::qos::MAX_QOS_DATA_QUEUE_LEN;

        // 1. Outbound P1 queue full during upload emits FLAG_FIN | FLAG_ERROR and fails caller cleanly.
        let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
        let (mut sr, _sw) = tokio::io::split(srv_io);
        let cli = TcpMuxClient::spawn_parts(cli_io, Duration::from_secs(5));
        cli.inner.credit_gate.grant_send_credit(0);
        // Leave one slot for the opening frame so the next upload frame triggers the reset.
        for i in 0..(MAX_QOS_DATA_QUEUE_LEN - 1) {
            let h = FrameHeader::new(
                QosTier::P1,
                FLAG_FIN,
                opcode::AGENT_STATUS,
                900_000 + i as u32,
                1,
                64,
            )
            .unwrap();
            cli.inner
                .sched
                .push(QosTier::P1, FrameParts::single(h, Bytes::from_static(b"x")))
                .unwrap();
        }
        let (up_tx, up_rx) = mpsc::channel::<Result<Bytes>>(2);
        up_tx.send(Ok(Bytes::from_static(b"first"))).await.unwrap();
        up_tx.send(Ok(Bytes::from(vec![0xAA; 1024]))).await.unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            exec(
                &cli,
                opcode::OBJECTS_WRITE,
                QosTier::P1,
                req_head("/v1/objects/write", 2048),
                Some(up_rx),
                2,
            ),
        )
        .await
        .unwrap();
        assert!(matches!(res, Err(Error::ResourceExhausted(_))));
        cli.inner.credit_gate.grant_send_credit(u16::MAX);
        let mut rbuf = BytesMut::new();
        let mut saw_fin_err = false;
        for _ in 0..(MAX_QOS_DATA_QUEUE_LEN + 8) {
            let h = read_f(&mut sr, &mut rbuf).await;
            if h.stream_id < 900_000 && h.is_fin() && h.is_error() {
                saw_fin_err = true;
                break;
            }
        }
        assert!(
            saw_fin_err,
            "client must emit FIN|ERROR when outbound upload queue is full"
        );

        // 2. Inbound client stream queue full emits FLAG_FIN | FLAG_ERROR reset to server.
        let (cli_io2, srv_io2) = tokio::io::duplex(256 * 1024);
        let (mut sr2, mut sw2) = tokio::io::split(srv_io2);
        let cli2 = TcpMuxClient::spawn_parts(cli_io2, Duration::from_secs(5));
        let srv2 = tokio::spawn(async move {
            let mut b = BytesMut::new();
            let req = read_f(&mut sr2, &mut b).await;
            let mut first = resp_head(200);
            first.extend_from_slice(b"open");
            send_f(
                &mut sw2,
                QosTier::P1,
                FLAG_RESPONSE,
                req.opcode,
                req.stream_id,
                &first,
            )
            .await;
            for i in 0..20u8 {
                send_f(
                    &mut sw2,
                    QosTier::P1,
                    FLAG_RESPONSE,
                    req.opcode,
                    req.stream_id,
                    &[i; 64],
                )
                .await;
            }
            loop {
                let f = read_f(&mut sr2, &mut b).await;
                if !f.is_credit() && f.stream_id == req.stream_id && f.is_fin() && f.is_error() {
                    return;
                }
            }
        });
        let held_resp = exec(
            &cli2,
            opcode::OBJECTS_READ,
            QosTier::P1,
            req_head("/v1/objects/read", 0),
            None,
            5,
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), srv2)
            .await
            .unwrap()
            .unwrap();
        drop(held_resp);
    }
}
