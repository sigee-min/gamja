//! Client-side persistent multiplexed `GJRPC01` TCP / TCP mTLS connection.

mod io;
mod stream;

use super::{FrameParts, run_writer};
use crate::rpc::{
    RpcResponse,
    frame::{DEFAULT_WINDOW_BYTES, FLAG_ERROR, FLAG_FIN, FrameHeader, QosTier},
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

    fn alloc_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    /// Replace queued frames for `stream_id` with a bounded `FIN|ERROR` reset frame.
    /// A failed admission must not tear down healthy sibling streams on the same connection.
    fn reset_stream(&self, qos: QosTier, opcode: u8, stream_id: u32) {
        if let Ok(reset) = FrameHeader::new(
            qos,
            FLAG_FIN | FLAG_ERROR,
            opcode,
            stream_id,
            0,
            self.credit_gate.window_units(),
        ) {
            let _ = self
                .sched
                .push_reset_replacing(qos, FrameParts::empty(reset), |f| {
                    f.header.stream_id == stream_id
                });
        }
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
