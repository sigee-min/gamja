//! `GJRPC01` 16-byte binary multiplexed mTLS over TCP Mux,
//! plus `hyper` + `tokio-rustls` HTTP/1.1 client for `:7443` `gamja-controller`.

pub mod http_ctrl;
pub mod http_json;
pub(crate) mod runtime;

#[cfg(not(feature = "rpc"))]
pub(crate) use runtime::{block_on_rpc, rpc_runtime};

crate::cfg_items! {
    feature = "rpc" => {
    pub mod frame;
    pub mod protocol;
    pub mod qos;
    pub mod tcp_mux;

    #[cfg(feature = "table")]
    pub(crate) use runtime::spawn_on_rpc;
    pub(crate) use runtime::{RpcRequestBody, RpcResponse, block_on_rpc, rpc_runtime};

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

    pub(crate) struct PinnedSession {
        lane_idx: usize,
        session: Arc<TcpMuxClient>,
    }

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

        pub(crate) fn pin_session(&self, timeout_override: Option<Duration>) -> Result<PinnedSession> {
            let timeout = timeout_override.unwrap_or(self.inner.timeout);
            let lane_idx = self.select_lane();
            let session = self.get_or_connect(lane_idx, timeout)?;
            Ok(PinnedSession { lane_idx, session })
        }

        pub(crate) fn send_with_timeout(
            &self,
            path: &str,
            headers: &HeaderMap,
            body: RpcRequestBody<'_>,
            declared_len: Option<u64>,
            timeout_override: Option<Duration>,
        ) -> Result<RpcResponse> {
            let pinned = self.pin_session(timeout_override)?;
            self.send_on_session(&pinned, path, headers, body, declared_len, timeout_override)
        }

        pub(crate) fn send_on_session(
            &self,
            pinned: &PinnedSession,
            path: &str,
            headers: &HeaderMap,
            body: RpcRequestBody<'_>,
            declared_len: Option<u64>,
            timeout_override: Option<Duration>,
        ) -> Result<RpcResponse> {
            let timeout = timeout_override.unwrap_or(self.inner.timeout);
            let head_bytes = RequestHead::encode_parts(path, declared_len, headers)?;
            let opcode = opcode_for_route(path);
            let spec = |qos| SendSpec {
                lane_idx: pinned.lane_idx,
                session: Arc::clone(&pinned.session),
                opcode,
                qos,
                head_bytes,
                timeout,
            };

            match body {
                RpcRequestBody::Bytes(slice) => {
                    let qos = tier_for_request(path, slice);
                    self.send_inline(spec(qos), Bytes::copy_from_slice(slice))
                }
                RpcRequestBody::Reader(reader) => {
                    self.send_reader(spec(qos::tier_for_route(path)), reader)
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

        #[cfg(feature = "table")]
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

    }
}
