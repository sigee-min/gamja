//! Server-side `GJRPC01` multiplexed TCP connection handler and stream table.

use super::{
    FrameParts, FrameSink, MAX_CONCURRENT_STREAMS, MAX_DISCARDING_STREAMS,
    ingress::{Ingress, IngressSender},
    read_frame, run_writer,
};
use crate::{
    rpc::{
        frame::{
            DEFAULT_WINDOW_BYTES, FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, FrameHeader, MAX_FRAME_BODY,
            RequestHead, ResponseHead, STREAM_CHUNK_BYTES,
        },
        qos::{CreditGate, CreditLease, QosScheduler, tier_for_opcode},
    },
    server::{PeerConnection, ResponseBody, ServerState, dispatch, limits::InboundBody},
};
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::{HeaderMap, Response};
use model::Error;
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{mpsc, watch},
};

/// Per-stream server ingress buffer capacity (`128 * 64 KiB = 8 MiB`, matching `MAX_WRITE_GROUP_BYTES`),
/// large enough to absorb disk `fsync` bursts while bounding per-stream buffering.
/// A full queue uses the admitted upload's progress deadline, not a fixed send timeout.
const SERVER_STREAM_CHANNEL_CAPACITY: usize = 128;

/// Normal queued response payload per P1/P2 tier, sized for two maximum-size frames.
const RESPONSE_QUEUE_BYTES_PER_TIER: usize = 2 * MAX_FRAME_BODY;

fn response_scheduler() -> QosScheduler<FrameParts> {
    QosScheduler::with_payload_budget(RESPONSE_QUEUE_BYTES_PER_TIER, FrameParts::total_payload_len)
}

/// Server-side `GJRPC01` multiplexed TCP connection loop with graceful shutdown drain.
pub(crate) async fn serve_connection<S>(
    stream: S,
    state: Arc<ServerState>,
    peer: Option<PeerConnection>,
    mut stopping: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if *stopping.borrow() {
        return;
    }
    let timeout = state.config.request_timeout;
    let (reader, writer) = tokio::io::split(stream);
    let sched = Arc::new(response_scheduler());
    let credit_gate = Arc::new(CreditGate::new(
        DEFAULT_WINDOW_BYTES,
        state.config.memory_reserve.clone(),
    ));

    let writer_sched = sched.clone();
    let writer_gate = credit_gate.clone();
    let writer_task = tokio::spawn(async move {
        run_writer(writer, writer_sched, writer_gate, timeout).await;
    });

    let mut conn = ServerMuxConn {
        sched,
        credit_gate,
        state,
        peer: peer.map(Arc::new),
        active_streams: ServerStreams::new(),
        response_aborts: Arc::new(Mutex::new(HashMap::new())),
        request_tasks: tokio::task::JoinSet::new(),
    };
    let graceful = conn.run_reader_loop(reader, timeout, &mut stopping).await;
    if graceful {
        conn.drain_and_shutdown(writer_task, timeout).await;
    } else {
        conn.shutdown(writer_task).await;
    }
}

#[derive(Clone)]
enum StreamSink {
    Open { tx: IngressSender },
    Discarding,
}

struct ServerStreams {
    entries: HashMap<u32, StreamSink>,
    open_count: usize,
    discarding_count: usize,
}

impl ServerStreams {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            open_count: 0,
            discarding_count: 0,
        }
    }

    fn open_len(&self) -> usize {
        self.open_count
    }

    fn get(&self, stream_id: u32) -> Option<StreamSink> {
        self.entries.get(&stream_id).cloned()
    }

    fn insert_open(&mut self, stream_id: u32, tx: IngressSender) {
        if let Some(prev) = self.entries.insert(stream_id, StreamSink::Open { tx }) {
            if matches!(prev, StreamSink::Discarding) {
                self.discarding_count -= 1;
                self.open_count += 1;
            }
        } else {
            self.open_count += 1;
        }
    }

    fn mark_discarding(&mut self, stream_id: u32) -> bool {
        match self.entries.get_mut(&stream_id) {
            Some(StreamSink::Discarding) => true,
            Some(slot @ StreamSink::Open { .. }) => {
                if self.discarding_count >= MAX_DISCARDING_STREAMS {
                    self.entries.remove(&stream_id);
                    self.open_count -= 1;
                    return false;
                }
                *slot = StreamSink::Discarding;
                self.open_count -= 1;
                self.discarding_count += 1;
                true
            }
            None => {
                if self.discarding_count >= MAX_DISCARDING_STREAMS {
                    return false;
                }
                self.entries.insert(stream_id, StreamSink::Discarding);
                self.discarding_count += 1;
                true
            }
        }
    }

    fn remove(&mut self, stream_id: u32) {
        if let Some(prev) = self.entries.remove(&stream_id) {
            match prev {
                StreamSink::Open { .. } => self.open_count -= 1,
                StreamSink::Discarding => self.discarding_count -= 1,
            }
        }
    }

    fn reap_closed_open(&mut self) -> bool {
        let closed_ids: Vec<u32> = self
            .entries
            .iter()
            .filter_map(|(&id, sink)| match sink {
                StreamSink::Open { tx, .. } if tx.is_closed() => Some(id),
                _ => None,
            })
            .collect();
        for id in closed_ids {
            if !self.mark_discarding(id) {
                return false;
            }
        }
        true
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.open_count = 0;
        self.discarding_count = 0;
    }
}

struct ServerMuxConn {
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    state: Arc<ServerState>,
    peer: Option<Arc<PeerConnection>>,
    active_streams: ServerStreams,
    response_aborts: Arc<Mutex<HashMap<u32, tokio::task::AbortHandle>>>,
    request_tasks: tokio::task::JoinSet<()>,
}

impl ServerMuxConn {
    fn abort_request(&self, stream_id: u32) {
        let abort = self.response_aborts.lock().remove(&stream_id);
        if let Some(abort) = abort {
            abort.abort();
        }
    }

    fn abort_open_streams(&self) {
        for (&stream_id, sink) in &self.active_streams.entries {
            if matches!(sink, StreamSink::Open { .. }) {
                self.abort_request(stream_id);
            }
        }
    }

    async fn run_reader_loop<R: AsyncRead + Unpin>(
        &mut self,
        mut reader: R,
        timeout: Duration,
        stopping: &mut watch::Receiver<bool>,
    ) -> bool {
        let mut read_buf = BytesMut::new();
        let sched = self.sched.clone();
        loop {
            if !self.reap_finished_tasks() || self.sched.is_closed() {
                return false;
            }
            // FIN releases receive credit before admission. A complete RPC
            // still owns its response until enqueue, including credit denials.
            // An unfinished upload still needs its next frame on time.
            let has_pending = || {
                self.credit_gate.has_pending_receive()
                    || (self.active_streams.open_len() == 0
                        && !self.response_aborts.lock().is_empty())
            };
            let mut was_pending = has_pending();
            let frame = tokio::select! {
                biased;
                _ = crate::http_server::wait_for_shutdown_signal(stopping) => return true,
                _ = self.sched.closed() => return false,
                res = read_frame(&mut reader, &mut read_buf, timeout, || {
                    // A pending delivery has its own bounded progress deadline.
                    // Give the connection a fresh idle interval once it drains.
                    let pending = has_pending();
                    let extend = was_pending || pending;
                    was_pending = pending;
                    extend
                }) => match res {
                    Ok(frame) => frame,
                    Err(_) => return false,
                }
            };
            let (hdr, payload) = frame;
            self.credit_gate.grant_send_credit(hdr.credit_window);
            if hdr.is_credit() {
                continue;
            }
            if hdr.is_response() {
                return false;
            }
            if hdr.is_error() {
                // Resets never depend on receive credit or ingress delivery.
                // The task registry also covers FIN-received and discarding streams.
                self.abort_request(hdr.stream_id);
                if hdr.is_fin() {
                    self.active_streams.remove(hdr.stream_id);
                } else if !self.active_streams.mark_discarding(hdr.stream_id) {
                    return false;
                }
                continue;
            }
            // The connection reader never waits on an individual body consumer.
            let keep_open = tokio::select! {
                biased;
                _ = crate::http_server::wait_for_shutdown_signal(stopping) => return true,
                _ = sched.closed() => return false,
                keep_open = async {
                    if let Some(sink) = self.active_streams.get(hdr.stream_id) {
                        self.handle_existing_stream_frame(sink, &hdr, payload).await
                    } else {
                        if let Ok(lease) = self.credit_gate.try_reserve(payload.len()) {
                            self.handle_new_stream_frame(hdr, payload, lease).await
                        } else {
                            self.reject_overloaded_stream(&hdr, "GJRPC01 receive window exhausted").await
                        }
                    }
                } => keep_open,
            };
            if !keep_open {
                return false;
            }
        }
    }

    fn reap_finished_tasks(&mut self) -> bool {
        let mut reaped = false;
        while self.request_tasks.try_join_next().is_some() {
            reaped = true;
        }
        if reaped && self.active_streams.open_len() > 0 {
            return self.active_streams.reap_closed_open();
        }
        true
    }

    async fn reject_overloaded_stream(&mut self, hdr: &FrameHeader, reason: &'static str) -> bool {
        match self.active_streams.get(hdr.stream_id) {
            Some(StreamSink::Discarding) => {
                if hdr.is_fin() {
                    self.active_streams.remove(hdr.stream_id);
                }
                return true;
            }
            Some(StreamSink::Open { .. }) => self.abort_request(hdr.stream_id),
            None => {}
        }
        if hdr.is_fin() {
            self.active_streams.remove(hdr.stream_id);
        } else if !self.active_streams.mark_discarding(hdr.stream_id) {
            return false;
        }
        let resp = crate::server::reply_error(Error::ResourceExhausted(reason.into()));
        stream_response_frames(&self.sched, &self.credit_gate, hdr, resp).await;
        true
    }

    async fn handle_existing_stream_frame(
        &mut self,
        sink: StreamSink,
        hdr: &FrameHeader,
        payload: Bytes,
    ) -> bool {
        let StreamSink::Open { tx } = sink else {
            if hdr.is_fin() {
                self.active_streams.remove(hdr.stream_id);
            }
            return true;
        };

        if !tx.is_closed() {
            match tx.try_send(payload) {
                Ok(true) => {
                    if hdr.is_fin() {
                        self.active_streams.remove(hdr.stream_id);
                    }
                    return true;
                }
                Ok(false) => {}
                Err(_) => {
                    return self
                        .reject_overloaded_stream(hdr, "GJRPC01 receive window exhausted")
                        .await;
                }
            }
        }

        if hdr.is_fin() {
            self.active_streams.remove(hdr.stream_id);
            true
        } else {
            self.active_streams.mark_discarding(hdr.stream_id)
        }
    }

    async fn handle_new_stream_frame(
        &mut self,
        hdr: FrameHeader,
        payload: Bytes,
        lease: CreditLease,
    ) -> bool {
        if self.request_tasks.len() >= MAX_CONCURRENT_STREAMS
            || self.active_streams.open_len() >= MAX_CONCURRENT_STREAMS
        {
            drop(lease);
            if !hdr.is_fin() && !self.active_streams.mark_discarding(hdr.stream_id) {
                return false;
            }
            stream_response_frames(
                &self.sched,
                &self.credit_gate,
                &hdr,
                crate::server::reply_error(Error::ResourceExhausted(
                    "GJRPC01 concurrent stream limit exceeded".into(),
                )),
            )
            .await;
            return true;
        }

        let (req_head, first_body) = match RequestHead::decode(&payload) {
            Ok((head, head_consumed)) => (head, payload.slice(head_consumed..)),
            Err(_) => {
                drop(lease);
                if !hdr.is_fin() && !self.active_streams.mark_discarding(hdr.stream_id) {
                    return false;
                }
                stream_response_frames(
                    &self.sched,
                    &self.credit_gate,
                    &hdr,
                    crate::server::reply_error(Error::InvalidArgument(
                        "invalid GJRPC01 request head".into(),
                    )),
                )
                .await;
                return true;
            }
        };
        let headers = req_head.headers;

        let first_body_empty = first_body.is_empty();
        if hdr.is_fin()
            && req_head
                .declared_len
                .is_none_or(|n| n == first_body.len() as u64)
        {
            drop(lease);
            let body = InboundBody::Inline((!first_body_empty).then_some(first_body));
            self.spawn_rpc_task(hdr, req_head.path, headers, body, None);
            return true;
        }

        let (tx, rx) = mpsc::channel(SERVER_STREAM_CHANNEL_CAPACITY);
        if !first_body_empty {
            let _ = tx.try_send(Ok(first_body));
        }
        drop(lease);

        let eof = hdr.is_fin() && first_body_empty && req_head.declared_len.is_none_or(|n| n == 0);
        let (body, upload) = InboundBody::mux(req_head.declared_len, rx, eof);
        if hdr.is_fin() {
            drop(tx);
            self.spawn_rpc_task(hdr, req_head.path, headers, body, None);
        } else {
            let (ingress_tx, ingress) =
                Ingress::new(tx, upload, self.sched.clone(), self.credit_gate.clone());
            self.spawn_rpc_task(hdr, req_head.path, headers, body, Some(ingress));
            self.active_streams.insert_open(hdr.stream_id, ingress_tx);
        }
        true
    }

    fn spawn_rpc_task(
        &mut self,
        hdr: FrameHeader,
        path: String,
        headers: hyper::HeaderMap,
        body: InboundBody,
        ingress: Option<Ingress>,
    ) {
        let state_c = self.state.clone();
        let peer_c = self.peer.clone();
        let sched_c = self.sched.clone();
        let gate_c = self.credit_gate.clone();
        let aborts_c = self.response_aborts.clone();
        let stream_id = hdr.stream_id;
        struct AbortMapCleanup {
            stream_id: u32,
            aborts: Arc<Mutex<HashMap<u32, tokio::task::AbortHandle>>>,
        }
        impl Drop for AbortMapCleanup {
            fn drop(&mut self) {
                self.aborts.lock().remove(&self.stream_id);
            }
        }
        let cleanup = AbortMapCleanup {
            stream_id,
            aborts: aborts_c,
        };
        let mut aborts = self.response_aborts.lock();
        let abort = self.request_tasks.spawn(async move {
            let _cleanup = cleanup;
            let rpc_req = dispatch::RpcRequest {
                path,
                headers,
                peer: peer_c,
                remote_addr: None,
                body,
            };
            let timed_out = {
                let request = async {
                    let response = dispatch::handle_rpc(rpc_req, state_c).await;
                    stream_response_frames(&sched_c, &gate_c, &hdr, response).await;
                };
                if let Some(ingress) = ingress {
                    tokio::pin!(request);
                    match tokio::select! {
                        biased;
                        _ = &mut request => None,
                        timed_out = ingress.forward() => Some(timed_out),
                    } {
                        Some(true) => true,
                        Some(false) => {
                            request.await;
                            false
                        }
                        None => false,
                    }
                } else {
                    request.await;
                    false
                }
            };
            if timed_out {
                // Dropping the request first signals its upload cancel guard and
                // releases the body receiver before emitting the terminal response.
                stream_response_frames(
                    &sched_c,
                    &gate_c,
                    &hdr,
                    crate::server::reply_error(Error::ResourceExhausted(
                        "GJRPC01 stream consumer backpressure timed out".into(),
                    )),
                )
                .await;
            }
        });
        aborts.insert(stream_id, abort);
    }

    async fn drain_and_shutdown(
        mut self,
        writer_task: tokio::task::JoinHandle<()>,
        timeout: Duration,
    ) {
        // Abort incomplete streaming uploads first so they cannot observe a spurious clean EOF
        // once senders are dropped, while allowing complete in-flight RPCs to flush responses.
        self.abort_open_streams();
        if !self.request_tasks.is_empty()
            && tokio::time::timeout(timeout, async {
                while self.request_tasks.join_next().await.is_some() {}
            })
            .await
            .is_err()
        {
            self.request_tasks.abort_all();
            while self.request_tasks.join_next().await.is_some() {}
        }
        self.active_streams.clear();
        self.sched.close();
        let _ = writer_task.await;
    }

    async fn shutdown(mut self, writer_task: tokio::task::JoinHandle<()>) {
        // Abort and join in-flight request tasks before dropping active stream senders so
        // truncated/timed-out uploads cannot observe a spurious clean EOF (`rx.recv() == None`).
        self.request_tasks.abort_all();
        while self.request_tasks.join_next().await.is_some() {}
        self.active_streams.clear();
        self.sched.close();
        let _ = writer_task.await;
    }
}

async fn stream_response_frames(
    sched: &QosScheduler<FrameParts>,
    credit_gate: &CreditGate,
    req_hdr: &FrameHeader,
    response: Response<ResponseBody>,
) {
    let status = response.status().as_u16();
    let base_flags = FLAG_RESPONSE
        | if (200..300).contains(&status) {
            0
        } else {
            FLAG_ERROR
        };
    let Ok(head_bytes) = ResponseHead::encode_parts(status, response.headers()) else {
        return;
    };
    let sink = FrameSink {
        sched,
        credit_gate,
        qos: tier_for_opcode(req_hdr.opcode),
        base_flags,
        opcode: req_hdr.opcode,
        stream_id: req_hdr.stream_id,
    };

    let mut body = response.into_body();
    let mut head_pending: Option<Bytes> = Some(head_bytes);
    let mut pending: Option<(Bytes, Bytes)> = None;
    let mut sent_any = false;
    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some((prev_head, prev_body)) = pending.take()
            && sink
                .push_framed(prev_head, prev_body, false, MAX_FRAME_BODY, &mut sent_any)
                .is_err()
        {
            emit_response_queue_reset(&sink, sent_any);
            return;
        }
        let prefix = head_pending.take().unwrap_or_default();
        pending = Some((prefix, data));
    }

    let (final_head, final_body) = pending
        .or_else(|| head_pending.map(|h| (h, Bytes::new())))
        .unwrap_or_default();
    if sink
        .push_framed(final_head, final_body, true, STREAM_CHUNK_BYTES, &mut sent_any)
        .is_err()
    {
        emit_response_queue_reset(&sink, sent_any);
    }
}

fn emit_response_queue_reset(sink: &FrameSink<'_>, sent_any: bool) {
    if !sent_any
        && let Ok(head) = ResponseHead::encode_parts(503, &HeaderMap::new())
        && let Ok(hdr) = sink.header(FLAG_RESPONSE | FLAG_FIN | FLAG_ERROR, head.len() as u32)
    {
        let _ = sink.push_reset(FrameParts::single(hdr, head));
        return;
    }
    sink.push_empty_reset();
}
