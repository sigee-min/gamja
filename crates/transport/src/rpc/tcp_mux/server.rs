//! Server-side `GJRPC01` multiplexed TCP connection handler and stream table.

use super::{
    MAX_CONCURRENT_STREAMS, MAX_DISCARDING_STREAMS,
    ingress::{Ingress, IngressSender},
    run_writer,
    writer::TCP_FRAME_ERRORS,
};
use crate::{
    rpc::{
        frame::{DEFAULT_WINDOW_BYTES, FLAG_RESPONSE, FrameHeader, MAX_FRAME_BODY},
        protocol::{
            FrameEmit, FrameParts, decode_inbound_request, read_frame_with_buf,
            stream_response_frames,
        },
        qos::{CreditGate, CreditLease, QosScheduler},
    },
    server::{PeerConnection, ServerState, dispatch, limits::InboundBody},
};
use bytes::{Bytes, BytesMut};
use hyper::Response;
use model::{Error, Result};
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

    #[cfg(test)]
    fn discarding_len(&self) -> usize {
        self.discarding_count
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
                res = read_frame_with_buf(&mut reader, &mut read_buf, timeout, &TCP_FRAME_ERRORS, || {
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
        push_response_frames(&self.sched, &self.credit_gate, hdr, resp).await;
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
            push_response_frames(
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

        let (req_head, headers, first_body) = match decode_inbound_request(&payload) {
            Ok(parts) => parts,
            Err(err) => {
                drop(lease);
                if !hdr.is_fin() && !self.active_streams.mark_discarding(hdr.stream_id) {
                    return false;
                }
                push_response_frames(
                    &self.sched,
                    &self.credit_gate,
                    &hdr,
                    crate::server::reply_error(err),
                )
                .await;
                return true;
            }
        };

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
                    push_response_frames(&sched_c, &gate_c, &hdr, response).await;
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
                push_response_frames(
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

impl FrameEmit for &QosScheduler<FrameParts> {
    async fn emit(&mut self, parts: FrameParts) -> Result<()> {
        let qos = parts.header.qos;
        self.push(qos, parts)
    }

    async fn emit_stream_reset(&mut self, parts: FrameParts) -> Result<()> {
        let header = parts.header;
        let replace = |f: &FrameParts| f.header.stream_id == header.stream_id;
        let result = self.push_reset_replacing(header.qos, parts, replace);
        let result = match result {
            Err(Error::ResourceExhausted(_)) if header.payload_len != 0 => {
                // The existing FIN|ERROR abort needs a slot but no payload budget.
                let abort = FrameParts::empty(FrameHeader {
                    flags: header.flags & !FLAG_RESPONSE,
                    payload_len: 0,
                    ..header
                });
                self.push_reset_replacing(header.qos, abort, replace)
            }
            result => result,
        };
        if matches!(&result, Err(Error::ResourceExhausted(_))) {
            // With no reset slot left, closing the connection terminates the caller's wait.
            self.close();
        }
        result
    }
}

async fn push_response_frames(
    mut sched: &QosScheduler<FrameParts>,
    credit_gate: &CreditGate,
    req_hdr: &FrameHeader,
    response: Response<crate::server::ResponseBody>,
) {
    let _ = stream_response_frames(&mut sched, req_hdr, response, credit_gate).await;
}

#[cfg(test)]
mod tests {
    use super::super::{READER_BACKPRESSURE_TIMEOUT, ingress::deliver_server_stream_frame};
    use super::*;
    use crate::rpc::frame::QosTier;

    #[test]
    fn pending_ingress_packs_one_byte_frames_and_releases_exact_credit() {
        use crate::rpc::frame::CREDIT_UNIT_BYTES;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MemoryLease(Arc<AtomicUsize>);
        impl Drop for MemoryLease {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let live = Arc::new(AtomicUsize::new(0));
        let denied = Arc::new(AtomicBool::new(true));
        let gate = Arc::new(CreditGate::new(
            2 * CREDIT_UNIT_BYTES,
            Some(Arc::new({
                let live = live.clone();
                let denied = denied.clone();
                move |bytes| {
                    assert_eq!(bytes, CREDIT_UNIT_BYTES);
                    if denied.load(Ordering::Acquire) {
                        return Err(Error::ResourceExhausted("memory reserve denied".into()));
                    }
                    live.fetch_add(1, Ordering::AcqRel);
                    Ok(Box::new(MemoryLease(live.clone())))
                }
            })),
        ));
        let (tx, _rx) = mpsc::channel(1);
        let (_control, upload) = watch::channel(None);
        let (sender, ingress) =
            Ingress::new(tx, upload, Arc::new(response_scheduler()), gate.clone());
        let chunk = Bytes::from_static(b"x");
        assert!(sender.try_send(chunk.clone()).is_err());
        assert_eq!(gate.window_units(), 2);
        denied.store(false, Ordering::Release);
        assert!(sender.try_send(Bytes::new()).unwrap());
        assert_eq!(gate.available_bytes(), 2 * CREDIT_UNIT_BYTES);
        assert_eq!(live.load(Ordering::Acquire), 0);
        assert!(sender.try_send(chunk.clone()).unwrap());
        assert_eq!(gate.available_bytes(), 2 * CREDIT_UNIT_BYTES - 1);
        assert_eq!(live.load(Ordering::Acquire), 1);
        for _ in 1..2 * CREDIT_UNIT_BYTES {
            assert!(sender.try_send(chunk.clone()).unwrap());
        }
        assert_eq!(gate.available_bytes(), 0);
        assert_eq!(live.load(Ordering::Acquire), 2);
        assert!(sender.try_send(chunk.clone()).is_err());
        assert_eq!(live.load(Ordering::Acquire), 2);
        drop(ingress);
        assert_eq!(gate.window_units(), 2);
        assert_eq!(live.load(Ordering::Acquire), 0);
        assert!(!sender.try_send(chunk).unwrap());
    }

    #[tokio::test]
    async fn server_streams_bounds_and_backpressure_isolation() {
        let mut streams = ServerStreams::new();
        for id in 1..=MAX_DISCARDING_STREAMS as u32 {
            assert!(streams.mark_discarding(id));
        }
        assert_eq!(streams.discarding_len(), MAX_DISCARDING_STREAMS);
        assert!(!streams.mark_discarding(MAX_DISCARDING_STREAMS as u32 + 1));
        streams.remove(1);
        assert!(streams.mark_discarding(MAX_DISCARDING_STREAMS as u32 + 1));

        let (tx, rx) = mpsc::channel(4);
        let (_body, upload) = InboundBody::mux(None, rx, false);
        for i in 0..4u8 {
            assert!(
                deliver_server_stream_frame(&tx, Bytes::from(vec![i; 16]), upload.clone())
                    .await
                    .is_ok()
            );
        }
        let t0 = tokio::time::Instant::now();
        assert_eq!(
            deliver_server_stream_frame(&tx, Bytes::from(vec![9u8; 16]), upload).await,
            Err(true)
        );
        assert!(t0.elapsed() < Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn full_ingress_queue_observes_upload_activation_progress_and_expiry() {
        let (tx, rx) = mpsc::channel(1);
        let (mut body, upload) = InboundBody::mux(None, rx, false);
        tx.try_send(Ok(Bytes::from_static(b"first"))).unwrap();
        let pending = tokio::spawn({
            let tx = tx.clone();
            let upload = upload.clone();
            async move { deliver_server_stream_frame(&tx, Bytes::from_static(b"second"), upload).await }
        });
        tokio::task::yield_now().await;
        tokio::time::advance(READER_BACKPRESSURE_TIMEOUT / 2).await;
        let timeout = Duration::from_millis(200);
        let control = body.upload_control(timeout);
        // The queue cannot drain a complete frame yet, but the storage
        // consumer receives successive bandwidth grants.
        for _ in 0..4 {
            tokio::time::advance(timeout / 2).await;
            control.progress().unwrap();
            assert!(!pending.is_finished());
        }
        assert_eq!(body.next_chunk().await.unwrap().unwrap(), b"first"[..]);
        assert_eq!(pending.await.unwrap(), Ok(()));
        let pending = tokio::spawn(async move {
            deliver_server_stream_frame(&tx, Bytes::from_static(b"third"), upload).await
        });
        tokio::task::yield_now().await;
        // No more grants: the one full queue expires and the reader can
        // discard this stream without discarding any other stream.
        tokio::time::advance(timeout + Duration::from_millis(1)).await;
        assert_eq!(pending.await.unwrap(), Err(true));
        assert_eq!(body.next_chunk().await.unwrap().unwrap(), b"second"[..]);
    }

    #[tokio::test(start_paused = true)]
    async fn pending_ingress_extends_only_the_idle_frame_boundary() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, mut reader) = tokio::io::duplex(64);
        let timeout = Duration::from_millis(100);
        let read = tokio::spawn(async move {
            read_frame_with_buf(
                &mut reader,
                &mut BytesMut::new(),
                timeout,
                &TCP_FRAME_ERRORS,
                || true,
            )
            .await
        });
        tokio::time::sleep(timeout * 3).await;
        assert!(!read.is_finished());
        // Once the first header byte has arrived, the wire deadline is fixed.
        writer.write_all(&[0x47]).await.unwrap();
        tokio::time::sleep(timeout * 2).await;
        assert!(
            matches!(read.await.unwrap(), Err(Error::OutcomeUnknown(message))
            if message.as_ref() == TCP_FRAME_ERRORS.header_timeout)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paced_ingress_backpressure_completes_small_chunks_and_releases_on_reset() -> Result<()>
    {
        use crate::{
            ServerConfig,
            rpc::{
                frame::{CREDIT_UNIT_BYTES, RequestHead, opcode},
                tcp_mux::TcpMuxClient,
            },
            server::{MultiplexServices, ObjectServices},
            start_multiplex, wire,
        };
        use contracts::{ObjectService, test_support::MemObjects, upload::UploadControl};
        use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
        use model::{DatasetId, ObjectCondition};
        use std::{
            io::{self, Read},
            num::NonZeroU64,
            sync::atomic::{AtomicUsize, Ordering},
        };
        use tokio::sync::Notify;

        // The storage consumer stops pulling chunks but keeps renewing the
        // admitted upload lifetime, just as a progressing bandwidth limiter can.
        struct PacedObjects {
            inner: MemObjects,
            started: mpsc::Sender<UploadControl>,
            canceled: mpsc::Sender<io::ErrorKind>,
            resume: Option<Arc<Notify>>,
            drained: Arc<Notify>,
        }
        impl ObjectService for PacedObjects {
            contracts::delegate_object_service!(self => self.inner;
                head_object, get_range, list_objects, delete_object, rename_object,
            );

            fn put_object(
                &self,
                dataset: DatasetId,
                key: &str,
                input: &mut dyn Read,
                condition: ObjectCondition,
                metadata: &[u8],
            ) -> Result<model::PutOutcome> {
                let mut first = [0; 1];
                input.read_exact(&mut first)?;
                let control = UploadControl::current();
                self.started.try_send(control.clone()).unwrap();
                if let Some(resume) = &self.resume {
                    tokio::runtime::Handle::current().block_on(control.run(resume.notified()))?;
                    // Allow one quota-sized grant to drain, then pace again.
                    // The ingress must release delivered slab credit while
                    // retaining the remaining small frames in wire order.
                    let mut partial = vec![0; 8 * FRAME];
                    input.read_exact(&mut partial)?;
                    self.drained.notify_one();
                    tokio::runtime::Handle::current().block_on(control.run(resume.notified()))?;
                    return self.inner.put_object(
                        dataset,
                        key,
                        &mut first.as_slice().chain(partial.as_slice()).chain(input),
                        condition,
                        metadata,
                    );
                }
                let error = tokio::runtime::Handle::current()
                    .block_on(control.run(std::future::pending::<()>()))
                    .unwrap_err();
                self.canceled.try_send(error.kind()).unwrap();
                Err(error.into())
            }
        }

        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        const FRAME: usize = 1024;
        // Even if every four 1 KiB frames are packed into a slab, the
        // downstream body queue must fill before the second burst arrives.
        const FRAME_COUNT: usize =
            (SERVER_STREAM_CHANNEL_CAPACITY + 32) * CREDIT_UNIT_BYTES / FRAME;

        #[derive(Default)]
        struct Leases {
            acquired: AtomicUsize,
            live: AtomicUsize,
            work_live: AtomicUsize,
            changed: Notify,
        }
        struct Hold(Arc<Leases>);
        impl Drop for Hold {
            fn drop(&mut self) {
                self.0.live.fetch_sub(1, Ordering::AcqRel);
                self.0.changed.notify_one();
            }
        }
        struct WorkHold(Arc<Leases>);
        impl Drop for WorkHold {
            fn drop(&mut self) {
                self.0.work_live.fetch_sub(1, Ordering::AcqRel);
                self.0.changed.notify_one();
            }
        }

        // Exercise both reset paths (before and after FIN), then a successful
        // upload with more small frames than the former metadata cap.
        for reset_after_fin in [Some(false), Some(true), None] {
            let fin = reset_after_fin == Some(true);
            let resume = reset_after_fin.is_none().then(|| Arc::new(Notify::new()));
            let leases = Arc::new(Leases::default());
            let (started_tx, mut started) = mpsc::channel(1);
            let (canceled_tx, mut canceled) = mpsc::channel(1);
            let mut config = ServerConfig::loopback(0, TOKEN);
            config.max_workers = if fin { 1 } else { 2 };
            config.io_worker_threads = Some(2);
            config.request_timeout = Duration::from_secs(1);
            config.object_activation_digest = Some([0x3C; 32]);
            config.memory_reserve = Some(Arc::new({
                let leases = leases.clone();
                move |bytes| -> Result<Box<dyn Send + Sync>> {
                    if bytes == CREDIT_UNIT_BYTES {
                        leases.live.fetch_add(1, Ordering::AcqRel);
                        leases.acquired.fetch_add(1, Ordering::AcqRel);
                        leases.changed.notify_one();
                        Ok(Box::new(Hold(leases.clone())))
                    } else {
                        leases.work_live.fetch_add(1, Ordering::AcqRel);
                        Ok(Box::new(WorkHold(leases.clone())))
                    }
                }
            }));
            let service = Arc::new(PacedObjects {
                inner: MemObjects::new(),
                started: started_tx,
                canceled: canceled_tx,
                resume: resume.clone(),
                drained: Arc::new(Notify::new()),
            });
            let server = start_multiplex(
                config,
                MultiplexServices::default()
                    .with_objects(ObjectServices::single(
                        service.clone(),
                        NonZeroU64::new(7).unwrap(),
                    ))
                    .with_controller_api(Arc::new(|r| {
                        assert_eq!(r.body, b"{}");
                        Box::pin(async { crate::ControllerHttpResponse::json(200, b"{}".to_vec()) })
                    })),
            )?;
            let client =
                TcpMuxClient::connect(server.address(), "127.0.0.1", None, Duration::from_secs(10))
                    .await?;
            let mut headers = HeaderMap::new();
            for (name, value) in [
                (CONTENT_TYPE.as_str(), "application/x-gamja-rpc"),
                (AUTHORIZATION.as_str(), &format!("Bearer {TOKEN}")),
                (contracts::headers::OWNER_EPOCH, "7"),
                (contracts::headers::OBJECT_SCOPE, "user"),
            ] {
                headers.insert(
                    hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    HeaderValue::from_str(value).unwrap(),
                );
            }

            let mut request = wire::Encoder::request(wire::WRITE_OBJECT);
            request.dataset(DatasetId(1));
            request.string("paced")?;
            request.condition(ObjectCondition::Missing);
            request.metadata(b"")?;
            let request = request.finish()?;
            let mut prefix = BytesMut::new();
            prefix.extend_from_slice(&(request.len() as u32).to_le_bytes());
            prefix.extend_from_slice(&request);
            let head = RequestHead::encode_parts("/v1/objects/write", None, &headers)?;
            let (upload_tx, upload_rx) = mpsc::channel(FRAME_COUNT + 1);
            upload_tx.send(Ok(prefix.freeze())).await.unwrap();
            let upload = tokio::spawn({
                let client = client.clone();
                async move {
                    client
                        .execute(
                            opcode::OBJECTS_WRITE,
                            QosTier::P1,
                            head,
                            Some(upload_rx),
                            None,
                            Duration::from_secs(10),
                        )
                        .await
                }
            });
            let chunk = Bytes::from_static(&[0xAC; FRAME]);
            upload_tx.send(Ok(chunk.clone())).await.unwrap();
            let control = tokio::time::timeout(Duration::from_secs(2), started.recv())
                .await
                .unwrap()
                .unwrap();
            for _ in 1..FRAME_COUNT {
                upload_tx.send(Ok(chunk.clone())).await.unwrap();
            }
            let mut upload_tx = Some(upload_tx);
            if fin {
                drop(upload_tx.take());
            }

            // The real downstream queue and pump are full: the remaining
            // frames must be retained in bounded ingress, not consumed or lost.
            tokio::time::timeout(Duration::from_secs(2), async {
                while leases.acquired.load(Ordering::Acquire)
                    < FRAME_COUNT * FRAME / CREDIT_UNIT_BYTES
                    || leases.live.load(Ordering::Acquire) < 8
                {
                    leases.changed.notified().await;
                }
            })
            .await
            .expect("reader must continue past a saturated upload");
            for _ in 0..12 {
                tokio::time::sleep(READER_BACKPRESSURE_TIMEOUT * 2).await;
                control.progress().unwrap();
                assert!(!upload.is_finished());
            }

            // A P1 RPC that requires no storage worker must complete on the
            // same connection, even though the upload is still pacing.
            let activation =
                RequestHead::encode_parts(wire::OBJECT_ACTIVATION_PATH, Some(0), &headers)?;
            let response = client
                .execute(
                    opcode::OBJECTS_ACTIVATION,
                    QosTier::P1,
                    activation.clone(),
                    None,
                    None,
                    Duration::from_secs(1),
                )
                .await?;
            assert_eq!(response.status, 200);
            assert!(leases.live.load(Ordering::Acquire) >= 8);
            assert!(!upload.is_finished());

            let probe = Bytes::from_static(b"{}");
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            let probe_head =
                RequestHead::encode_parts("/v1/ctrl/enroll", Some(probe.len() as u64), &headers)?;
            if !fin {
                assert_eq!(
                    client
                        .execute(
                            opcode::CUSTOM_PATH,
                            QosTier::P0,
                            probe_head.clone(),
                            None,
                            Some(probe.clone()),
                            Duration::from_secs(1),
                        )
                        .await?
                        .status,
                    200,
                );
            }

            if let Some(resume) = resume {
                // More legal wire frames than the former metadata cap, but
                // still much less than the advertised byte credit. The first
                // burst has already saturated the downstream body queue.
                let additional = DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES - 1;
                let sender = upload_tx.take().unwrap();
                let mut expected = vec![0xAC; FRAME_COUNT * FRAME];
                for i in 0..additional {
                    let data = vec![(i % 251) as u8; FRAME];
                    expected.extend_from_slice(&data);
                    sender.send(Ok(Bytes::from(data))).await.unwrap();
                }
                drop(sender);
                tokio::time::timeout(Duration::from_secs(2), async {
                    while leases.live.load(Ordering::Acquire)
                        < additional * FRAME / CREDIT_UNIT_BYTES
                    {
                        leases.changed.notified().await;
                    }
                })
                .await
                .expect("small chunks must remain admissible within the advertised byte credit");
                for _ in 0..4 {
                    tokio::time::sleep(READER_BACKPRESSURE_TIMEOUT * 2).await;
                    control.progress().unwrap();
                    assert!(
                        leases.live.load(Ordering::Acquire)
                            >= additional * FRAME / CREDIT_UNIT_BYTES
                    );
                    assert!(!upload.is_finished());
                }
                // Even beyond the old metadata cap, unrelated control and
                // ordinary RPCs still progress within the payload window.
                assert_eq!(
                    client
                        .execute(
                            opcode::CUSTOM_PATH,
                            QosTier::P0,
                            probe_head.clone(),
                            None,
                            Some(probe.clone()),
                            Duration::from_secs(1),
                        )
                        .await?
                        .status,
                    200,
                );
                assert_eq!(
                    client
                        .execute(
                            opcode::OBJECTS_ACTIVATION,
                            QosTier::P1,
                            activation,
                            None,
                            None,
                            Duration::from_secs(1),
                        )
                        .await?
                        .status,
                    200,
                );
                let before_grant = leases.live.load(Ordering::Acquire);
                resume.notify_one();
                tokio::time::timeout(Duration::from_secs(2), service.drained.notified())
                    .await
                    .expect("one quota grant must let the consumer progress");
                tokio::time::timeout(Duration::from_secs(2), async {
                    while leases.live.load(Ordering::Acquire) >= before_grant {
                        leases.changed.notified().await;
                    }
                })
                .await
                .expect("one quota grant must release packed receive credit");
                control.progress().unwrap();
                assert!(!upload.is_finished());
                resume.notify_one();
                let response = upload.await.unwrap()?;
                assert_eq!(response.status, 200);
                let object = service.inner.head_object(DatasetId(1), "paced")?;
                let mut data = Vec::new();
                assert_eq!(object.size, expected.len() as u64);
                service
                    .inner
                    .get_range(&object, 0, object.size, &mut data)?;
                assert_eq!(data, expected);
                assert_eq!(leases.live.load(Ordering::Acquire), 0);
                client.close();
                server.shutdown()?;
                continue;
            }

            // Dropping the client request sends the normal FIN|ERROR reset.
            // Neither continued quota progress nor a prior FIN may mask it.
            upload.abort();
            assert!(matches!(upload.await, Err(error) if error.is_cancelled()));
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), canceled.recv())
                    .await
                    .unwrap(),
                Some(io::ErrorKind::ConnectionAborted),
            );
            // Wait for both ingress slab leases and the canceled upload's Work
            // reservation (dropped after Work's worker permit) before probing P0.
            tokio::time::timeout(Duration::from_secs(2), async {
                while leases.live.load(Ordering::Acquire) != 0
                    || leases.work_live.load(Ordering::Acquire) != 0
                {
                    leases.changed.notified().await;
                }
            })
            .await
            .expect("reset must release every pending receive lease and worker permit");
            drop(upload_tx);

            // In the FIN case the sole worker must be free again, and the connection
            // must remain usable for a subsequent P0 request.
            assert_eq!(
                client
                    .execute(
                        opcode::CUSTOM_PATH,
                        QosTier::P0,
                        probe_head,
                        None,
                        Some(probe),
                        Duration::from_secs(2),
                    )
                    .await?
                    .status,
                200,
            );
            assert!(!client.is_closed());
            client.close();
            server.shutdown()?;
        }
        Ok(())
    }

    #[test]
    fn tcp_mux_single_frame_fin_inline_rpc_roundtrip() -> Result<()> {
        use crate::{
            ServerConfig,
            rpc::{RpcClient, RpcRequestBody},
            server::{MultiplexServices, ObjectServices},
            start_multiplex, wire,
        };
        use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
        use std::num::NonZeroU64;

        let tok = "0123456789abcdef0123456789abcdef";
        let mut cfg = ServerConfig::loopback(0, tok);
        cfg.object_activation_digest = Some([0x3Cu8; 32]);
        let srv = start_multiplex(
            cfg,
            MultiplexServices::default()
                .with_objects(ObjectServices::default().with_epoch(NonZeroU64::new(7).unwrap()))
                .with_controller_api(Arc::new(|r| {
                    assert_eq!(r.body, b"{}");
                    Box::pin(async { crate::ControllerHttpResponse::json(200, b"{}".to_vec()) })
                })),
        )?;
        let rpc = RpcClient::new(
            srv.address(),
            "127.0.0.1".into(),
            None,
            Duration::from_secs(5),
        );
        let mut hdrs = HeaderMap::new();
        for (k, v) in [
            (CONTENT_TYPE.as_str(), "application/x-gamja-rpc"),
            (AUTHORIZATION.as_str(), &format!("Bearer {tok}")),
            (contracts::headers::OWNER_EPOCH, "7"),
            (contracts::headers::OBJECT_SCOPE, "user"),
        ] {
            hdrs.insert(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        assert_eq!(
            rpc.send(
                wire::OBJECT_ACTIVATION_PATH,
                &hdrs,
                RpcRequestBody::Bytes(&[]),
                Some(0)
            )?
            .status,
            200
        );
        assert!(rpc.is_connected());
        assert_eq!(
            rpc.send(
                wire::OBJECT_ACTIVATION_PATH,
                &hdrs,
                RpcRequestBody::Bytes(b"x"),
                Some(1)
            )?
            .status,
            400
        );
        for path in ["/v1/control", "/v1/repl/shard/replicate"] {
            assert_eq!(
                rpc.send(path, &hdrs, RpcRequestBody::Bytes(&[]), Some(0))?
                    .status,
                400
            );
        }
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let req = Bytes::from_static(b"{}");
        for decl in [Some(req.len() as u64), None] {
            assert_eq!(
                rpc.send(
                    "/v1/ctrl/enroll",
                    &hdrs,
                    RpcRequestBody::Owned(req.clone()),
                    decl
                )?
                .status,
                200
            );
        }
        srv.shutdown()
    }

    #[tokio::test]
    async fn a55_server_outbound_queue_full_emits_fin_error_reset() {
        use crate::rpc::{
            frame::{FLAG_ERROR, FLAG_FIN, QosTier, opcode},
            protocol::forward_response_frame,
            qos::MAX_QOS_DATA_QUEUE_LEN,
        };

        let gate = CreditGate::new(DEFAULT_WINDOW_BYTES, None);
        for (count, payload) in [
            (MAX_QOS_DATA_QUEUE_LEN, Bytes::new()),
            (
                RESPONSE_QUEUE_BYTES_PER_TIER / MAX_FRAME_BODY,
                Bytes::from(vec![0; MAX_FRAME_BODY]),
            ),
        ] {
            let sched = response_scheduler();
            for i in 0..count {
                let header = FrameHeader::new(
                    QosTier::P1,
                    FLAG_FIN,
                    opcode::TABLE_OP,
                    10_000 + i as u32,
                    payload.len() as u32,
                    64,
                )
                .unwrap();
                sched
                    .push(QosTier::P1, FrameParts::single(header, payload.clone()))
                    .unwrap();
            }
            let req_hdr =
                FrameHeader::new(QosTier::P1, FLAG_FIN, opcode::TABLE_OP, 42, 0, 64).unwrap();
            let resp = crate::server::reply_error(Error::InvalidArgument("x".into()));
            push_response_frames(&sched, &gate, &req_hdr, resp).await;

            let reset = std::iter::from_fn(|| sched.try_pop())
                .find(|frame| frame.header.stream_id == 42)
                .expect("server must emit a reset when the outbound queue is full");
            assert!(reset.header.is_response() && reset.header.is_fin() && reset.header.is_error());
            assert_eq!(
                crate::rpc::frame::ResponseHead::decode(&reset.head)
                    .unwrap()
                    .0
                    .status,
                503
            );
        }

        // Mid-stream abort frame (FLAG_FIN | FLAG_ERROR without FLAG_RESPONSE) fails response stream cleanly.
        let (tx, mut rx) = mpsc::channel(4);
        let reset_hdr = FrameHeader::new(
            QosTier::P1,
            FLAG_FIN | FLAG_ERROR,
            opcode::TABLE_OP,
            42,
            0,
            64,
        )
        .unwrap();
        assert!(forward_response_frame(&tx, &reset_hdr, Bytes::new(), 42, "mismatch").await);
        assert!(matches!(
            rx.recv().await,
            Some(Err(Error::ResourceExhausted(_)))
        ));
    }

    #[tokio::test]
    async fn server_response_aborts_when_reset_byte_headroom_is_exhausted() {
        use crate::rpc::{
            frame::{FLAG_ERROR, FLAG_FIN, ResponseHead, opcode},
            protocol::open_response_stream,
            qos::RESET_PAYLOAD_HEADROOM,
        };

        let data = Bytes::from_static(b"queued response");
        let sched = QosScheduler::with_payload_budget(data.len(), FrameParts::total_payload_len);
        let gate = CreditGate::new(DEFAULT_WINDOW_BYTES, None);
        let tier = QosTier::P1;
        let data_hdr = FrameHeader::new(
            tier,
            FLAG_RESPONSE | FLAG_FIN,
            opcode::TABLE_OP,
            1,
            data.len() as u32,
            64,
        )
        .unwrap();
        sched
            .push(tier, FrameParts::single(data_hdr, data.clone()))
            .unwrap();

        // Fill the reset headroom with real header-only 503s through the response path.
        let reset_size = ResponseHead::encode_parts(503, &hyper::HeaderMap::new())
            .unwrap()
            .len();
        let reset_count = (RESET_PAYLOAD_HEADROOM / reset_size) as u32;
        let overflow_id = reset_count + 2;
        for id in 2..=overflow_id {
            let req = FrameHeader::new(tier, FLAG_FIN, opcode::TABLE_OP, id, 0, 64).unwrap();
            let response = crate::server::reply_error(Error::InvalidArgument("x".into()));
            push_response_frames(&sched, &gate, &req, response).await;
        }
        assert!(!sched.is_closed());
        sched
            .push(QosTier::P0, FrameParts::empty(FrameHeader::credit(64)))
            .unwrap();
        assert!(sched.try_pop().unwrap().header.is_credit());
        assert_eq!(sched.try_pop().unwrap().head, data);
        for id in 2..overflow_id {
            let reset = sched.try_pop().unwrap();
            assert_eq!(reset.header.stream_id, id);
            assert_eq!(ResponseHead::decode(&reset.head).unwrap().0.status, 503);
        }
        let abort = sched
            .try_pop()
            .expect("overloaded response must have a terminal reset");
        assert_eq!(abort.header.qos, tier);
        assert_eq!(abort.header.flags, FLAG_FIN | FLAG_ERROR);
        assert_eq!(abort.header.payload_len, 0);
        assert_eq!(abort.total_payload_len(), 0);
        assert!(matches!(
            open_response_stream(abort.header, abort.head, overflow_id),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(sched.try_pop().is_none());
    }
}
