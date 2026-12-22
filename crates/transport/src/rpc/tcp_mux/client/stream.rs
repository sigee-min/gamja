//! Per-stream request submission, upload chunking, and response streaming for [`TcpMuxClient`].

use super::{
    ISOLATED_BACKPRESSURE, ISOLATED_NONE, ISOLATED_WRITER_CLOSED, InFlightEntry, TcpMuxInner,
};
use crate::rpc::{
    RpcResponse,
    frame::{FLAG_ERROR, FLAG_FIN, FrameHeader, QosTier, STREAM_CHUNK_BYTES},
    protocol::{
        FrameParts, InlineRequest, ResponseOpen, alloc_stream_id, emit_inline_request,
        forward_response_frame, next_upload_first_frame, open_response_stream,
    },
};
use bytes::Bytes;
use model::{Error, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

/// On a dropped request, remove its queued upload frames and send the existing
/// reset frame. A received FIN removes the entry; an upload that has not yet
/// reached a terminal transition under the shard lock still needs one reset.
struct InFlightGuard {
    stream_id: u32,
    inner: Arc<TcpMuxInner>,
    qos: QosTier,
    opcode: u8,
    upload: Option<(tokio::task::JoinHandle<()>, Arc<AtomicBool>)>,
}

impl InFlightGuard {
    fn new(stream_id: u32, inner: Arc<TcpMuxInner>, qos: QosTier, opcode: u8) -> Self {
        Self {
            stream_id,
            inner,
            qos,
            opcode,
            upload: None,
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let upload_done = self.upload.take().map(|(upload, done)| {
            upload.abort();
            done
        });
        let mut map = self.inner.shard_for(self.stream_id).lock();
        let removed = map.remove(&self.stream_id).is_some();
        let unfinished = upload_done.is_some_and(|done| !done.load(Ordering::Acquire));
        if removed || unfinished {
            reset_upload(&self.inner, self.qos, self.opcode, self.stream_id);
        }
    }
}

pub(super) async fn execute(
    inner: &Arc<TcpMuxInner>,
    opcode: u8,
    qos: QosTier,
    head_bytes: Bytes,
    upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
    inline_body: Option<Bytes>,
    timeout: Duration,
) -> Result<RpcResponse> {
    let stream_id = alloc_stream_id(&inner.next_stream_id);
    let (resp_tx, mut resp_rx) = mpsc::channel(8);
    let isolated = Arc::new(AtomicU8::new(ISOLATED_NONE));
    {
        let mut map = inner.shard_for(stream_id).lock();
        if inner.closed.load(Ordering::Acquire) || inner.sched.is_closed() {
            return Err(Error::OutcomeUnknown(
                "RPC TCP mux connection closed".into(),
            ));
        }
        map.insert(
            stream_id,
            InFlightEntry {
                tx: resp_tx,
                isolated: isolated.clone(),
            },
        );
    }
    let mut guard = InFlightGuard::new(stream_id, inner.clone(), qos, opcode);

    guard.upload = send_request(
        inner,
        stream_id,
        opcode,
        qos,
        head_bytes,
        upload_rx,
        inline_body,
    )
    .await?;

    let first = tokio::time::timeout(timeout, resp_rx.recv())
        .await
        .map_err(|_| Error::OutcomeUnknown("GJRPC01 response timed out".into()))?
        .ok_or_else(|| {
            if isolated.load(Ordering::Acquire) == ISOLATED_BACKPRESSURE {
                Error::ResourceExhausted("GJRPC01 stream consumer backpressure exceeded".into())
            } else {
                Error::OutcomeUnknown("GJRPC01 stream closed before reply".into())
            }
        })??;

    let (hdr, payload) = first;
    match open_response_stream(hdr, payload, stream_id)? {
        ResponseOpen::Buffered(resp) => Ok(resp),
        ResponseOpen::Streaming { tx, response } => {
            let inner = inner.clone();
            let lifetime_token = crate::rpc::runtime::current_rpc_lifetime_token();
            tokio::spawn(async move {
                let _lifetime_token = lifetime_token;
                let _guard = guard;
                loop {
                    let next = tokio::select! {
                        _ = tx.closed() => return,
                        res = tokio::time::timeout(timeout, resp_rx.recv()) => res,
                    };
                    match next {
                        Ok(Some(Ok((frame_hdr, data)))) => {
                            let done = forward_response_frame(
                                &tx,
                                &frame_hdr,
                                data,
                                stream_id,
                                "mismatched GJRPC01 TCP response frame",
                            )
                            .await;
                            let _ = inner.sched.push(
                                QosTier::P0,
                                FrameParts::empty(FrameHeader::credit(
                                    inner.credit_gate.window_units(),
                                )),
                            );
                            if done {
                                return;
                            }
                        }
                        Ok(Some(Err(err))) => {
                            send_terminal_error(&tx, err, timeout).await;
                            return;
                        }
                        Ok(None) => {
                            let err = match isolated.load(Ordering::Acquire) {
                                ISOLATED_BACKPRESSURE => Error::ResourceExhausted(
                                    "GJRPC01 stream consumer backpressure exceeded".into(),
                                ),
                                ISOLATED_WRITER_CLOSED => Error::OutcomeUnknown(
                                    "GJRPC01 TCP mux writer terminated".into(),
                                ),
                                _ => Error::OutcomeUnknown(
                                    "GJRPC01 TCP stream ended without FIN".into(),
                                ),
                            };
                            send_terminal_error(&tx, err, timeout).await;
                            return;
                        }
                        Err(_) => {
                            send_terminal_error(
                                &tx,
                                Error::OutcomeUnknown(
                                    "GJRPC01 TCP response stream timed out".into(),
                                ),
                                timeout,
                            )
                            .await;
                            return;
                        }
                    }
                }
            });
            Ok(response)
        }
    }
}

async fn send_request(
    inner: &Arc<TcpMuxInner>,
    stream_id: u32,
    opcode: u8,
    qos: QosTier,
    head_bytes: Bytes,
    upload_rx: Option<mpsc::Receiver<Result<Bytes>>>,
    inline_body: Option<Bytes>,
) -> Result<Option<(tokio::task::JoinHandle<()>, Arc<AtomicBool>)>> {
    if let Some(mut rx) = upload_rx {
        let (first_parts, overflow, eof) = next_upload_first_frame(
            qos,
            opcode,
            stream_id,
            inner.credit_gate.window_units(),
            head_bytes,
            &mut rx,
        )
        .await?;
        inner.sched.push(qos, first_parts)?;
        if !eof {
            let upload_done = Arc::new(AtomicBool::new(false));
            let upload = UploadStream {
                inner: inner.clone(),
                qos,
                opcode,
                stream_id,
                upload_done: upload_done.clone(),
            };
            let handle = tokio::spawn(async move {
                if let Some(chunk) = overflow
                    && !upload.push_chunk(chunk)
                {
                    return;
                }
                while let Some(item) = rx.recv().await {
                    let chunk = match item {
                        Ok(chunk) => chunk,
                        Err(err) => {
                            upload.fail(err);
                            return;
                        }
                    };
                    if !upload.push_chunk(chunk) {
                        return;
                    }
                }
                match FrameHeader::new(
                    upload.qos,
                    FLAG_FIN,
                    upload.opcode,
                    upload.stream_id,
                    0,
                    upload.inner.credit_gate.window_units(),
                ) {
                    Ok(fin) => {
                        upload.push_frame(FrameParts::empty(fin));
                    }
                    Err(err) => upload.fail(err),
                }
            });
            return Ok(Some((handle, upload_done)));
        }
        return Ok(None);
    }

    let body = inline_body.unwrap_or_default();
    let mut sched = &*inner.sched;
    emit_inline_request(
        &mut sched,
        InlineRequest {
            qos,
            opcode,
            stream_id,
            head_bytes,
            body,
        },
        || inner.credit_gate.window_units(),
    )
    .await?;
    Ok(None)
}

struct UploadStream {
    inner: Arc<TcpMuxInner>,
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    upload_done: Arc<AtomicBool>,
}

impl UploadStream {
    fn push_chunk(&self, chunk: Bytes) -> bool {
        let mut offset = 0usize;
        let total = chunk.len();
        while offset < total {
            let end = (offset + STREAM_CHUNK_BYTES).min(total);
            let hdr = match FrameHeader::new(
                self.qos,
                0,
                self.opcode,
                self.stream_id,
                (end - offset) as u32,
                self.inner.credit_gate.window_units(),
            ) {
                Ok(hdr) => hdr,
                Err(err) => {
                    self.fail(err);
                    return false;
                }
            };
            if !self.push_frame(FrameParts::single(hdr, chunk.slice(offset..end))) {
                return false;
            }
            offset = end;
        }
        true
    }

    /// Serialize a producer's enqueue with cancellation so no data can be
    /// appended after a reset that discarded the stream's queued frames.
    fn push_frame(&self, parts: FrameParts) -> bool {
        let is_fin = parts.header.is_fin();
        let mut map = self.inner.shard_for(self.stream_id).lock();
        if !map.contains_key(&self.stream_id) {
            return false;
        }
        if let Err(err) = self.inner.sched.push(self.qos, parts) {
            self.fail_locked(&mut map, err);
            return false;
        }
        if is_fin {
            self.upload_done.store(true, Ordering::Release);
        }
        true
    }

    fn fail(&self, err: Error) {
        let mut map = self.inner.shard_for(self.stream_id).lock();
        self.fail_locked(&mut map, err);
    }

    fn fail_locked(
        &self,
        map: &mut std::collections::HashMap<u32, InFlightEntry>,
        err: Error,
    ) {
        let Some(entry) = map.remove(&self.stream_id) else {
            return;
        };
        self.upload_done.store(true, Ordering::Release);
        reset_upload(&self.inner, self.qos, self.opcode, self.stream_id);
        let _ = entry.tx.try_send(Err(err));
    }
}

fn reset_upload(inner: &TcpMuxInner, qos: QosTier, opcode: u8, stream_id: u32) {
    if let Ok(reset) = FrameHeader::new(
        qos,
        FLAG_FIN | FLAG_ERROR,
        opcode,
        stream_id,
        0,
        inner.credit_gate.window_units(),
    ) {
        // Reset headroom is bounded; a failed admission must not tear down
        // healthy sibling streams on the same multiplexed connection.
        let _ = inner
            .sched
            .push_reset_replacing(qos, FrameParts::empty(reset), |f| {
                f.header.stream_id == stream_id
            });
    }
}

async fn send_terminal_error(tx: &mpsc::Sender<Result<Bytes>>, err: Error, timeout: Duration) {
    let _ = tokio::select! {
        _ = tx.closed() => Ok(()),
        res = tokio::time::timeout(timeout, tx.send(Err(err))) => res.unwrap_or(Ok(())),
    };
}
