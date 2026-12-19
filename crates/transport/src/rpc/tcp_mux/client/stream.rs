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
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::sync::mpsc;

/// On a dropped request, remove its queued upload frames and send the existing
/// reset frame. A received FIN has already removed the entry; only a still
/// running uploader needs a reset in that case.
struct InFlightGuard {
    stream_id: u32,
    inner: Arc<TcpMuxInner>,
    qos: QosTier,
    opcode: u8,
    upload: Option<tokio::task::JoinHandle<()>>,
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
        let unfinished = self.upload.take().is_some_and(|upload| {
            let unfinished = !upload.is_finished();
            upload.abort();
            unfinished
        });
        let mut map = self.inner.shard_for(self.stream_id).lock();
        if map.remove(&self.stream_id).is_some() || unfinished {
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
) -> Result<Option<tokio::task::JoinHandle<()>>> {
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
            let inner = inner.clone();
            let handle = tokio::spawn(async move {
                if let Some(chunk) = overflow
                    && !push_upload_chunk(&inner, qos, opcode, stream_id, chunk)
                {
                    return;
                }
                while let Some(item) = rx.recv().await {
                    let Ok(chunk) = item else {
                        if let Ok(fin_err) = FrameHeader::new(
                            qos,
                            FLAG_FIN | FLAG_ERROR,
                            opcode,
                            stream_id,
                            0,
                            inner.credit_gate.window_units(),
                        ) {
                            push_upload_frame(
                                &inner,
                                qos,
                                opcode,
                                stream_id,
                                FrameParts::empty(fin_err),
                            );
                        }
                        return;
                    };
                    if !push_upload_chunk(&inner, qos, opcode, stream_id, chunk) {
                        return;
                    }
                }
                if let Ok(fin) = FrameHeader::new(
                    qos,
                    FLAG_FIN,
                    opcode,
                    stream_id,
                    0,
                    inner.credit_gate.window_units(),
                ) {
                    push_upload_frame(&inner, qos, opcode, stream_id, FrameParts::empty(fin));
                }
            });
            return Ok(Some(handle));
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

fn push_upload_chunk(
    inner: &TcpMuxInner,
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    chunk: Bytes,
) -> bool {
    let mut offset = 0usize;
    let total = chunk.len();
    while offset < total {
        let end = (offset + STREAM_CHUNK_BYTES).min(total);
        let Ok(hdr) = FrameHeader::new(
            qos,
            0,
            opcode,
            stream_id,
            (end - offset) as u32,
            inner.credit_gate.window_units(),
        ) else {
            return false;
        };
        if !push_upload_frame(
            inner,
            qos,
            opcode,
            stream_id,
            FrameParts::single(hdr, chunk.slice(offset..end)),
        ) {
            return false;
        }
        offset = end;
    }
    true
}

/// Serialize a producer's enqueue with cancellation so no data can be
/// appended after a reset that discarded the stream's queued frames.
fn push_upload_frame(
    inner: &TcpMuxInner,
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    parts: FrameParts,
) -> bool {
    let mut map = inner.shard_for(stream_id).lock();
    if !map.contains_key(&stream_id) {
        return false;
    }
    if inner.sched.push(qos, parts).is_ok() {
        return true;
    }
    reset_upload(inner, qos, opcode, stream_id);
    if let Some(entry) = map.remove(&stream_id) {
        let _ = entry.tx.try_send(Err(Error::ResourceExhausted(
            "GJRPC01 outbound upload queue exhausted".into(),
        )));
    }
    false
}

fn reset_upload(inner: &TcpMuxInner, qos: QosTier, opcode: u8, stream_id: u32) {
    let Ok(reset) = FrameHeader::new(
        qos,
        FLAG_FIN | FLAG_ERROR,
        opcode,
        stream_id,
        0,
        inner.credit_gate.window_units(),
    ) else {
        inner.sched.close();
        return;
    };
    if inner
        .sched
        .push_reset_replacing(qos, FrameParts::empty(reset), |f| {
            f.header.stream_id == stream_id
        })
        .is_err()
    {
        // Reset headroom is bounded. When no reset fits, closing the
        // connection is the only way to cancel the server-side request.
        inner.sched.close();
    }
}

async fn send_terminal_error(tx: &mpsc::Sender<Result<Bytes>>, err: Error, timeout: Duration) {
    let _ = tokio::select! {
        _ = tx.closed() => Ok(()),
        res = tokio::time::timeout(timeout, tx.send(Err(err))) => res.unwrap_or(Ok(())),
    };
}
