//! Per-stream request submission, upload chunking, and response streaming for [`TcpMuxClient`].

use super::{
    ISOLATED_BACKPRESSURE, ISOLATED_NONE, ISOLATED_WRITER_CLOSED, InFlightEntry, TcpMuxInner,
};
use crate::rpc::{
    RpcResponse,
    frame::{FLAG_FIN, FrameHeader, MAX_FRAME_BODY, QosTier, ResponseHead, STREAM_CHUNK_BYTES},
    tcp_mux::{FrameParts, FrameSink},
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
            self.inner.reset_stream(self.qos, self.opcode, self.stream_id);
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
    let stream_id = inner.alloc_stream_id();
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
    validate_response_frame(
        &hdr,
        stream_id,
        "GJRPC01 peer aborted stream",
        "invalid GJRPC01 response frame",
    )?;
    let (resp_head, consumed) = ResponseHead::decode(&payload)?;
    let first_body = payload.slice(consumed..);
    if hdr.is_fin() {
        return Ok(RpcResponse::buffered(
            resp_head.status,
            resp_head.headers,
            first_body,
        ));
    }
    let (tx, rx) = mpsc::channel::<Result<Bytes>>(4);
    if !first_body.is_empty() && tx.try_send(Ok(first_body)).is_err() {
        return Err(Error::OutcomeUnknown("RPC response receiver closed".into()));
    }
    let response = RpcResponse::streaming(resp_head.status, resp_head.headers, rx);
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
                    let done = match validate_response_frame(
                        &frame_hdr,
                        stream_id,
                        "GJRPC01 peer aborted response stream",
                        "mismatched GJRPC01 TCP response frame",
                    ) {
                        Err(err) => {
                            let _ = tx.send(Err(err)).await;
                            true
                        }
                        Ok(()) => {
                            (!data.is_empty() && tx.send(Ok(data)).await.is_err())
                                || frame_hdr.is_fin()
                        }
                    };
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
                        ISOLATED_WRITER_CLOSED => {
                            Error::OutcomeUnknown("GJRPC01 TCP mux writer terminated".into())
                        }
                        _ => Error::OutcomeUnknown("GJRPC01 TCP stream ended without FIN".into()),
                    };
                    send_terminal_error(&tx, err, timeout).await;
                    return;
                }
                Err(_) => {
                    send_terminal_error(
                        &tx,
                        Error::OutcomeUnknown("GJRPC01 TCP response stream timed out".into()),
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

fn validate_response_frame(
    hdr: &FrameHeader,
    expected_stream: u32,
    abort_msg: &'static str,
    mismatch_msg: &'static str,
) -> Result<()> {
    if !hdr.is_response() && hdr.is_error() && hdr.stream_id == expected_stream {
        return Err(Error::ResourceExhausted(abort_msg.into()));
    }
    if !hdr.is_response() || hdr.stream_id != expected_stream {
        return Err(Error::Corruption(mismatch_msg.into()));
    }
    Ok(())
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
    let sink = FrameSink {
        sched: &inner.sched,
        credit_gate: &inner.credit_gate,
        qos,
        base_flags: 0,
        opcode,
        stream_id,
    };
    if let Some(mut rx) = upload_rx {
        let (first_body, eof) = match rx.recv().await {
            Some(Ok(chunk)) => (chunk, false),
            Some(Err(err)) => return Err(err),
            None => (Bytes::new(), true),
        };
        let total = head_bytes.len() + first_body.len();
        let (first_parts, overflow, eof) = if total <= MAX_FRAME_BODY {
            let hdr = sink.header(if eof { FLAG_FIN } else { 0 }, total as u32)?;
            (FrameParts::new(hdr, head_bytes, first_body), None, eof)
        } else {
            let hdr = sink.header(
                0,
                model::binary::checked_u32_len(head_bytes.len(), "RPC upload head")?,
            )?;
            (FrameParts::single(hdr, head_bytes), Some(first_body), false)
        };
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

    let mut sent_any = false;
    if let Err(err) = sink.push_framed(
        head_bytes,
        inline_body.unwrap_or_default(),
        true,
        STREAM_CHUNK_BYTES,
        &mut sent_any,
    ) {
        if sent_any {
            sink.push_empty_reset();
        }
        return Err(err);
    }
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
        self.inner.reset_stream(self.qos, self.opcode, self.stream_id);
        let _ = entry.tx.try_send(Err(err));
    }
}

async fn send_terminal_error(tx: &mpsc::Sender<Result<Bytes>>, err: Error, timeout: Duration) {
    let _ = tokio::select! {
        _ = tx.closed() => Ok(()),
        res = tokio::time::timeout(timeout, tx.send(Err(err))) => res.unwrap_or(Ok(())),
    };
}
