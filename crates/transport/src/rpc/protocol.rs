//! Shared `GJRPC01` frame/QoS/credit protocol helpers for TCP Mux.

use super::{
    RpcResponse, RpcResponseBody,
    frame::{
        FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, FrameHeader, MAX_FRAME_BODY, QosTier, RequestHead,
        ResponseHead, STREAM_CHUNK_BYTES,
    },
    qos::{CreditGate, tier_for_opcode},
};
use crate::server::ResponseBody;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::{HeaderMap, Response};
use model::{Error, Result};
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
};

use super::frame::HEADER_BYTES;

/// Maximum `BytesMut` capacity retained per connection/stream reader between frames (512 KiB).
pub(crate) const RETAINED_READ_BUF_CAP: usize = 512 * 1024;

/// Transport-specific timeout/EOF error messages for [`read_frame_with_buf`].
pub(crate) struct FrameReadErrorMessages {
    pub(crate) header_timeout: &'static str,
    pub(crate) header_eof: &'static str,
    pub(crate) body_timeout: &'static str,
    pub(crate) body_eof: &'static str,
}

/// Read a single `GJRPC01` wire frame using a caller-owned reusable `BytesMut` buffer,
/// avoiding per-frame `BytesMut::zeroed` initialization and heap reallocations.
pub(crate) async fn read_frame_with_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
    msgs: &FrameReadErrorMessages,
    mut extend_idle: impl FnMut() -> bool,
) -> Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; HEADER_BYTES];
    let (count, deadline) = loop {
        let deadline = tokio::time::Instant::now() + timeout;
        // Only an idle frame boundary can be extended. A partial header or
        // payload still has the normal fixed wire-read deadline.
        match tokio::time::timeout_at(deadline, reader.read(&mut raw_hdr)).await {
            Ok(Ok(count)) if count != 0 => break (count, deadline),
            Ok(_) => return Err(Error::OutcomeUnknown(msgs.header_eof.into())),
            Err(_) if extend_idle() => continue,
            Err(_) => return Err(Error::OutcomeUnknown(msgs.header_timeout.into())),
        }
    };
    if count < HEADER_BYTES {
        tokio::time::timeout_at(deadline, reader.read_exact(&mut raw_hdr[count..]))
            .await
            .map_err(|_| Error::OutcomeUnknown(msgs.header_timeout.into()))?
            .map_err(|_| Error::OutcomeUnknown(msgs.header_eof.into()))?;
    }
    let hdr = FrameHeader::decode(&raw_hdr)?;
    let payload_len = hdr.payload_len as usize;
    if payload_len == 0 {
        return Ok((hdr, Bytes::new()));
    }
    buf.clear();
    buf.reserve(payload_len);
    if buf.capacity() > RETAINED_READ_BUF_CAP && payload_len <= RETAINED_READ_BUF_CAP {
        *buf = BytesMut::with_capacity(payload_len);
    }
    tokio::time::timeout(timeout, async {
        while buf.len() < payload_len {
            let remaining = (payload_len - buf.len()) as u64;
            // Cap read_buf to `remaining` so pipelined bytes from subsequent frames stay in `reader`.
            let n = (&mut *reader).take(remaining).read_buf(buf).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading GJRPC01 frame body",
                ));
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| Error::OutcomeUnknown(msgs.body_timeout.into()))?
    .map_err(|_| Error::OutcomeUnknown(msgs.body_eof.into()))?;

    let payload = buf.split_to(payload_len).freeze();
    if payload_len > RETAINED_READ_BUF_CAP || buf.capacity() > RETAINED_READ_BUF_CAP {
        *buf = BytesMut::new();
    }
    Ok((hdr, payload))
}

/// Async sink for emitting zero-copy `GJRPC01` [`FrameParts`] over TCP Mux.
pub(crate) trait FrameEmit {
    async fn emit(&mut self, parts: FrameParts) -> Result<()>;

    async fn emit_stream_reset(&mut self, parts: FrameParts) -> Result<()> {
        self.emit(parts).await
    }
}

/// Zero-copy frame payload composed of up to two `Bytes` segments (e.g. head + body)
/// written via vectored I/O without intermediate buffer concatenation.
#[derive(Clone, Debug)]
pub(crate) struct FrameParts {
    pub(crate) header: FrameHeader,
    pub(crate) head: Bytes,
    pub(crate) body: Bytes,
}

impl FrameParts {
    pub(crate) fn new(header: FrameHeader, head: Bytes, body: Bytes) -> Self {
        Self { header, head, body }
    }

    pub(crate) fn empty(header: FrameHeader) -> Self {
        Self {
            header,
            head: Bytes::new(),
            body: Bytes::new(),
        }
    }

    pub(crate) fn single(header: FrameHeader, data: Bytes) -> Self {
        Self {
            header,
            head: data,
            body: Bytes::new(),
        }
    }

    pub(crate) fn total_payload_len(&self) -> usize {
        self.head.len() + self.body.len()
    }
}

/// Allocate the next non-zero `GJRPC01` stream identifier.
pub(crate) fn alloc_stream_id(counter: &AtomicU32) -> u32 {
    loop {
        let id = counter.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

/// Decode and validate the opening [`RequestHead`] and HTTP headers of a request stream.
pub(crate) fn decode_inbound_request(payload: &Bytes) -> Result<(RequestHead, HeaderMap, Bytes)> {
    let (req_head, head_consumed) = RequestHead::decode(payload)
        .map_err(|_| Error::InvalidArgument("invalid GJRPC01 request head".into()))?;
    let headers = req_head
        .to_header_map()
        .map_err(|_| Error::InvalidArgument("invalid GJRPC01 headers".into()))?;
    let first_body = payload.slice(head_consumed..);
    Ok((req_head, headers, first_body))
}

/// Drain a server [`Response<ResponseBody>`] into zero-copy `GJRPC01` [`FrameParts`]
/// without concatenating response head + body into intermediate `Vec` buffers.
pub(crate) async fn stream_response_frames<S: FrameEmit>(
    sink: &mut S,
    req_hdr: &FrameHeader,
    response: Response<ResponseBody>,
    credit_gate: &CreditGate,
) -> Result<()> {
    let status = response.status().as_u16();
    let base_flags = FLAG_RESPONSE
        | if (200..300).contains(&status) {
            0
        } else {
            FLAG_ERROR
        };
    let qos = tier_for_opcode(req_hdr.opcode);
    let head_bytes = ResponseHead::encode_parts(status, response.headers())?;

    let mut body = response.into_body();
    let mut head_pending: Option<Bytes> = Some(head_bytes);
    let mut pending: Option<(Bytes, Bytes)> = None;
    let target = ResponseStreamTarget {
        qos,
        base_flags,
        opcode: req_hdr.opcode,
        stream_id: req_hdr.stream_id,
        credit_gate,
    };

    let mut sent_any = false;
    while let Some(Ok(frame)) = body.frame().await {
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if let Some((prev_head, prev_body)) = pending.take()
            && let Err(err) =
                emit_response_pair(sink, &target, prev_head, prev_body, false, &mut sent_any).await
        {
            emit_response_queue_reset(sink, &target, sent_any).await;
            return Err(err);
        }
        let prefix = head_pending.take().unwrap_or_default();
        pending = Some((prefix, data));
    }

    let (final_head, final_body) = pending
        .or_else(|| head_pending.map(|h| (h, Bytes::new())))
        .unwrap_or_default();
    if let Err(err) =
        emit_response_pair(sink, &target, final_head, final_body, true, &mut sent_any).await
    {
        emit_response_queue_reset(sink, &target, sent_any).await;
        return Err(err);
    }
    Ok(())
}

async fn emit_response_queue_reset<S: FrameEmit>(
    sink: &mut S,
    target: &ResponseStreamTarget<'_>,
    sent_any: bool,
) {
    let window = target.credit_gate.window_units();
    if !sent_any
        && let Ok(head) = ResponseHead::encode_parts(503, &HeaderMap::new())
        && let Ok(hdr) = FrameHeader::new(
            target.qos,
            FLAG_RESPONSE | FLAG_FIN | FLAG_ERROR,
            target.opcode,
            target.stream_id,
            head.len() as u32,
            window,
        )
    {
        let _ = sink.emit_stream_reset(FrameParts::single(hdr, head)).await;
        return;
    }
    if let Ok(hdr) = FrameHeader::new(
        target.qos,
        FLAG_FIN | FLAG_ERROR,
        target.opcode,
        target.stream_id,
        0,
        window,
    ) {
        let _ = sink.emit_stream_reset(FrameParts::empty(hdr)).await;
    }
}

struct ResponseStreamTarget<'a> {
    qos: QosTier,
    base_flags: u8,
    opcode: u8,
    stream_id: u32,
    credit_gate: &'a CreditGate,
}

async fn emit_response_pair<S: FrameEmit>(
    sink: &mut S,
    target: &ResponseStreamTarget<'_>,
    head: Bytes,
    body: Bytes,
    is_final: bool,
    sent_any: &mut bool,
) -> Result<()> {
    let ResponseStreamTarget {
        qos,
        base_flags,
        opcode,
        stream_id,
        credit_gate,
    } = *target;
    let total_len = head.len() + body.len();
    if total_len <= MAX_FRAME_BODY {
        let flags = base_flags | if is_final { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(
            qos,
            flags,
            opcode,
            stream_id,
            total_len as u32,
            credit_gate.window_units(),
        )?;
        sink.emit(FrameParts::new(hdr, head, body)).await?;
        *sent_any = true;
        return Ok(());
    }

    if !head.is_empty() {
        let hdr = FrameHeader::new(
            qos,
            base_flags,
            opcode,
            stream_id,
            model::binary::checked_u32_len(head.len(), "RPC frame head")?,
            credit_gate.window_units(),
        )?;
        sink.emit(FrameParts::single(hdr, head)).await?;
        *sent_any = true;
    }

    let step = if is_final {
        STREAM_CHUNK_BYTES
    } else {
        MAX_FRAME_BODY
    };
    let mut offset = 0usize;
    let total = body.len();
    if total == 0 && is_final {
        let hdr = FrameHeader::new(
            qos,
            base_flags | FLAG_FIN,
            opcode,
            stream_id,
            0,
            credit_gate.window_units(),
        )?;
        sink.emit(FrameParts::empty(hdr)).await?;
        *sent_any = true;
        return Ok(());
    }
    while offset < total {
        let end = (offset + step).min(total);
        let fin = if is_final && end == total {
            FLAG_FIN
        } else {
            0
        };
        let hdr = FrameHeader::new(
            qos,
            base_flags | fin,
            opcode,
            stream_id,
            (end - offset) as u32,
            credit_gate.window_units(),
        )?;
        sink.emit(FrameParts::single(hdr, body.slice(offset..end)))
            .await?;
        *sent_any = true;
        offset = end;
    }
    Ok(())
}

/// Build the opening upload frame (`head_bytes` + optional first chunk) without copying.
/// Returns `(first_frame, deferred_overflow_chunk, eof)`.
pub(crate) async fn next_upload_first_frame(
    qos: QosTier,
    opcode: u8,
    stream_id: u32,
    window: u16,
    head_bytes: Bytes,
    rx: &mut mpsc::Receiver<Result<Bytes>>,
) -> Result<(FrameParts, Option<Bytes>, bool)> {
    let mut first_body = Bytes::new();
    let mut eof = false;
    match rx.recv().await {
        Some(Ok(chunk)) => first_body = chunk,
        Some(Err(err)) => return Err(err),
        None => eof = true,
    }
    let total = head_bytes.len() + first_body.len();
    if total <= MAX_FRAME_BODY {
        let flags = if eof { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(qos, flags, opcode, stream_id, total as u32, window)?;
        Ok((FrameParts::new(hdr, head_bytes, first_body), None, eof))
    } else {
        let hdr = FrameHeader::new(
            qos,
            0,
            opcode,
            stream_id,
            model::binary::checked_u32_len(head_bytes.len(), "RPC upload head")?,
            window,
        )?;
        Ok((FrameParts::single(hdr, head_bytes), Some(first_body), false))
    }
}

/// Parameters for emitting an inline `GJRPC01` request across one or more zero-copy frames.
pub(crate) struct InlineRequest {
    pub(crate) qos: QosTier,
    pub(crate) opcode: u8,
    pub(crate) stream_id: u32,
    pub(crate) head_bytes: Bytes,
    pub(crate) body: Bytes,
}

/// Emit an inline request (`head_bytes` + `body`) as zero-copy [`FrameParts`].
pub(crate) async fn emit_inline_request<S: FrameEmit>(
    sink: &mut S,
    req: InlineRequest,
    window: impl Fn() -> u16,
) -> Result<()> {
    let InlineRequest {
        qos,
        opcode,
        stream_id,
        head_bytes,
        body,
    } = req;
    let total = head_bytes.len() + body.len();
    if total <= MAX_FRAME_BODY {
        let hdr = FrameHeader::new(qos, FLAG_FIN, opcode, stream_id, total as u32, window())?;
        return sink.emit(FrameParts::new(hdr, head_bytes, body)).await;
    }

    let first_hdr = FrameHeader::new(
        qos,
        0,
        opcode,
        stream_id,
        model::binary::checked_u32_len(head_bytes.len(), "RPC inline head")?,
        window(),
    )?;
    sink.emit(FrameParts::single(first_hdr, head_bytes)).await?;

    let mut offset = 0usize;
    let body_len = body.len();
    while offset < body_len {
        let end = (offset + STREAM_CHUNK_BYTES).min(body_len);
        let fin = if end == body_len { FLAG_FIN } else { 0 };
        let hdr = FrameHeader::new(qos, fin, opcode, stream_id, (end - offset) as u32, window())?;
        if let Err(err) = sink
            .emit(FrameParts::single(hdr, body.slice(offset..end)))
            .await
        {
            if let Ok(reset) =
                FrameHeader::new(qos, FLAG_FIN | FLAG_ERROR, opcode, stream_id, 0, window())
            {
                let _ = sink.emit_stream_reset(FrameParts::empty(reset)).await;
            }
            return Err(err);
        }
        offset = end;
    }
    Ok(())
}

/// State returned when opening a `GJRPC01` response stream from its first frame.
pub(crate) enum ResponseOpen {
    Buffered(RpcResponse),
    Streaming {
        tx: mpsc::Sender<Result<Bytes>>,
        response: RpcResponse,
    },
}

/// Validate the first response frame, decode [`ResponseHead`], and open a buffered or streaming [`RpcResponse`].
pub(crate) fn open_response_stream(
    hdr: FrameHeader,
    payload: Bytes,
    expected_stream: u32,
) -> Result<ResponseOpen> {
    if !hdr.is_response() && hdr.is_error() && hdr.stream_id == expected_stream {
        return Err(Error::ResourceExhausted(
            "GJRPC01 peer aborted stream".into(),
        ));
    }
    if !hdr.is_response() || hdr.stream_id != expected_stream {
        return Err(Error::Corruption("invalid GJRPC01 response frame".into()));
    }
    let (resp_head, consumed) = ResponseHead::decode(&payload)?;
    let headers = resp_head.to_header_map()?;
    let first_body = payload.slice(consumed..);

    if hdr.is_fin() {
        return Ok(ResponseOpen::Buffered(RpcResponse::buffered(
            resp_head.status,
            headers,
            first_body,
        )));
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes>>(4);
    if !first_body.is_empty() && tx.try_send(Ok(first_body)).is_err() {
        return Err(Error::OutcomeUnknown("RPC response receiver closed".into()));
    }
    Ok(ResponseOpen::Streaming {
        tx,
        response: RpcResponse {
            status: resp_head.status,
            headers,
            body: RpcResponseBody::stream(rx),
        },
    })
}

/// Forward a subsequent response frame to the streaming [`RpcResponseBody`] channel.
/// Returns `true` when the stream has terminated (either cleanly on FIN or due to error/close).
pub(crate) async fn forward_response_frame(
    tx: &mpsc::Sender<Result<Bytes>>,
    frame_hdr: &FrameHeader,
    data: Bytes,
    expected_stream: u32,
    mismatch_msg: &'static str,
) -> bool {
    if !frame_hdr.is_response() && frame_hdr.is_error() && frame_hdr.stream_id == expected_stream {
        let _ = tx
            .send(Err(Error::ResourceExhausted(
                "GJRPC01 peer aborted response stream".into(),
            )))
            .await;
        return true;
    }
    if !frame_hdr.is_response() || frame_hdr.stream_id != expected_stream {
        let _ = tx.send(Err(Error::Corruption(mismatch_msg.into()))).await;
        return true;
    }
    if !data.is_empty() && tx.send(Ok(data)).await.is_err() {
        return true;
    }
    frame_hdr.is_fin()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::frame::opcode;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn read_frame_with_buf_reuses_and_shrinks_without_corrupting_pipelined_frames() {
        let (mut cw, mut sr) = tokio::io::duplex(2 * 1024 * 1024);
        let items = [
            (QosTier::P1, opcode::AGENT_STATUS, 1u32, Bytes::new()),
            (
                QosTier::P1,
                opcode::OBJECTS_READ,
                2,
                Bytes::from(vec![0x11; 128]),
            ),
            (
                QosTier::P1,
                opcode::OBJECTS_WRITE,
                3,
                Bytes::from(
                    (0..(RETAINED_READ_BUF_CAP + 4096))
                        .map(|i| (i % 251) as u8)
                        .collect::<Vec<_>>(),
                ),
            ),
            (
                QosTier::P0,
                opcode::AGENT_STATUS,
                4,
                Bytes::from(vec![0x33; 256]),
            ),
        ];
        let to_send = items.clone();
        let w = tokio::spawn(async move {
            for (qos, op, sid, body) in &to_send {
                let h = FrameHeader::new(*qos, FLAG_FIN, *op, *sid, body.len() as u32, 64).unwrap();
                cw.write_all(&h.encode()).await.unwrap();
                if !body.is_empty() {
                    cw.write_all(body).await.unwrap();
                }
            }
            cw.flush().await.unwrap();
        });
        let msgs = FrameReadErrorMessages {
            header_timeout: "ht",
            header_eof: "he",
            body_timeout: "bt",
            body_eof: "be",
        };
        let mut buf = BytesMut::new();
        for (_, _, sid, exp) in items {
            let (h, p) =
                read_frame_with_buf(&mut sr, &mut buf, Duration::from_secs(5), &msgs, || false)
                    .await
                    .unwrap();
            assert_eq!((h.stream_id, p), (sid, exp));
            if sid >= 3 {
                assert!(buf.capacity() <= RETAINED_READ_BUF_CAP);
            }
        }
        w.await.unwrap();
    }

    struct VecSink(Vec<FrameParts>);
    impl FrameEmit for VecSink {
        async fn emit(&mut self, parts: FrameParts) -> Result<()> {
            self.0.push(parts);
            Ok(())
        }
    }

    #[tokio::test]
    async fn emit_inline_request_handles_empty_single_and_multi_frame() {
        for (sid, body, multi) in [
            (10u32, Bytes::new(), false),
            (11, Bytes::from(vec![0x5A; 1024]), false),
            (12, Bytes::from(vec![0x7C; MAX_FRAME_BODY + 128]), true),
        ] {
            let mut sink = VecSink(vec![]);
            let req = InlineRequest {
                qos: QosTier::P1,
                opcode: opcode::OBJECTS_WRITE,
                stream_id: sid,
                head_bytes: Bytes::from_static(b"head"),
                body: body.clone(),
            };
            emit_inline_request(&mut sink, req, || 64).await.unwrap();
            if !multi {
                assert_eq!(sink.0.len(), 1);
                assert!(
                    sink.0[0].header.is_fin()
                        && sink.0[0].head == b"head"[..]
                        && sink.0[0].body == body
                );
            } else {
                assert!(
                    sink.0.len() > 2
                        && !sink.0[0].header.is_fin()
                        && sink.0.last().unwrap().header.is_fin()
                );
                let reassembled: Vec<u8> = sink.0[1..]
                    .iter()
                    .flat_map(|p| p.head.iter().chain(&p.body))
                    .copied()
                    .collect();
                assert_eq!(reassembled, body.as_ref());
            }
        }
    }
}
