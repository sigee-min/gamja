//! Framed TCP reader and 3-tier QoS vectored writer for `GJRPC01` TCP mux.

use crate::rpc::{
    frame::{FLAG_ERROR, FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, MAX_FRAME_BODY, QosTier},
    qos::{CreditGate, QosScheduler, QueuePop},
};
use bytes::{Bytes, BytesMut};
use model::{Error, Result};
use std::{io::IoSlice, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_COALESCED_FRAMES: usize = 16;
const MAX_BATCH_FRAMES: usize = MAX_COALESCED_FRAMES + 1;
const MAX_BATCH_IOVECS: usize = MAX_BATCH_FRAMES * 3;
const RETAINED_READ_BUF_CAP: usize = 512 * 1024;

/// Zero-copy frame payload composed of up to two `Bytes` segments (e.g. head + body)
/// written via vectored I/O without intermediate buffer concatenation.
#[derive(Clone, Debug)]
pub(super) struct FrameParts {
    pub(super) header: FrameHeader,
    pub(super) head: Bytes,
    pub(super) body: Bytes,
}

impl FrameParts {
    pub(super) fn new(header: FrameHeader, head: Bytes, body: Bytes) -> Self {
        Self { header, head, body }
    }

    pub(super) fn empty(header: FrameHeader) -> Self {
        Self {
            header,
            head: Bytes::new(),
            body: Bytes::new(),
        }
    }

    pub(super) fn single(header: FrameHeader, data: Bytes) -> Self {
        Self {
            header,
            head: data,
            body: Bytes::new(),
        }
    }

    pub(super) fn total_payload_len(&self) -> usize {
        self.head.len() + self.body.len()
    }
}

/// Synchronous `GJRPC01` stream framer targeting one [`QosScheduler<FrameParts>`].
#[derive(Clone, Copy)]
pub(super) struct FrameSink<'a> {
    pub(super) sched: &'a QosScheduler<FrameParts>,
    pub(super) credit_gate: &'a CreditGate,
    pub(super) qos: QosTier,
    pub(super) base_flags: u8,
    pub(super) opcode: u8,
    pub(super) stream_id: u32,
}

impl FrameSink<'_> {
    pub(super) fn header(&self, flags: u8, payload_len: u32) -> Result<FrameHeader> {
        FrameHeader::new(
            self.qos,
            flags,
            self.opcode,
            self.stream_id,
            payload_len,
            self.credit_gate.window_units(),
        )
    }

    pub(super) fn push_framed(
        &self,
        head: Bytes,
        body: Bytes,
        is_final: bool,
        chunk_step: usize,
        sent_any: &mut bool,
    ) -> Result<()> {
        let total_len = head.len() + body.len();
        if total_len <= MAX_FRAME_BODY {
            let flags = self.base_flags | if is_final { FLAG_FIN } else { 0 };
            let hdr = self.header(flags, total_len as u32)?;
            self.sched.push(self.qos, FrameParts::new(hdr, head, body))?;
            *sent_any = true;
            return Ok(());
        }

        if !head.is_empty() {
            let hdr = self.header(
                self.base_flags,
                model::binary::checked_u32_len(head.len(), "RPC frame head")?,
            )?;
            self.sched.push(self.qos, FrameParts::single(hdr, head))?;
            *sent_any = true;
        }

        let total = body.len();
        if total == 0 && is_final {
            let hdr = self.header(self.base_flags | FLAG_FIN, 0)?;
            self.sched.push(self.qos, FrameParts::empty(hdr))?;
            *sent_any = true;
            return Ok(());
        }

        let mut offset = 0usize;
        while offset < total {
            let end = (offset + chunk_step).min(total);
            let fin = if is_final && end == total { FLAG_FIN } else { 0 };
            let hdr = self.header(self.base_flags | fin, (end - offset) as u32)?;
            self.sched
                .push(self.qos, FrameParts::single(hdr, body.slice(offset..end)))?;
            *sent_any = true;
            offset = end;
        }
        Ok(())
    }

    pub(super) fn push_reset(&self, parts: FrameParts) -> Result<()> {
        let header = parts.header;
        let replace = |f: &FrameParts| f.header.stream_id == header.stream_id;
        let result = self.sched.push_reset_replacing(header.qos, parts, replace);
        let result = match result {
            Err(Error::ResourceExhausted(_)) if header.payload_len != 0 => {
                // The existing FIN|ERROR abort needs a slot but no payload budget.
                let abort = FrameParts::empty(FrameHeader {
                    flags: header.flags & !FLAG_RESPONSE,
                    payload_len: 0,
                    ..header
                });
                self.sched.push_reset_replacing(header.qos, abort, replace)
            }
            result => result,
        };
        if matches!(&result, Err(Error::ResourceExhausted(_))) {
            // With no reset slot left, closing the connection terminates the caller's wait.
            self.sched.close();
        }
        result
    }

    pub(super) fn push_empty_reset(&self) {
        if let Ok(hdr) = self.header(FLAG_FIN | FLAG_ERROR, 0) {
            let _ = self.push_reset(FrameParts::empty(hdr));
        }
    }
}

/// Read a single `GJRPC01` TCP wire frame using a caller-owned reusable `BytesMut` buffer.
pub(super) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
    mut extend_idle: impl FnMut() -> bool,
) -> Result<(FrameHeader, Bytes)> {
    let mut raw_hdr = [0u8; HEADER_BYTES];
    let (count, deadline) = loop {
        let deadline = tokio::time::Instant::now() + timeout;
        // Only an idle frame boundary can be extended. A partial header or
        // payload still has the normal fixed wire-read deadline.
        match tokio::time::timeout_at(deadline, reader.read(&mut raw_hdr)).await {
            Ok(Ok(count)) if count != 0 => break (count, deadline),
            Ok(_) => return Err(Error::OutcomeUnknown("GJRPC01 TCP connection closed".into())),
            Err(_) if extend_idle() => continue,
            Err(_) => {
                return Err(Error::OutcomeUnknown(
                    "GJRPC01 TCP frame header timed out".into(),
                ));
            }
        }
    };
    if count < HEADER_BYTES {
        tokio::time::timeout_at(deadline, reader.read_exact(&mut raw_hdr[count..]))
            .await
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP frame header timed out".into()))?
            .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP connection closed".into()))?;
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
    .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP frame body timed out".into()))?
    .map_err(|_| Error::OutcomeUnknown("GJRPC01 TCP body interrupted".into()))?;

    let payload = buf.split_to(payload_len).freeze();
    if payload_len > RETAINED_READ_BUF_CAP || buf.capacity() > RETAINED_READ_BUF_CAP {
        *buf = BytesMut::new();
    }
    Ok((hdr, payload))
}

async fn write_all_vectored<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bufs: &mut [IoSlice<'_>],
) -> std::io::Result<()> {
    let mut slice_window = bufs;
    IoSlice::advance_slices(&mut slice_window, 0);
    while !slice_window.is_empty() {
        let written = writer.write_vectored(slice_window).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write vectored GJRPC01 frame batch",
            ));
        }
        IoSlice::advance_slices(&mut slice_window, written);
    }
    Ok(())
}

async fn write_frame_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch: &[FrameParts],
) -> std::io::Result<()> {
    for chunk in batch.chunks(MAX_BATCH_FRAMES) {
        let mut raw_headers = [[0u8; HEADER_BYTES]; MAX_BATCH_FRAMES];
        let mut iovecs: [IoSlice<'_>; MAX_BATCH_IOVECS] =
            std::array::from_fn(|_| IoSlice::new(&[]));
        let mut iovec_len = 0usize;
        for (idx, frame) in chunk.iter().enumerate() {
            raw_headers[idx] = frame.header.encode();
        }
        for (idx, frame) in chunk.iter().enumerate() {
            iovecs[iovec_len] = IoSlice::new(&raw_headers[idx]);
            iovec_len += 1;
            if !frame.head.is_empty() {
                iovecs[iovec_len] = IoSlice::new(&frame.head);
                iovec_len += 1;
            }
            if !frame.body.is_empty() {
                iovecs[iovec_len] = IoSlice::new(&frame.body);
                iovec_len += 1;
            }
        }
        write_all_vectored(writer, &mut iovecs[..iovec_len]).await?;
    }
    Ok(())
}

pub(super) async fn run_writer<W: AsyncWrite + Unpin>(
    mut writer: W,
    sched: Arc<QosScheduler<FrameParts>>,
    credit_gate: Arc<CreditGate>,
    timeout: Duration,
) {
    let mut batch: Vec<FrameParts> = Vec::with_capacity(MAX_COALESCED_FRAMES + 1);
    while let Some(first) = next_ready_frame(&sched, &credit_gate, timeout, || {
        sched.try_pop_if(|frame| try_consume_frame_credit_nonblocking(frame, &credit_gate))
    })
    .await
    {
        batch.push(first);
        coalesce_ready_frames(&mut batch, &sched, &credit_gate);

        // The receive window can change while responses from independent
        // streams are queued. Advertise the current window in wire order,
        // rather than letting a stale response undo a later credit release.
        let window = credit_gate.window_units();
        for frame in &mut batch {
            frame.header.credit_window = window;
        }

        if write_frame_batch(&mut writer, &batch).await.is_err() || writer.flush().await.is_err() {
            break;
        }
        batch.clear();
    }
    sched.close_and_discard();
}

async fn next_ready_frame(
    sched: &QosScheduler<FrameParts>,
    credit_gate: &CreditGate,
    timeout: Duration,
    mut try_pop: impl FnMut() -> QueuePop<FrameParts>,
) -> Option<FrameParts> {
    let mut deadline = None;
    loop {
        let credit_notified = credit_gate.send_credit_notified();
        tokio::pin!(credit_notified);
        credit_notified.as_mut().enable();

        let queue_notified = sched.notified();
        tokio::pin!(queue_notified);
        queue_notified.as_mut().enable();

        match try_pop() {
            QueuePop::Ready(frame) => return Some(frame),
            _ if sched.is_closed() => {
                // A producer can enqueue its final response after the first scan
                // and finish before the server closes the queue.
                return match try_pop() {
                    QueuePop::Ready(frame) => Some(frame),
                    QueuePop::Empty | QueuePop::Blocked => None,
                };
            }
            QueuePop::Empty => {
                deadline = None;
                queue_notified.await;
            }
            QueuePop::Blocked => {
                let deadline =
                    *deadline.get_or_insert_with(|| tokio::time::Instant::now() + timeout);
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                tokio::select! {
                    _ = &mut credit_notified => {}
                    _ = &mut queue_notified => {}
                    _ = tokio::time::sleep_until(deadline) => return None,
                }
            }
        }
    }
}

fn coalesce_ready_frames(
    batch: &mut Vec<FrameParts>,
    sched: &QosScheduler<FrameParts>,
    credit_gate: &CreditGate,
) {
    while batch.len() <= MAX_COALESCED_FRAMES {
        let QueuePop::Ready(next) =
            sched.try_pop_if(|frame| try_consume_frame_credit_nonblocking(frame, credit_gate))
        else {
            break;
        };
        batch.push(next);
    }
}

fn try_consume_frame_credit_nonblocking(frame: &FrameParts, credit_gate: &CreditGate) -> bool {
    let payload_len = frame.total_payload_len();
    frame.header.is_credit()
        || frame.header.qos == QosTier::P0
        || payload_len == 0
        || credit_gate.try_consume_send_credit(payload_len)
}
