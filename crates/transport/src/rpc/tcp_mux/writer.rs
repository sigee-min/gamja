//! Framed TCP reader and 3-tier QoS vectored writer for `GJRPC01` TCP mux.

use crate::rpc::{
    frame::{FrameHeader, HEADER_BYTES, QosTier},
    protocol::{FrameParts, FrameReadErrorMessages, read_frame_with_buf},
    qos::{CreditGate, QosScheduler, QueuePop},
};
use bytes::{Bytes, BytesMut};
use model::Result;
use std::{io::IoSlice, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

const MAX_COALESCED_FRAMES: usize = 16;
const MAX_BATCH_FRAMES: usize = MAX_COALESCED_FRAMES + 1;
const MAX_BATCH_IOVECS: usize = MAX_BATCH_FRAMES * 3;

pub(super) const TCP_FRAME_ERRORS: FrameReadErrorMessages = FrameReadErrorMessages {
    header_timeout: "GJRPC01 TCP frame header timed out",
    header_eof: "GJRPC01 TCP connection closed",
    body_timeout: "GJRPC01 TCP frame body timed out",
    body_eof: "GJRPC01 TCP body interrupted",
};

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    read_frame_with_buf(reader, buf, timeout, &TCP_FRAME_ERRORS, || false).await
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

pub(crate) async fn run_writer<W: AsyncWrite + Unpin>(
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

