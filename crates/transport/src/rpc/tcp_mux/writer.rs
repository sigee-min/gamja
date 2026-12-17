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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::frame::{FLAG_FIN, FLAG_RESPONSE, opcode};

    fn mk_frame(qos: QosTier, op: u8, sid: u32, len: usize, b: u8) -> FrameParts {
        let h = FrameHeader::new(qos, FLAG_FIN, op, sid, len as u32, 64).unwrap();
        FrameParts::single(h, Bytes::from(vec![b; len]))
    }

    #[tokio::test]
    async fn writer_rescans_when_final_response_arrives_before_close() {
        let sched = QosScheduler::new();
        let gate = CreditGate::new(4096, None);
        let mut final_response = Some(FrameParts::single(
            FrameHeader::new(
                QosTier::P1,
                FLAG_RESPONSE | FLAG_FIN,
                opcode::TABLE_OP,
                1,
                1,
                0,
            )
            .unwrap(),
            Bytes::from_static(b"x"),
        ));
        let frame = next_ready_frame(&sched, &gate, Duration::ZERO, || {
            let popped = sched.try_pop_if(|f| try_consume_frame_credit_nonblocking(f, &gate));
            if let Some(response) = final_response.take() {
                assert!(matches!(popped, QueuePop::Empty));
                sched.push(QosTier::P1, response).unwrap();
                sched.close();
            }
            popped
        })
        .await
        .expect("the final response must survive graceful closure");
        assert!(frame.header.is_response() && frame.header.is_fin());
        assert_eq!(frame.head, Bytes::from_static(b"x"));
    }

    #[tokio::test]
    async fn writer_retains_byte_charge_until_a_frame_can_send() {
        let budget = crate::rpc::frame::MAX_FRAME_BODY;
        let sched = QosScheduler::with_payload_budget(budget, FrameParts::total_payload_len);
        let gate = CreditGate::new(budget, None);
        gate.grant_send_credit(0);

        let data = Bytes::from(vec![0; budget]);
        let data_frame = |tier, stream_id| {
            FrameParts::new(
                FrameHeader::new(
                    tier,
                    FLAG_FIN,
                    opcode::TABLE_OP,
                    stream_id,
                    budget as u32,
                    0,
                )
                .unwrap(),
                data.slice(..1),
                data.slice(1..),
            )
        };
        for tier in [QosTier::P1, QosTier::P2] {
            sched.push(tier, data_frame(tier, 1)).unwrap();
        }
        let try_pop = || sched.try_pop_if(|f| try_consume_frame_credit_nonblocking(f, &gate));
        let mut ready = std::pin::pin!(next_ready_frame(
            &sched,
            &gate,
            Duration::from_secs(30),
            try_pop
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(ready.as_mut().poll(&mut cx).is_pending());
        for tier in [QosTier::P1, QosTier::P2] {
            let extra = mk_frame(tier, opcode::TABLE_OP, 2, 1, 0);
            assert!(matches!(
                sched.push(tier, extra),
                Err(model::Error::ResourceExhausted(_))
            ));
        }
        sched
            .push(QosTier::P0, FrameParts::empty(FrameHeader::credit(32)))
            .unwrap();
        assert!(ready.await.unwrap().header.is_credit());

        gate.grant_send_credit(u16::MAX);
        let first = next_ready_frame(&sched, &gate, Duration::ZERO, try_pop)
            .await
            .unwrap();
        assert_eq!(first.header.qos, QosTier::P1);
        sched.push(QosTier::P1, data_frame(QosTier::P1, 3)).unwrap();
        // Coalescing must also leave credit-blocked data charged.
        let mut batch = vec![first];
        coalesce_ready_frames(&mut batch, &sched, &gate);
        assert_eq!(batch.len(), 1);
        let extra = mk_frame(QosTier::P1, opcode::TABLE_OP, 4, 1, 0);
        assert!(matches!(
            sched.push(QosTier::P1, extra),
            Err(model::Error::ResourceExhausted(_))
        ));
    }

    #[tokio::test]
    async fn run_writer_preempts_and_coalesces_p0_without_blocking_on_p1_credit() {
        for coalesced in [false, true] {
            let (mut wr, ww) = tokio::io::duplex(64 * 1024);
            let (sched, gate) = (
                Arc::new(QosScheduler::<FrameParts>::new()),
                Arc::new(CreditGate::new(8192, None)),
            );
            assert!(gate.try_consume_send_credit(8192) && !gate.try_consume_send_credit(1));
            if !coalesced {
                sched
                    .push(
                        QosTier::P2,
                        mk_frame(QosTier::P2, opcode::AGENT_TELEMETRY, 1, 4096, 0x22),
                    )
                    .unwrap();
                sched
                    .push(
                        QosTier::P1,
                        mk_frame(QosTier::P1, opcode::TABLE_OP, 2, 4096, 0x11),
                    )
                    .unwrap();
            } else {
                sched
                    .push(
                        QosTier::P0,
                        mk_frame(QosTier::P0, opcode::QUORUM_FENCE, 7, 16, 0xAA),
                    )
                    .unwrap();
                sched
                    .push(
                        QosTier::P1,
                        mk_frame(QosTier::P1, opcode::TABLE_OP, 8, 4096, 0xBB),
                    )
                    .unwrap();
            }
            let wh = tokio::spawn(run_writer(
                ww,
                sched.clone(),
                gate.clone(),
                Duration::from_secs(30),
            ));
            let mut buf = BytesMut::new();
            if !coalesced {
                tokio::time::sleep(Duration::from_millis(15)).await;
                let t0 = tokio::time::Instant::now();
                sched
                    .push(QosTier::P0, FrameParts::empty(FrameHeader::credit(32)))
                    .unwrap();
                sched
                    .push(
                        QosTier::P0,
                        mk_frame(QosTier::P0, opcode::QUORUM_FENCE, 99, 16, 0),
                    )
                    .unwrap();
                assert!(
                    read_frame(&mut wr, &mut buf, Duration::from_millis(100))
                        .await
                        .unwrap()
                        .0
                        .is_credit()
                );
                let h2 = read_frame(&mut wr, &mut buf, Duration::from_millis(100))
                    .await
                    .unwrap()
                    .0;
                assert_eq!((h2.opcode, h2.stream_id), (opcode::QUORUM_FENCE, 99));
                assert!(t0.elapsed() < Duration::from_millis(100));
                gate.grant_send_credit(2);
                let h3 = read_frame(&mut wr, &mut buf, Duration::from_millis(200))
                    .await
                    .unwrap()
                    .0;
                let h4 = read_frame(&mut wr, &mut buf, Duration::from_millis(200))
                    .await
                    .unwrap()
                    .0;
                assert_eq!(
                    ((h3.qos, h3.stream_id), (h4.qos, h4.stream_id)),
                    ((QosTier::P1, 2), (QosTier::P2, 1))
                );
            } else {
                assert_eq!(
                    read_frame(&mut wr, &mut buf, Duration::from_millis(100))
                        .await
                        .unwrap()
                        .0
                        .stream_id,
                    7
                );
                gate.grant_send_credit(1);
                assert_eq!(
                    read_frame(&mut wr, &mut buf, Duration::from_millis(200))
                        .await
                        .unwrap()
                        .0
                        .stream_id,
                    8
                );
            }
            sched.close();
            wh.await.unwrap();
        }
    }

    struct ChunkedVecWriter {
        max: usize,
        buf: Vec<u8>,
        calls: usize,
    }
    impl AsyncWrite for ChunkedVecWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            b: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let n = b.len().min(self.max);
            self.buf.extend_from_slice(&b[..n]);
            std::task::Poll::Ready(Ok(n))
        }
        fn poll_write_vectored(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.calls += 1;
            let (mut rem, mut wr) = (self.max, 0);
            for s in bufs {
                if rem == 0 {
                    break;
                }
                let take = s.len().min(rem);
                self.buf.extend_from_slice(&s[..take]);
                wr += take;
                rem -= take;
            }
            std::task::Poll::Ready(Ok(wr))
        }
        fn is_write_vectored(&self) -> bool {
            true
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_frame_batch_handles_partial_vectored_writes() {
        let total = MAX_BATCH_FRAMES + 3;
        let (mut batch, mut exp) = (Vec::with_capacity(total), Vec::new());
        for i in 0..total {
            let head = if i % 3 == 0 {
                Bytes::new()
            } else {
                Bytes::from(vec![0xA0 + i as u8; (i % 5) + 1])
            };
            let body = if i % 2 == 0 {
                Bytes::new()
            } else {
                Bytes::from(vec![0x50 + i as u8; (i % 7) + 3])
            };
            let hdr = FrameHeader::new(
                QosTier::P1,
                FLAG_FIN,
                opcode::TABLE_OP,
                i as u32 + 1,
                (head.len() + body.len()) as u32,
                0,
            )
            .unwrap();
            exp.extend_from_slice(&hdr.encode());
            exp.extend_from_slice(&head);
            exp.extend_from_slice(&body);
            batch.push(FrameParts {
                header: hdr,
                head,
                body,
            });
        }
        let mut w = ChunkedVecWriter {
            max: 5,
            buf: vec![],
            calls: 0,
        };
        write_frame_batch(&mut w, &batch).await.unwrap();
        assert_eq!(w.buf, exp);
        assert!(w.calls > total);
    }
}
