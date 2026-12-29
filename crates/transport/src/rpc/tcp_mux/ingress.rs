//! Bounded per-stream ingress delivery, independent of the shared TCP reader.

use super::{FrameParts, READER_BACKPRESSURE_TIMEOUT};
use crate::rpc::{
    frame::{CREDIT_UNIT_BYTES, FrameHeader, QosTier},
    qos::{CreditGate, CreditLease, QosScheduler},
};
use bytes::{Bytes, BytesMut};
use contracts::upload::UploadControl;
use model::Result;
use parking_lot::Mutex;
use std::{collections::LinkedList, sync::Arc};
use tokio::sync::{mpsc, watch};

enum IngressPayload {
    Frame(Bytes),
    Slab(BytesMut),
}

struct IngressFrame {
    payload: IngressPayload,
    lease: CreditLease,
}

impl IngressFrame {
    fn new(payload: Bytes, gate: &Arc<CreditGate>) -> Result<Self> {
        let bytes = payload.len();
        if bytes >= CREDIT_UNIT_BYTES {
            Ok(Self {
                lease: gate.try_reserve(bytes)?,
                payload: IngressPayload::Frame(payload),
            })
        } else {
            let lease = gate.try_reserve_buffer(bytes, CREDIT_UNIT_BYTES)?;
            let mut slab = BytesMut::with_capacity(CREDIT_UNIT_BYTES);
            slab.extend_from_slice(&payload);
            Ok(Self {
                payload: IngressPayload::Slab(slab),
                lease,
            })
        }
    }

    fn try_append(&mut self, payload: &Bytes) -> Result<bool> {
        let IngressPayload::Slab(slab) = &mut self.payload else {
            return Ok(false);
        };
        if payload.len() > CREDIT_UNIT_BYTES - slab.len() {
            return Ok(false);
        }
        self.lease.try_extend(payload.len())?;
        slab.extend_from_slice(payload);
        Ok(true)
    }

    fn into_parts(self) -> (Bytes, CreditLease) {
        let payload = match self.payload {
            IngressPayload::Frame(frame) => frame,
            IngressPayload::Slab(slab) => slab.freeze(),
        };
        (payload, self.lease)
    }
}

/// Pack adjacent sub-unit frames into a single pending slab. Every adjacent
/// pair of queue entries then contains at least one credit unit of payload, so the
/// connection-wide byte window bounds metadata too (at most two entries per
/// unit plus a partial tail and in-flight entry per active stream).
/// The single-slot channel carries wakeups and sender lifetime, not payloads.
#[derive(Clone)]
pub(super) struct IngressSender {
    pending: Arc<Mutex<LinkedList<IngressFrame>>>,
    ready: mpsc::Sender<()>,
    gate: Arc<CreditGate>,
}

impl IngressSender {
    pub(super) fn is_closed(&self) -> bool {
        self.ready.is_closed()
    }

    /// Nonblocking admission. False means the consumer has closed.
    pub(super) fn try_send(&self, payload: Bytes) -> Result<bool> {
        let mut pending = self.pending.lock();
        if self.is_closed() {
            return Ok(false);
        }
        if payload.is_empty() {
            return Ok(true);
        }
        if let Some(tail) = pending.back_mut()
            && tail.try_append(&payload)?
        {
            return Ok(true);
        }
        pending.push_back(IngressFrame::new(payload, &self.gate)?);
        // A full signal channel already has a wakeup queued.
        let _ = self.ready.try_send(());
        Ok(true)
    }
}

struct IngressReceiver {
    pending: Arc<Mutex<LinkedList<IngressFrame>>>,
    ready: mpsc::Receiver<()>,
}

impl IngressReceiver {
    async fn recv(&mut self) -> Option<IngressFrame> {
        loop {
            if let Some(frame) = self.pending.lock().pop_front() {
                return Some(frame);
            }
            self.ready.recv().await?;
        }
    }
}

impl Drop for IngressReceiver {
    fn drop(&mut self) {
        // Close first to fence any racing sender, then release all leases
        // before the owning IngressCredit advertises the restored window.
        self.ready.close();
        let frames = std::mem::take(&mut *self.pending.lock());
        drop(frames);
    }
}

/// Update connection credit after the pending queue and any in-flight frame
/// have been dropped, including on request cancellation or early completion.
struct IngressCredit {
    sched: Arc<QosScheduler<FrameParts>>,
    gate: Arc<CreditGate>,
}

impl IngressCredit {
    fn advertise(&self) {
        let _ = self.sched.push(
            QosTier::P0,
            FrameParts::empty(FrameHeader::credit(self.gate.window_units())),
        );
    }
}

impl Drop for IngressCredit {
    fn drop(&mut self) {
        self.advertise();
    }
}

pub(super) struct Ingress {
    // Keep the receiver before the credit guard: cancellation drops queued
    // leases before advertising the newly available receive window.
    pending: IngressReceiver,
    tx: mpsc::Sender<Result<Bytes>>,
    upload: watch::Receiver<Option<UploadControl>>,
    credit: IngressCredit,
}

impl Ingress {
    pub(super) fn new(
        tx: mpsc::Sender<Result<Bytes>>,
        upload: watch::Receiver<Option<UploadControl>>,
        sched: Arc<QosScheduler<FrameParts>>,
        gate: Arc<CreditGate>,
    ) -> (IngressSender, Self) {
        let (ready_tx, ready_rx) = mpsc::channel(1);
        let pending = Arc::new(Mutex::new(LinkedList::new()));
        (
            IngressSender {
                pending: pending.clone(),
                ready: ready_tx,
                gate: gate.clone(),
            },
            Self {
                pending: IngressReceiver {
                    pending,
                    ready: ready_rx,
                },
                tx,
                upload,
                credit: IngressCredit { sched, gate },
            },
        )
    }

    /// Forward frames in wire order; the request task owns this future, so a
    /// reset cancels both the delivery and the consumer without waiting on quota.
    /// Returns true only when a delivery timed out.
    pub(super) async fn forward(mut self) -> bool {
        while let Some(frame) = self.pending.recv().await {
            let (payload, lease) = frame.into_parts();
            let delivered =
                deliver_server_stream_frame(&self.tx, payload, self.upload.clone()).await;
            drop(lease);
            match delivered {
                Ok(()) => self.credit.advertise(),
                Err(timed_out) => return timed_out,
            }
        }
        false
    }
}

pub(super) async fn deliver_server_stream_frame(
    tx: &mpsc::Sender<Result<Bytes>>,
    payload: Bytes,
    mut upload: watch::Receiver<Option<UploadControl>>,
) -> std::result::Result<(), bool> {
    match tx.try_send(Ok(payload)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(false),
        Err(mpsc::error::TrySendError::Full(item)) => {
            let send = tx.send(item);
            tokio::pin!(send);
            // Ordinary buffered reads retain their short isolation bound.
            // If streaming admission starts while the queue is already full,
            // switch the same pending send to the shared upload lifetime.
            let control = tokio::select! {
                biased;
                activated = upload.wait_for(Option::is_some) => {
                    match activated.ok().and_then(|value| value.clone()) {
                        Some(control) => control,
                        None => return Err(false),
                    }
                }
                result = tokio::time::timeout(READER_BACKPRESSURE_TIMEOUT, &mut send) => {
                    return match result {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(_)) => Err(false),
                        Err(_) => Err(true),
                    };
                }
            };
            match control.run(send).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(false),
                Err(err) => Err(err.kind() == std::io::ErrorKind::TimedOut),
            }
        }
    }
}
