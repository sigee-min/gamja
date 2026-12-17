//! Two admitted sector requests can share the worker that was already scheduled.
use super::{Encoder, Operation, ResponseBody, reply_error, work};
use bytes::Bytes;
use contracts::block::{Access, BlockOwner, BufferedSectorWrite, SECTOR_BYTES};
use hyper::Response;
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::{Notify, oneshot};

#[derive(Default)]
pub(in crate::server) struct ReadyLane {
    offered: Mutex<Option<Offered>>,
}

struct Offered {
    access: Access,
    offset: u64,
    second: Option<Job>,
}

struct Job {
    bytes: Vec<u8>,
    work: work::PreparedMessage,
    access: Access,
    offset: u64,
    reply: oneshot::Sender<Result<()>>,
}

impl Job {
    fn mark_ready(&self, dispatched: bool) {
        if let Some(trace) = self.work.trace()
            && self.bytes[self.bytes.len() - SECTOR_BYTES..]
                .iter()
                .any(|&byte| byte != 0)
        {
            trace.mark_block_ready(dispatched);
        }
    }
}

impl ReadyLane {
    pub(super) async fn submit(
        self: &Arc<Self>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
        work: work::PreparedMessage,
        bytes: Vec<u8>,
        (access, offset): (Access, u64),
    ) -> Response<ResponseBody> {
        let trace = work.trace().cloned();
        if let Some(trace) = &trace {
            trace.set_operation(Operation::Write);
        }
        let (send, reply) = oneshot::channel();
        let job = Job {
            work,
            bytes,
            access,
            offset,
            reply: send,
        };
        self.schedule(job, owner, checkpoint);
        let outcome = reply.await.unwrap_or_else(|_| {
            Err(Error::OutcomeUnknown(
                "Block approval worker ended without a result".into(),
            ))
        });
        let response = match outcome {
            Ok(()) => super::super::response(200, Bytes::from_static(&Encoder::EMPTY_SUCCESS)),
            Err(error) => reply_error(error),
        };
        work::observed_reply(response, trace.as_ref())
    }

    fn schedule(
        self: &Arc<Self>,
        job: Job,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
    ) {
        let mut slot = self.offered.lock();
        if let Some(batch) = slot.as_mut() {
            if batch.second.is_none() && batch.access == job.access && batch.offset != job.offset {
                job.mark_ready(false);
                batch.second = Some(job);
                return;
            }
            job.mark_ready(true);
            drop(slot);
            tokio::task::spawn_blocking(move || {
                let (write, mut work, reply) = take_sector(job);
                let result =
                    work.execute(|| owner.write_and_flush(write.access, write.offset, &write.body));
                drop(work);
                if let Some(checkpoint) = checkpoint
                    && owner.background_checkpoint_due()
                {
                    checkpoint.notify_one();
                }
                let _ = reply.send(result);
            });
        } else {
            job.mark_ready(false);
            *slot = Some(Offered {
                access: job.access,
                offset: job.offset,
                second: None,
            });
            let offer = WriterOffer(Some(self.clone()));
            drop(slot);
            tokio::task::spawn_blocking(move || run_writer_offer(job, offer, owner, checkpoint));
        }
    }
}

struct WriterOffer(Option<Arc<ReadyLane>>);

impl WriterOffer {
    fn take(&mut self) -> Option<Job> {
        let lane = self.0.take()?;
        let offer = lane.offered.lock().take();
        offer.and_then(|offer| offer.second)
    }
}

impl Drop for WriterOffer {
    fn drop(&mut self) {
        let _ = self.take();
    }
}

fn run_writer_offer(
    job: Job,
    mut offer: WriterOffer,
    owner: Arc<dyn BlockOwner>,
    checkpoint: Option<Arc<Notify>>,
) {
    let (write, mut work, reply) = take_sector(job);
    let trace = work.trace().cloned();
    let mut follower = None;
    let (result, peer_result) = work.execute(|| {
        owner.write_and_claim_ready_peer(write, &mut || {
            let peer = offer.take();
            if let Some(trace) = &trace {
                trace.mark_block_claimed();
            }
            let (write, mut peer_work, peer_reply) = take_sector(peer?);
            if let Some(trace) = peer_work.trace() {
                trace.mark_block_claimed();
            }
            peer_work.observe_worker_start();
            follower = Some((peer_work, peer_reply));
            Some(write)
        })
    });
    drop(work);
    let follower = follower.map(|(work, reply)| {
        work.observe_worker_done();
        drop(work);
        (
            reply,
            peer_result.unwrap_or_else(|| {
                Err(Error::OutcomeUnknown(
                    "Block writer did not report the peer result".into(),
                ))
            }),
        )
    });
    if let Some(checkpoint) = checkpoint
        && owner.background_checkpoint_due()
    {
        checkpoint.notify_one();
    }
    if let Some((reply, result)) = follower {
        let _ = reply.send(result);
    }
    let _ = reply.send(result);
}

fn take_sector(
    job: Job,
) -> (
    BufferedSectorWrite,
    work::PreparedMessage,
    oneshot::Sender<Result<()>>,
) {
    let at = job.bytes.len() - SECTOR_BYTES;
    (
        BufferedSectorWrite {
            access: job.access,
            offset: job.offset,
            body: Bytes::from(job.bytes).slice(at..),
        },
        job.work,
        job.reply,
    )
}

#[cfg(test)]
mod tests;
