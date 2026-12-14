//! Sink-issued credits follow the final Bytes clone, not queue removal or producer EOF.
use crate::pool::{Buffer, Pool};
use bytes::Bytes;
use contracts::frames::{FrameCredit, FrameSink};
use model::{Error, Result};
use std::{io, sync::Arc};

struct OwnedFrame {
    bytes: Bytes,
    _credit: Buffer,
}
impl AsRef<[u8]> for OwnedFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
/// Keep this guard in the actual blocking job until source work and its cleanup are finished.
#[must_use = "keep the producer completion guard until the actual blocking job ends"]
pub struct ProducerCompletion {
    _pool: Arc<Pool>,
}

pub struct FrameWriter {
    sender: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
    remaining: u64,
    last: Option<Bytes>,
    copy_pool: Option<Arc<Pool>>,
    pool: Arc<Pool>,
    reserve: Option<Arc<crate::MemoryReserve>>,
}
impl FrameWriter {
    pub(crate) fn new(
        sender: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
        pool: Arc<Pool>,
        remaining: u64,
        reserve: Option<Arc<crate::MemoryReserve>>,
    ) -> Self {
        Self {
            sender,
            pool,
            remaining,
            last: None,
            copy_pool: None,
            reserve,
        }
    }
    /// Hold admission until the returned job guard and every frame credit have been released.
    /// An empty Receiver can remain alive after that without holding source-worker admission.
    pub fn hold_until_last_frame(&mut self, lease: Box<dyn Send>) -> Result<ProducerCompletion> {
        self.pool.retain(lease)?;
        Ok(ProducerCompletion {
            _pool: self.pool.clone(),
        })
    }

    /// Bytes not yet accounted for by this writer, irrespective of peer delivery.
    pub fn remaining_bytes(&self) -> u64 {
        self.remaining
    }
    /// Keep the final payload behind terminal validation (including errors/panics after all pushes).
    pub fn finish(mut self, result: io::Result<()>) {
        let result = result.and_then(|()| {
            if self.remaining == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "verified producer truncated content",
                ))
            }
        });
        if let Err(error) = result {
            drop(self.last.take());
            let _ = self.sender.blocking_send(Err(error));
        } else if let Some(last) = self.last.take() {
            let _ = self.sender.blocking_send(Ok(last));
        }
    }
    fn credit(&self, credit: FrameCredit) -> Result<Buffer> {
        let credit = credit
            .downcast::<Buffer>()
            .map_err(|_| Error::InvalidArgument("foreign frame credit".into()))?;
        if !Arc::ptr_eq(&credit.pool, &self.pool) || credit.data.is_some() {
            return Err(Error::InvalidArgument("foreign frame credit".into()));
        }
        Ok(*credit)
    }
    fn send(&mut self, credit: Buffer, bytes: Bytes) -> Result<()> {
        if bytes.is_empty() || bytes.len() > self.pool.size() || bytes.len() as u64 > self.remaining
        {
            return Err(Error::InvalidArgument(
                "invalid verified frame length".into(),
            ));
        }
        self.remaining -= bytes.len() as u64;
        let frame = Bytes::from_owner(OwnedFrame {
            bytes,
            _credit: credit,
        });
        if self.remaining == 0 {
            self.last = Some(frame);
            Ok(())
        } else {
            self.sender.blocking_send(Ok(frame)).map_err(|_| {
                Error::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "verified consumer disconnected",
                ))
            })
        }
    }
    fn check_payload_length(&self, length: usize) -> Result<()> {
        if length == 0 || length > self.pool.size() || length as u64 > self.remaining {
            return Err(Error::InvalidArgument("invalid copied frame length".into()));
        }
        Ok(())
    }
    fn payload_buffer(&mut self) -> Result<Buffer> {
        let copy_pool = if let Some(pool) = &self.copy_pool {
            pool
        } else {
            let effective = self.pool.effective_config();
            let reservation = crate::reserve_pool_memory(
                effective.reservation_bytes(crate::PoolCapacityMode::Payload),
                self.reserve.as_ref(),
            )?;
            self.copy_pool.insert(Pool::new(effective, reservation)?)
        };
        Ok(copy_pool.acquire()?)
    }
}
impl FrameSink for FrameWriter {
    fn frame_bytes(&self) -> usize {
        self.pool.size()
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        if self.remaining == 0 {
            return Err(Error::InvalidArgument(
                "verified producer exceeded expected content".into(),
            ));
        }
        Ok(Box::new(self.pool.acquire()?))
    }
    fn push(&mut self, credit: FrameCredit, bytes: Bytes) -> Result<()> {
        let credit = self.credit(credit)?;
        self.send(credit, bytes)
    }
    fn push_copy(&mut self, credit: FrameCredit, bytes: &[u8]) -> Result<()> {
        let credit = self.credit(credit)?;
        self.check_payload_length(bytes.len())?;
        let copied = self.payload_buffer()?.copy(bytes)?;
        self.send(credit, copied)
    }
    fn try_fill_frame(
        &mut self,
        length: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Option<Result<()>> {
        if length > self.pool.size() {
            return None;
        }
        Some((|| {
            self.check_payload_length(length)?;
            let credit = self.pool.acquire()?;
            let bytes = self.payload_buffer()?.fill(length, fill)?;
            self.send(credit, bytes)
        })())
    }
}

#[cfg(test)]
mod tests;
