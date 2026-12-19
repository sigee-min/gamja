#![forbid(unsafe_code)]
//! Bounded synchronous producers with asynchronous or synchronous consumers.
//! Payload buffers are recycled only after the last Bytes clone/slice is dropped.
#[cfg(feature = "frames")]
mod frame;
#[cfg(feature = "http")]
pub mod http;
pub mod net;
#[cfg_attr(not(feature = "frames"), allow(dead_code))]
mod pool;
mod reader;
mod writer;
#[cfg(feature = "frames")]
pub use frame::{FrameWriter, ProducerCompletion};

use model::{Error, Result};
pub use reader::{Reader, Receiver};
use std::sync::Arc;
pub use writer::Writer;

pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send>> + Send + Sync;

#[cfg_attr(not(feature = "frames"), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PoolCapacityMode {
    Payload,
    CreditsOnly,
}

/// Validated effective pool dimensions clamped to a stream's expected byte length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct EffectivePoolConfig {
    pub(crate) buffer_bytes: usize,
    pub(crate) buffer_count: usize,
}

impl EffectivePoolConfig {
    /// Single authority for streaming pool bookkeeping constants and admission arithmetic.
    pub(crate) fn reservation_bytes(self, mode: PoolCapacityMode) -> usize {
        const SLOT_BOOKKEEPING_BYTES: usize = 256;
        const POOL_BOOKKEEPING_BYTES: usize = 4096;

        if self.buffer_count == 0 {
            return 0;
        }
        let per_slot_bytes = match mode {
            PoolCapacityMode::Payload => self.buffer_bytes + SLOT_BOOKKEEPING_BYTES,
            PoolCapacityMode::CreditsOnly => SLOT_BOOKKEEPING_BYTES,
        };
        self.buffer_count * per_slot_bytes + POOL_BOOKKEEPING_BYTES
    }
}

pub(crate) fn reserve_pool_memory(
    charge: usize,
    reserve: Option<&Arc<MemoryReserve>>,
) -> Result<Option<Box<dyn Send>>> {
    if charge == 0 {
        return Ok(None);
    }
    reserve.map(|reserve| reserve(charge)).transpose()
}

#[derive(Clone, Copy)]
pub struct Config {
    pub buffer_bytes: usize,
    pub buffer_count: usize,
}
impl Config {
    pub fn validate(self) -> Result<()> {
        if !(4096..=262144).contains(&self.buffer_bytes) || !(1..=8).contains(&self.buffer_count) {
            return Err(Error::InvalidArgument(
                "invalid stream buffer limits".into(),
            ));
        }
        Ok(())
    }
    /// Payload capacity plus a conservative fixed bookkeeping allowance.
    /// This is requested admission, not a claim about allocator RSS overhead.
    pub fn reservation_bytes_for(self, length: u64) -> Result<usize> {
        Ok(self
            .effective_for_length(length)?
            .reservation_bytes(PoolCapacityMode::Payload))
    }
    pub(crate) fn effective_for_length(self, length: u64) -> Result<EffectivePoolConfig> {
        self.validate()?;
        let buffer_bytes = length.min(self.buffer_bytes as u64) as usize;
        let buffer_count = if buffer_bytes == 0 {
            0
        } else {
            length
                .div_ceil(buffer_bytes as u64)
                .min(self.buffer_count as u64) as usize
        };
        Ok(EffectivePoolConfig {
            buffer_bytes,
            buffer_count,
        })
    }
}

pub fn channel(
    config: Config,
    expected_bytes: u64,
    reserve: Option<&Arc<MemoryReserve>>,
) -> Result<(Writer, Receiver)> {
    let effective = config.effective_for_length(expected_bytes)?;
    let reservation = reserve_pool_memory(
        effective.reservation_bytes(PoolCapacityMode::Payload),
        reserve,
    )?;
    let pool = pool::Pool::new(effective, reservation)?;
    let (sender, receiver) = tokio::sync::mpsc::channel(effective.buffer_count.max(1));
    Ok((
        Writer::new(sender, pool.clone(), expected_bytes),
        Receiver::new(receiver, pool, expected_bytes),
    ))
}

/// Sink credits only: native source owners account their actual allocations separately.
#[cfg(feature = "frames")]
pub fn frame_channel(
    config: Config,
    expected_bytes: u64,
    reserve: Option<&Arc<MemoryReserve>>,
) -> Result<(FrameWriter, Receiver)> {
    let effective = config.effective_for_length(expected_bytes)?;
    let reservation = reserve_pool_memory(
        effective.reservation_bytes(PoolCapacityMode::CreditsOnly),
        reserve,
    )?;
    let pool = pool::Pool::credits(effective, reservation)?;
    let (sender, receiver) = tokio::sync::mpsc::channel(effective.buffer_count.max(1));
    Ok((
        FrameWriter::new(sender, pool.clone(), expected_bytes, reserve.cloned()),
        Receiver::new(receiver, pool, expected_bytes),
    ))
}
