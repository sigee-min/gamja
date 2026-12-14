use crate::{EffectivePoolConfig, PoolCapacityMode};
use bytes::Bytes;
use model::{CachePadded, Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering},
    },
};

const POOL_SHARDS: usize = 16;
const POOL_SHARD_MASK: usize = POOL_SHARDS - 1;

static NEXT_POOL_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static POOL_SHARD: usize = NEXT_POOL_SHARD.fetch_add(1, Ordering::Relaxed) & POOL_SHARD_MASK;
}

#[inline]
fn current_shard() -> usize {
    POOL_SHARD.try_with(|&idx| idx).unwrap_or(0)
}

type FreeShard = CachePadded<Mutex<Vec<Option<Vec<u8>>>>>;

pub(crate) struct Pool {
    free_shards: [FreeShard; POOL_SHARDS],
    free_mask: CachePadded<AtomicU16>,
    closed: CachePadded<AtomicBool>,
    waiters: CachePadded<AtomicUsize>,
    wait_lock: CachePadded<Mutex<()>>,
    available: Condvar,
    buffer_bytes: usize,
    count: usize,
    // The lease must be Sync behind this mutex, although its owner need only be Send.
    _reservation: Mutex<Option<Box<dyn Send>>>,
    // Drop last. Releasing admission wakes quiesce, which must observe the budget returned.
    lifetime: Mutex<Option<Box<dyn Send>>>,
}
pub(crate) struct Buffer {
    pub(crate) data: Option<Vec<u8>>,
    length: usize,
    pub(crate) pool: Arc<Pool>,
}
impl Pool {
    pub fn new(
        config: EffectivePoolConfig,
        reservation: Option<Box<dyn Send>>,
    ) -> Result<Arc<Self>> {
        Self::with_slots(config, reservation, PoolCapacityMode::Payload)
    }
    pub fn credits(
        config: EffectivePoolConfig,
        reservation: Option<Box<dyn Send>>,
    ) -> Result<Arc<Self>> {
        Self::with_slots(config, reservation, PoolCapacityMode::CreditsOnly)
    }
    fn with_slots(
        config: EffectivePoolConfig,
        reservation: Option<Box<dyn Send>>,
        mode: PoolCapacityMode,
    ) -> Result<Arc<Self>> {
        let mut buckets: [Vec<Option<Vec<u8>>>; POOL_SHARDS] = std::array::from_fn(|_| Vec::new());
        let mut initial_mask = 0u16;
        for idx in 0..config.buffer_count {
            let slot = match mode {
                PoolCapacityMode::CreditsOnly => None,
                PoolCapacityMode::Payload => {
                    let mut bytes = Vec::new();
                    bytes.try_reserve_exact(config.buffer_bytes).map_err(|_| {
                        Error::ResourceExhausted("stream buffer allocation failed".into())
                    })?;
                    bytes.resize(config.buffer_bytes, 0);
                    Some(bytes)
                }
            };
            let shard_idx = idx & POOL_SHARD_MASK;
            buckets[shard_idx].push(slot);
            initial_mask |= 1u16 << shard_idx;
        }
        Ok(Arc::new(Self {
            free_shards: buckets.map(|bucket| CachePadded::new(Mutex::new(bucket))),
            free_mask: CachePadded::new(AtomicU16::new(initial_mask)),
            closed: CachePadded::new(AtomicBool::new(false)),
            waiters: CachePadded::new(AtomicUsize::new(0)),
            wait_lock: CachePadded::new(Mutex::new(())),
            available: Condvar::new(),
            buffer_bytes: config.buffer_bytes,
            count: config.buffer_count,
            _reservation: Mutex::new(reservation),
            lifetime: Mutex::new(None),
        }))
    }
    pub fn retain(&self, lease: Box<dyn Send>) -> Result<()> {
        let mut lifetime = self.lifetime.lock();
        if lifetime.is_some() {
            return Err(Error::InvalidArgument(
                "stream lifetime already attached".into(),
            ));
        }
        *lifetime = Some(lease);
        Ok(())
    }
    pub fn size(&self) -> usize {
        self.buffer_bytes
    }
    pub fn effective_config(&self) -> EffectivePoolConfig {
        EffectivePoolConfig {
            buffer_bytes: self.buffer_bytes,
            buffer_count: self.count,
        }
    }
    fn pop_free(&self) -> Option<Option<Vec<u8>>> {
        let start = current_shard();
        loop {
            let mask = self.free_mask.load(Ordering::Acquire);
            if mask == 0 {
                return None;
            }
            let offset = mask.rotate_right(start as u32).trailing_zeros() as usize;
            let idx = (start + offset) & POOL_SHARD_MASK;
            let mut shard = self.free_shards[idx].lock();
            if let Some(data) = shard.pop() {
                if shard.is_empty() {
                    self.free_mask.fetch_and(!(1u16 << idx), Ordering::AcqRel);
                }
                return Some(data);
            }
            self.free_mask.fetch_and(!(1u16 << idx), Ordering::AcqRel);
        }
    }
    pub fn acquire(self: &Arc<Self>) -> io::Result<Buffer> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream consumer closed",
                ));
            }
            if let Some(data) = self.pop_free() {
                if self.closed.load(Ordering::Acquire) {
                    drop(data);
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "stream consumer closed",
                    ));
                }
                return Ok(Buffer {
                    data,
                    length: 0,
                    pool: self.clone(),
                });
            }
            let mut wait_guard = self.wait_lock.lock();
            self.waiters.fetch_add(1, Ordering::SeqCst);
            let should_wait =
                !self.closed.load(Ordering::SeqCst) && self.free_mask.load(Ordering::SeqCst) == 0;
            if should_wait {
                self.available.wait(&mut wait_guard);
            }
            self.waiters.fetch_sub(1, Ordering::SeqCst);
        }
    }
    pub fn close(&self) {
        {
            let _wait = self.wait_lock.lock();
            self.closed.store(true, Ordering::SeqCst);
            self.available.notify_all();
        }
        for (idx, shard) in self.free_shards.iter().enumerate() {
            let mut guard = shard.lock();
            guard.clear();
            self.free_mask.fetch_and(!(1u16 << idx), Ordering::Release);
        }
    }
}
impl Buffer {
    pub fn copy(mut self, input: &[u8]) -> Result<Bytes> {
        let data = self.data.as_mut().ok_or(Error::InvalidArgument(
            "stream credit buffer has no payload".into(),
        ))?;
        if input.len() > data.len() {
            return Err(Error::InvalidArgument(
                "stream payload exceeds buffer capacity".into(),
            ));
        }
        data[..input.len()].copy_from_slice(input);
        Ok(self.seal(input.len()))
    }
    pub fn fill(
        mut self,
        length: usize,
        fill: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Bytes> {
        let data = self.data.as_mut().ok_or(Error::InvalidArgument(
            "stream credit buffer has no payload".into(),
        ))?;
        let slice = data.get_mut(..length).ok_or(Error::InvalidArgument(
            "stream payload exceeds buffer capacity".into(),
        ))?;
        fill(slice)?;
        Ok(self.seal(length))
    }
    fn seal(mut self, length: usize) -> Bytes {
        self.length = length;
        Bytes::from_owner(self)
    }
}
impl AsRef<[u8]> for Buffer {
    fn as_ref(&self) -> &[u8] {
        self.data
            .as_deref()
            .map_or(&[][..], |data| &data[..self.length.min(data.len())])
    }
}
impl Drop for Buffer {
    fn drop(&mut self) {
        let data = self.data.take();
        if !self.pool.closed.load(Ordering::Acquire) {
            let idx = current_shard();
            let mut shard = self.pool.free_shards[idx].lock();
            if !self.pool.closed.load(Ordering::Acquire) {
                shard.push(data);
                self.pool.free_mask.fetch_or(1u16 << idx, Ordering::SeqCst);
                drop(shard);
                if self.pool.waiters.load(Ordering::SeqCst) > 0 {
                    let _wait = self.pool.wait_lock.lock();
                    self.pool.available.notify_one();
                }
            } else {
                drop(shard);
                drop(data);
            }
        } else {
            drop(data);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn sharded_pool_recycles_across_threads_and_releases_completed_lifetime() {
        assert_eq!(std::mem::align_of::<FreeShard>(), model::CACHE_LINE_ALIGN);
        let cfg = crate::Config {
            buffer_bytes: 4096,
            buffer_count: 4,
        }
        .effective_for_length(4 * 4096)
        .unwrap();
        let pool = Pool::new(cfg, None).unwrap();
        let dropped = Arc::new(AtomicUsize::new(0));
        struct Flag(Arc<AtomicUsize>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        pool.retain(Box::new(Flag(dropped.clone()))).unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let p_prod = Arc::clone(&pool);
        let producer = thread::spawn(move || {
            for i in 0..24 {
                let buf = p_prod.acquire().unwrap();
                let bytes = buf.copy(&[i as u8; 64]).unwrap();
                tx.send(bytes).unwrap();
            }
        });
        let consumer = thread::spawn(move || {
            for bytes in rx {
                assert_eq!(bytes.len(), 64);
                drop(bytes);
            }
            drop(pool);
        });
        producer.join().unwrap();
        consumer.join().unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }
}
