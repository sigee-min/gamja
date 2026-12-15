use super::{Fault, Spy};
use crate::slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort};
use bytes::Bytes;
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{collections::BTreeMap, io::Read};

#[derive(Default)]
pub struct MemSlab {
    pins: super::TestPins,
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    dead: Mutex<BTreeMap<u32, Bytes>>,
    next_off: Mutex<u32>,
    pub reads: Spy,
    trace: Option<Mutex<Vec<ExtentPtr>>>,
    pub before_batch: Fault,
    pub before_release: Fault,
    after_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl MemSlab {
    pub fn tracing_reads() -> Self {
        Self {
            trace: Some(Mutex::default()),
            ..Self::default()
        }
    }
    pub fn read_trace(&self) -> &Mutex<Vec<ExtentPtr>> {
        let Some(trace) = &self.trace else {
            panic!("read tracing disabled")
        };
        trace
    }
    pub fn after_next_read(&self, hook: impl FnOnce() + Send + 'static) {
        assert!(self.after_read.lock().replace(Box::new(hook)).is_none());
    }
    pub fn live_offsets(&self) -> std::collections::BTreeSet<u32> {
        self.live.lock().keys().copied().collect()
    }
    pub fn dead_count(&self) -> usize {
        self.dead.lock().len()
    }
    pub fn live_refcounts(&self) -> usize {
        self.live.lock().values().map(|(_, rc)| *rc).sum()
    }

    pub fn released_tokens(&self) -> usize {
        self.pins.released.lock().len()
    }
    pub fn refcount(&self, ptr: &ExtentPtr) -> usize {
        self.live.lock()[&ptr.byte_offset].1
    }
    pub fn live_extents(&self) -> usize {
        self.live.lock().len()
    }
}

impl SlabPort for MemSlab {
    crate::test_slab_acquisitions!();
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let mut off_guard = self.next_off.lock();
        let off = *off_guard;
        *off_guard = off.saturating_add(raw.len() as u32 + 64);
        self.live
            .lock()
            .insert(off, (Bytes::copy_from_slice(raw), 1));
        Ok(ExtentPtr {
            content_id: ContentId::from_bytes(raw),
            slab_id: SlabId(1),
            byte_offset: off,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected slab stream write")
    }

    fn put_aligned(&self, raw: &[u8], _frame: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        if let Some((_, rc)) = self.live.lock().get_mut(&ptr.byte_offset) {
            *rc += 1;
            return Ok(*ptr);
        }
        Err(Error::NotFound)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reads.record();
        if let Some(trace) = &self.trace {
            trace.lock().push(*ptr);
        }
        let bytes = self
            .live
            .lock()
            .get(&ptr.byte_offset)
            .map(|(b, _)| b.clone())
            .ok_or(Error::NotFound)?;
        let hook = self.after_read.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(bytes)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.before_batch.check()?;
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut live = self.live.lock();
        if let Some((_, rc)) = live.get_mut(&ptr.byte_offset) {
            *rc = rc.saturating_sub(1);
            if *rc == 0
                && let Some((bytes, _)) = live.remove(&ptr.byte_offset)
            {
                self.dead.lock().insert(ptr.byte_offset, bytes);
            }
        }
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        self.before_release.check()?;
        let mut seen = self.pins.released.lock();
        for &(token, ptr) in items {
            if seen.insert(token) {
                self.release(&ptr)?;
            }
        }
        Ok(())
    }
    fn compact(&self) -> Result<CompactReport> {
        let mut dead = self.dead.lock();
        let bytes: u64 = dead.values().map(|b| b.len() as u64).sum();
        let count = dead.len();
        dead.clear();
        Ok(CompactReport {
            compacted_slabs: count,
            reclaimed_bytes: bytes,
            ..CompactReport::default()
        })
    }
}

use std::sync::Arc;
pub struct ReadSpy {
    pub inner: Arc<dyn SlabPort>,
    pub reads: Arc<Spy>,
}
impl SlabPort for ReadSpy {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        self.inner.put(raw)
    }
    fn put_batch(&self, chunks: &[(&[u8], model::cdc::Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.inner.put_batch(chunks)
    }
    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
        self.inner.put_stream(input)
    }
    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.inner.put_aligned(raw, frame_bytes)
    }
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        self.inner.pin(ptr)
    }
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reads.record();
        self.inner.get(ptr)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reads.add(ptrs.len());
        self.inner.get_batch(ptrs)
    }
    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.inner.release(ptr)
    }
    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }
}
/// Slab readers must never mutate their backing store.
#[macro_export]
macro_rules! reject_slab_writes {
    () => {
        fn put(&self, _: &[u8]) -> model::Result<$crate::slab::ExtentPtr> {
            panic!("unexpected put")
        }
        fn put_batch(
            &self,
            _: &[(&[u8], model::cdc::Sketch)],
        ) -> model::Result<Vec<$crate::slab::ExtentPtr>> {
            panic!("unexpected put_batch")
        }
        fn put_stream(
            &self,
            _: &mut dyn std::io::Read,
        ) -> model::Result<Vec<$crate::slab::ExtentPtr>> {
            panic!("unexpected put_stream")
        }
        fn put_aligned(&self, _: &[u8], _: usize) -> model::Result<Vec<$crate::slab::ExtentPtr>> {
            panic!("unexpected put_aligned")
        }
        fn pin(&self, _: &$crate::slab::ExtentPtr) -> model::Result<$crate::slab::ExtentPtr> {
            panic!("unexpected pin")
        }
        fn release(&self, _: &$crate::slab::ExtentPtr) -> model::Result<()> {
            panic!("unexpected release")
        }
        fn compact(&self) -> model::Result<$crate::slab::CompactReport> {
            panic!("unexpected compaction")
        }
    };
}
pub struct InlineOnly;
impl SlabPort for InlineOnly {
    crate::reject_slab_writes!();
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        panic!("unexpected get")
    }
    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        panic!("unexpected get_batch")
    }
}
