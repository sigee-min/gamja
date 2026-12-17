use super::{Fault, Spy};
use crate::slab::{
    Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabLoc, SlabPort,
    acquisition::{Acquisition, AcquisitionRelease, PinSettlement},
};
use bytes::Bytes;
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, HashSet},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
};

#[derive(Default)]
pub struct MemSlab {
    pins: super::TestPins,
    live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
    dead: Mutex<BTreeMap<u32, Bytes>>,
    dedup: Option<Mutex<BTreeMap<ContentId, ExtentPtr>>>,
    next_off: Mutex<u32>,
    pub reads: Spy,
    trace: Option<Mutex<Vec<ExtentPtr>>>,
    pub before_batch: Fault,
    pub before_release: Fault,
    after_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl MemSlab {
    pub fn deduplicating() -> Self {
        Self {
            dedup: Some(Mutex::default()),
            ..Self::default()
        }
    }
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
        let cid = ContentId::from_bytes(raw);
        let mut dedup_guard = self.dedup.as_ref().map(Mutex::lock);
        if let Some(map) = dedup_guard.as_deref()
            && let Some(&ptr) = map.get(&cid)
            && let Ok(pinned) = self.pin(&ptr)
        {
            return Ok(pinned);
        }
        let mut off_guard = self.next_off.lock();
        let off = *off_guard;
        *off_guard = off.saturating_add(raw.len() as u32 + 64);
        self.live
            .lock()
            .insert(off, (Bytes::copy_from_slice(raw), 1));
        let ptr = ExtentPtr {
            content_id: cid,
            slab_id: SlabId(1),
            byte_offset: off,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        };
        if let Some(map) = dedup_guard.as_deref_mut() {
            map.insert(cid, ptr);
        }
        Ok(ptr)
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

type SlabGetHook = Arc<dyn Fn(&dyn SlabPort, &ExtentPtr) -> Result<Bytes> + Send + Sync>;
type SlabGetBatchHook =
    Arc<dyn Fn(&dyn SlabPort, &[ExtentPtr]) -> Result<Vec<Bytes>> + Send + Sync>;
type SlabPinBatchHook =
    Arc<dyn Fn(&dyn SlabPort, &[ExtentPtr]) -> Result<Vec<ExtentPtr>> + Send + Sync>;
type SlabReleaseHook = Arc<dyn Fn(&dyn SlabPort, &ExtentPtr) -> Result<()> + Send + Sync>;
type SlabReleaseBatchHook = Arc<dyn Fn(&dyn SlabPort, &[ExtentPtr]) -> Result<()> + Send + Sync>;
type SlabReleaseIdempotentHook =
    Arc<dyn Fn(&dyn SlabPort, &[([u8; 32], ExtentPtr)]) -> Result<()> + Send + Sync>;

/// Delegating [`SlabPort`] decorator with built-in operation/refcount counters and
/// optional per-operation hooks. Every unset hook delegates directly to `inner`
/// with original semantics, and `#[deny(clippy::missing_trait_methods)]` guarantees
/// newly added [`SlabPort`] methods are never silently skipped.
pub struct HookedSlab {
    inner: Arc<dyn SlabPort>,
    reject_writes: bool,
    suppress_locate: bool,
    puts: AtomicUsize,
    pins: AtomicUsize,
    reads: AtomicUsize,
    read_bytes: AtomicUsize,
    releases: AtomicUsize,
    live: AtomicI64,
    applied_tokens: Mutex<HashSet<[u8; 32]>>,
    on_get: Option<SlabGetHook>,
    on_get_batch: Option<SlabGetBatchHook>,
    on_pin_batch: Option<SlabPinBatchHook>,
    on_release: Option<SlabReleaseHook>,
    on_release_batch: Option<SlabReleaseBatchHook>,
    on_release_idempotent_batch: Option<SlabReleaseIdempotentHook>,
}

impl HookedSlab {
    pub fn new(inner: Arc<dyn SlabPort>) -> Self {
        Self {
            inner,
            reject_writes: false,
            suppress_locate: false,
            puts: AtomicUsize::new(0),
            pins: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            read_bytes: AtomicUsize::new(0),
            releases: AtomicUsize::new(0),
            live: AtomicI64::new(0),
            applied_tokens: Mutex::default(),
            on_get: None,
            on_get_batch: None,
            on_pin_batch: None,
            on_release: None,
            on_release_batch: None,
            on_release_idempotent_batch: None,
        }
    }

    pub fn read_only(mut self) -> Self {
        self.reject_writes = true;
        self
    }

    pub fn without_locate(mut self) -> Self {
        self.suppress_locate = true;
        self
    }

    pub fn on_get(
        mut self,
        hook: impl Fn(&dyn SlabPort, &ExtentPtr) -> Result<Bytes> + Send + Sync + 'static,
    ) -> Self {
        self.on_get = Some(Arc::new(hook));
        self
    }

    pub fn on_get_batch(
        mut self,
        hook: impl Fn(&dyn SlabPort, &[ExtentPtr]) -> Result<Vec<Bytes>> + Send + Sync + 'static,
    ) -> Self {
        self.on_get_batch = Some(Arc::new(hook));
        self
    }

    pub fn on_pin_batch(
        mut self,
        hook: impl Fn(&dyn SlabPort, &[ExtentPtr]) -> Result<Vec<ExtentPtr>> + Send + Sync + 'static,
    ) -> Self {
        self.on_pin_batch = Some(Arc::new(hook));
        self
    }

    pub fn on_release(
        mut self,
        hook: impl Fn(&dyn SlabPort, &ExtentPtr) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.on_release = Some(Arc::new(hook));
        self
    }

    pub fn on_release_batch(
        mut self,
        hook: impl Fn(&dyn SlabPort, &[ExtentPtr]) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.on_release_batch = Some(Arc::new(hook));
        self
    }

    pub fn on_release_idempotent_batch(
        mut self,
        hook: impl Fn(&dyn SlabPort, &[([u8; 32], ExtentPtr)]) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.on_release_idempotent_batch = Some(Arc::new(hook));
        self
    }

    pub fn puts(&self) -> usize {
        self.puts.load(Ordering::SeqCst)
    }

    pub fn pins(&self) -> usize {
        self.pins.load(Ordering::SeqCst)
    }

    pub fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    pub fn read_bytes(&self) -> usize {
        self.read_bytes.load(Ordering::SeqCst)
    }

    pub fn releases(&self) -> usize {
        self.releases.load(Ordering::SeqCst)
    }

    pub fn live(&self) -> i64 {
        self.live.load(Ordering::SeqCst)
    }

    pub fn reset_counters(&self) {
        self.puts.store(0, Ordering::SeqCst);
        self.pins.store(0, Ordering::SeqCst);
        self.reads.store(0, Ordering::SeqCst);
        self.read_bytes.store(0, Ordering::SeqCst);
        self.releases.store(0, Ordering::SeqCst);
    }

    /// Record deduplicated release tokens against `live` and `releases`.
    pub fn record_idempotent_release(&self, items: &[([u8; 32], ExtentPtr)]) -> usize {
        let mut seen = self.applied_tokens.lock();
        let fresh = items.iter().filter(|(tok, _)| seen.insert(*tok)).count();
        drop(seen);
        self.releases.fetch_add(fresh, Ordering::SeqCst);
        self.live.fetch_sub(fresh as i64, Ordering::SeqCst);
        fresh
    }

    fn assert_writable(&self, op: &str) {
        assert!(!self.reject_writes, "unexpected {op}");
    }
}

#[deny(clippy::missing_trait_methods)]
impl SlabPort for HookedSlab {
    fn stage_references(
        &self,
        raw: &[&[u8]],
        approve: &mut dyn FnMut(&[ExtentPtr]) -> Result<Vec<ExtentPtr>>,
    ) -> Result<Vec<ExtentPtr>> {
        self.assert_writable("stage_references");
        self.inner.stage_references(raw, approve)
    }

    fn apply_acquisition(&self, token: [u8; 32], ptr: ExtentPtr) -> Result<()> {
        self.assert_writable("apply_acquisition");
        self.inner.apply_acquisition(token, ptr)
    }

    fn lookup_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
        self.inner.lookup_acquisition(token)
    }

    fn put_idempotent(
        &self,
        id: Acquisition,
        raw: &[u8],
        approve: &mut dyn FnMut(ExtentPtr) -> Result<ExtentPtr>,
    ) -> Result<ExtentPtr> {
        self.assert_writable("put_idempotent");
        self.inner.put_idempotent(id, raw, approve)
    }

    fn acquire_local(&self, token: [u8; 32], raw: &[u8]) -> Result<ExtentPtr> {
        self.assert_writable("acquire_local");
        self.inner.acquire_local(token, raw)
    }

    fn fence_local_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
        self.assert_writable("fence_local_acquisition");
        self.inner.fence_local_acquisition(token)
    }

    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        self.assert_writable("put");
        let ptr = self.inner.put(raw)?;
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.live.fetch_add(1, Ordering::SeqCst);
        Ok(ptr)
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.assert_writable("put_batch");
        let ptrs = self.inner.put_batch(chunks)?;
        self.puts.fetch_add(ptrs.len(), Ordering::SeqCst);
        self.live.fetch_add(ptrs.len() as i64, Ordering::SeqCst);
        Ok(ptrs)
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        self.assert_writable("put_stream");
        let ptrs = self.inner.put_stream(input)?;
        self.puts.fetch_add(ptrs.len(), Ordering::SeqCst);
        self.live.fetch_add(ptrs.len() as i64, Ordering::SeqCst);
        Ok(ptrs)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.assert_writable("put_aligned");
        let ptrs = self.inner.put_aligned(raw, frame_bytes)?;
        self.puts.fetch_add(ptrs.len(), Ordering::SeqCst);
        self.live.fetch_add(ptrs.len() as i64, Ordering::SeqCst);
        Ok(ptrs)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        self.assert_writable("pin");
        let pinned = self.inner.pin(ptr)?;
        self.pins.fetch_add(1, Ordering::SeqCst);
        self.live.fetch_add(1, Ordering::SeqCst);
        Ok(pinned)
    }

    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        self.assert_writable("pin_batch");
        let pinned = match &self.on_pin_batch {
            Some(hook) => hook(self.inner.as_ref(), ptrs)?,
            None => self.inner.pin_batch(ptrs)?,
        };
        self.pins.fetch_add(pinned.len(), Ordering::SeqCst);
        self.live.fetch_add(pinned.len() as i64, Ordering::SeqCst);
        Ok(pinned)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let data = match &self.on_get {
            Some(hook) => hook(self.inner.as_ref(), ptr)?,
            None => self.inner.get(ptr)?,
        };
        self.read_bytes.fetch_add(data.len(), Ordering::SeqCst);
        Ok(data)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        let data = match &self.on_get_batch {
            Some(hook) => {
                self.reads.fetch_add(ptrs.len(), Ordering::SeqCst);
                hook(self.inner.as_ref(), ptrs)?
            }
            None if self.on_get.is_some() => {
                return ptrs.iter().map(|ptr| self.get(ptr)).collect();
            }
            None => {
                self.reads.fetch_add(ptrs.len(), Ordering::SeqCst);
                self.inner.get_batch(ptrs)?
            }
        };
        self.read_bytes
            .fetch_add(data.iter().map(Bytes::len).sum(), Ordering::SeqCst);
        Ok(data)
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.assert_writable("release");
        match &self.on_release {
            Some(hook) => hook(self.inner.as_ref(), ptr)?,
            None => self.inner.release(ptr)?,
        }
        self.releases.fetch_add(1, Ordering::SeqCst);
        self.live.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.assert_writable("release_batch");
        match &self.on_release_batch {
            Some(hook) => hook(self.inner.as_ref(), ptrs)?,
            None => self.inner.release_batch(ptrs)?,
        }
        self.releases.fetch_add(ptrs.len(), Ordering::SeqCst);
        self.live.fetch_sub(ptrs.len() as i64, Ordering::SeqCst);
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        self.assert_writable("release_idempotent_batch");
        match &self.on_release_idempotent_batch {
            Some(hook) => hook(self.inner.as_ref(), items)?,
            None => self.inner.release_idempotent_batch(items)?,
        }
        self.record_idempotent_release(items);
        Ok(())
    }

    fn release_acquisition(&self, release: AcquisitionRelease) -> Result<PinSettlement> {
        self.assert_writable("release_acquisition");
        self.inner.release_acquisition(release)
    }

    fn pin_owner(&self) -> Option<u32> {
        self.inner.pin_owner()
    }

    fn compact(&self) -> Result<CompactReport> {
        self.assert_writable("compact");
        self.inner.compact()
    }

    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        if self.suppress_locate {
            None
        } else {
            self.inner.locate(slab_id)
        }
    }
}

pub struct ReadSpy {
    pub inner: Arc<dyn SlabPort>,
    pub reads: Arc<Spy>,
}
#[deny(clippy::missing_trait_methods)]
impl SlabPort for ReadSpy {
    fn stage_references(
        &self,
        raw: &[&[u8]],
        approve: &mut dyn FnMut(&[ExtentPtr]) -> Result<Vec<ExtentPtr>>,
    ) -> Result<Vec<ExtentPtr>> {
        self.inner.stage_references(raw, approve)
    }
    fn apply_acquisition(&self, token: [u8; 32], ptr: ExtentPtr) -> Result<()> {
        self.inner.apply_acquisition(token, ptr)
    }
    fn lookup_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
        self.inner.lookup_acquisition(token)
    }
    fn put_idempotent(
        &self,
        id: Acquisition,
        raw: &[u8],
        approve: &mut dyn FnMut(ExtentPtr) -> Result<ExtentPtr>,
    ) -> Result<ExtentPtr> {
        self.inner.put_idempotent(id, raw, approve)
    }
    fn acquire_local(&self, token: [u8; 32], raw: &[u8]) -> Result<ExtentPtr> {
        self.inner.acquire_local(token, raw)
    }
    fn fence_local_acquisition(&self, token: &[u8; 32]) -> Result<Option<ExtentPtr>> {
        self.inner.fence_local_acquisition(token)
    }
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
    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        self.inner.pin_batch(ptrs)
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
    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.inner.release_batch(ptrs)
    }
    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        self.inner.release_idempotent_batch(items)
    }
    fn release_acquisition(&self, release: AcquisitionRelease) -> Result<PinSettlement> {
        self.inner.release_acquisition(release)
    }
    fn pin_owner(&self) -> Option<u32> {
        self.inner.pin_owner()
    }
    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }
    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        self.inner.locate(slab_id)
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
