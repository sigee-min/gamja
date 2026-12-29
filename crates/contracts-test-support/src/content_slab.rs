use crate::test_slab;
use bytes::Bytes;
use contracts::slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabPort};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    io::Read,
    sync::atomic::{AtomicU64, Ordering},
};

#[derive(Default)]
struct SlabState {
    blobs: HashMap<[u8; 32], (usize, Bytes)>,
    applied_tokens: std::collections::HashSet<[u8; 32]>,
    puts: usize,
    pins: usize,
    releases: usize,
}

/// Content-addressed blobs. Most callers deduplicate releases by token.
/// Race probes count every attempt so a repeated release remains observable.
#[derive(Default)]
pub struct ContentSlab {
    pub before_read: super::Fault,
    pins: crate::TestPins,
    every_attempt: bool,
    next_id: AtomicU64,
    state: Mutex<SlabState>,
}

impl SlabState {
    fn release(&mut self, ptr: &ExtentPtr) {
        self.releases += 1;
        if let Some((rc, _)) = self.blobs.get_mut(&ptr.content_id.0) {
            if *rc <= 1 {
                self.blobs.remove(&ptr.content_id.0);
            } else {
                *rc -= 1;
            }
        }
    }
}
impl ContentSlab {
    pub fn tracking_attempts() -> Self {
        Self {
            every_attempt: true,
            ..Self::default()
        }
    }
    pub fn live(&self) -> usize {
        self.state.lock().blobs.len()
    }
    pub fn releases(&self) -> usize {
        self.state.lock().releases
    }
    pub fn stats(&self) -> (usize, usize, usize, usize) {
        let g = self.state.lock();
        (g.puts, g.pins, g.releases, g.blobs.len())
    }
}

impl SlabPort for ContentSlab {
    crate::test_slab_acquisitions!();
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let cid = ContentId::from_bytes(raw);
        let mut g = self.state.lock();
        g.puts += 1;
        g.blobs
            .entry(cid.0)
            .and_modify(|(rc, _)| *rc += 1)
            .or_insert_with(|| (1, Bytes::copy_from_slice(raw)));
        Ok(ExtentPtr {
            content_id: cid,
            slab_id: test_slab(self.next_id.fetch_add(1, Ordering::Relaxed) + 1),
            byte_offset: 0,
            stored_len: raw.len() as u32,
            raw_len: raw.len() as u32,
            codec: Codec::Raw,
            delta_base: None,
        })
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        chunks.iter().map(|(raw, _)| self.put(raw)).collect()
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        Ok(vec![self.put(&buf)?])
    }

    fn put_aligned(&self, raw: &[u8], _frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        Ok(vec![self.put(raw)?])
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let mut g = self.state.lock();
        g.pins += 1;
        if let Some((rc, _)) = g.blobs.get_mut(&ptr.content_id.0) {
            *rc += 1;
            Ok(*ptr)
        } else {
            Err(Error::NotFound)
        }
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.before_read.check()?;
        let g = self.state.lock();
        g.blobs
            .get(&ptr.content_id.0)
            .map(|(_, b)| b.clone())
            .ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        ptrs.iter().map(|p| self.get(p)).collect()
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        let mut g = self.state.lock();
        g.release(ptr);
        Ok(())
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        let mut g = self.state.lock();
        for &(token, ptr) in items {
            if self.every_attempt || g.applied_tokens.insert(token) {
                g.release(&ptr);
            }
        }
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        Ok(CompactReport::default())
    }
}
