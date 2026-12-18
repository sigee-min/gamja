//! 4 KiB-aligned stack and heap buffers charged to `MemoryLease`, plus bounded freelist pooling.
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use super::DIRECT_ALIGN;
use crate::{Error, PAGE_BYTES, Result, Store, budget::MemoryLease};
use model::CachePadded;
use parking_lot::Mutex;
#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;
use std::{
    alloc::{self, Layout},
    ops::{Deref, DerefMut},
    ptr::NonNull,
    sync::atomic::{AtomicU16, AtomicUsize, Ordering},
};

/// 4 KiB-aligned single page buffer on the stack (zero heap allocation, zero `unsafe`).
#[repr(C, align(4096))]
#[derive(Clone)]
pub(crate) struct AlignedPage(pub(crate) [u8; PAGE_BYTES]);

impl AlignedPage {
    pub(crate) const fn zeroed() -> Self {
        Self([0; PAGE_BYTES])
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(crate) fn into_inner(self) -> [u8; PAGE_BYTES] {
        self.0
    }
}

impl Deref for AlignedPage {
    type Target = [u8; PAGE_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for AlignedPage {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// 4 KiB-aligned contiguous two-page (8 KiB) buffer for dual-copy proofs, witnesses, and metadata pairs.
#[repr(C, align(4096))]
#[derive(Clone)]
pub(crate) struct AlignedPair(pub(crate) [u8; AlignedPair::BYTES]);

const _: () = assert!(std::mem::size_of::<AlignedPair>() == AlignedPair::BYTES);

impl AlignedPair {
    /// Payload capacity and the byte charge for a Store-owned metadata pair.
    pub(crate) const BYTES: usize = 2 * PAGE_BYTES;

    pub(crate) const fn zeroed() -> Self {
        Self([0; Self::BYTES])
    }

    pub(crate) fn from_pair(page: &[u8; PAGE_BYTES]) -> Self {
        let mut pair = Self::zeroed();
        pair.0[..PAGE_BYTES].copy_from_slice(page);
        pair.0[PAGE_BYTES..].copy_from_slice(page);
        pair
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    pub(crate) fn split_pages(&self) -> (&[u8; PAGE_BYTES], &[u8; PAGE_BYTES]) {
        let (chunks, _) = self.0.as_chunks::<PAGE_BYTES>();
        (&chunks[0], &chunks[1])
    }
}

impl Deref for AlignedPair {
    type Target = [u8; Self::BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for AlignedPair {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// 4 KiB-aligned heap buffer optionally charged to a `Store::reserve_memory` `MemoryLease`.
pub(crate) struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    capacity: usize,
    layout: Layout,
    _lease: Option<MemoryLease>,
}

// SAFETY: `AlignedBuf` uniquely owns its heap allocation (and optional `MemoryLease`),
// identical to `Box<[u8]>`, with no interior mutability or thread-local affinity.
unsafe impl Send for AlignedBuf {}
// SAFETY: Shared references `&AlignedBuf` only permit immutable slice reads (`&[u8]`).
unsafe impl Sync for AlignedBuf {}

/// Write-only cursor over 4 KiB-aligned staging memory.
///
/// Every byte in `0..self.written` is guaranteed initialized by [`Self::write_slice`];
/// any unwritten tail `self.written..self.buf.len()` is zero-filled before the buffer
/// is exposed as `&[u8]`.
#[cfg(target_os = "linux")]
pub(crate) struct StagingWriter<'a> {
    buf: &'a mut [MaybeUninit<u8>],
    written: usize,
}

#[cfg(target_os = "linux")]
impl StagingWriter<'_> {
    pub(crate) fn written(&self) -> usize {
        self.written
    }

    pub(crate) fn write_slice(&mut self, src: &[u8]) {
        let end = self.written + src.len();
        assert!(end <= self.buf.len(), "aligned staging write overflow");
        // SAFETY: `src` is valid initialized bytes and `self.buf[self.written..end]`
        // is a uniquely borrowed, non-overlapping destination slice of the same length.
        unsafe {
            std::ptr::copy_nonoverlapping(
                src.as_ptr(),
                self.buf.as_mut_ptr().add(self.written).cast::<u8>(),
                src.len(),
            );
        }
        self.written = end;
    }
}

#[cfg(target_os = "linux")]
struct RawAlignedAlloc {
    ptr: NonNull<u8>,
    layout: Layout,
}

#[cfg(target_os = "linux")]
impl Drop for RawAlignedAlloc {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `alloc::alloc(self.layout)` and has not been freed.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

impl AlignedBuf {
    fn checked_layout(len: usize, lease: Option<&MemoryLease>) -> Result<Layout> {
        if len == 0 || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer length must be a non-zero 4 KiB multiple".into(),
            ));
        }
        if lease.is_some_and(|l| l.bytes() < len) {
            return Err(Error::InvalidArgument(
                "memory lease is smaller than direct I/O buffer".into(),
            ));
        }
        Layout::from_size_align(len, DIRECT_ALIGN)
            .map_err(|_| Error::InvalidArgument("direct I/O buffer layout overflow".into()))
    }

    pub(crate) fn new_zeroed(len: usize, lease: Option<MemoryLease>) -> Result<Self> {
        let layout = Self::checked_layout(len, lease.as_ref())?;
        // SAFETY: `layout.size() == len > 0` and `DIRECT_ALIGN == 4096` is a power of two.
        let raw = unsafe { alloc::alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or_else(|| {
            Error::ResourceExhausted("4 KiB aligned buffer allocation failed".into())
        })?;
        Ok(Self {
            ptr,
            len,
            capacity: len,
            layout,
            _lease: lease,
        })
    }

    /// Allocates a 4 KiB-aligned buffer of `len` bytes without zero-filling bytes
    /// overwritten by `fill`, then zero-fills any unwritten tail `[written..len]` so
    /// the returned buffer is always initialized and never exposes stale bytes.
    #[cfg(target_os = "linux")]
    pub(crate) fn new_staged(
        len: usize,
        lease: Option<MemoryLease>,
        fill: impl FnOnce(&mut StagingWriter<'_>),
    ) -> Result<Self> {
        let layout = Self::checked_layout(len, lease.as_ref())?;
        // SAFETY: `layout.size() == len > 0` and `DIRECT_ALIGN == 4096` is a power of two.
        let raw = unsafe { alloc::alloc(layout) };
        let ptr = NonNull::new(raw).ok_or_else(|| {
            Error::ResourceExhausted("4 KiB aligned buffer allocation failed".into())
        })?;
        let guard = RawAlignedAlloc { ptr, layout };
        // SAFETY: `guard.ptr` points to `len` uniquely owned writable bytes.
        let uninit = unsafe {
            std::slice::from_raw_parts_mut(guard.ptr.as_ptr().cast::<MaybeUninit<u8>>(), len)
        };
        let mut writer = StagingWriter {
            buf: uninit,
            written: 0,
        };
        fill(&mut writer);
        let written = writer.written;
        if written < len {
            // SAFETY: `written < len` and `guard.ptr` owns `len` bytes; zero-fill only the tail.
            unsafe {
                std::ptr::write_bytes(guard.ptr.as_ptr().add(written), 0, len - written);
            }
        }
        std::mem::forget(guard);
        Ok(Self {
            ptr,
            len,
            capacity: len,
            layout,
            _lease: lease,
        })
    }

    pub(crate) fn new_leased(store: &Store, len: usize) -> Result<Self> {
        if len == 0 || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer length must be a non-zero 4 KiB multiple".into(),
            ));
        }
        let lease = store.reserve_memory(len)?;
        Self::new_zeroed(len, Some(lease))
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn set_len(&mut self, len: usize) -> Result<()> {
        if len == 0 || len > self.capacity || !len.is_multiple_of(DIRECT_ALIGN) {
            return Err(Error::InvalidArgument(
                "direct I/O buffer active length must be a 4 KiB multiple within capacity".into(),
            ));
        }
        self.len = len;
        Ok(())
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to `self.capacity >= self.len` initialized bytes owned by `self`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to `self.capacity >= self.len` initialized bytes uniquely borrowed via `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Deref for AlignedBuf {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `alloc::alloc` or `alloc::alloc_zeroed`
        // using the exact same `self.layout` and has not yet been deallocated.
        unsafe { alloc::dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

const POOL_SHARDS: usize = 16;
const POOL_SHARD_MASK: usize = POOL_SHARDS - 1;

static NEXT_POOL_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static POOL_SHARD: usize = NEXT_POOL_SHARD.fetch_add(1, Ordering::Relaxed) & POOL_SHARD_MASK;
}

#[inline]
fn current_pool_shard() -> usize {
    POOL_SHARD.try_with(|&idx| idx).unwrap_or(0)
}

/// Lazy bounded 16-shard freelist of 4 KiB-aligned leased buffers (zero bytes allocated at construction).
pub(crate) struct AlignedPool {
    max_buffers: usize,
    max_bytes: usize,
    cached_buffers: CachePadded<AtomicUsize>,
    cached_bytes: CachePadded<AtomicUsize>,
    non_empty_mask: CachePadded<AtomicU16>,
    shards: [CachePadded<Mutex<Vec<AlignedBuf>>>; POOL_SHARDS],
}

impl AlignedPool {
    pub(crate) fn new(max_buffers: usize, max_bytes: usize) -> Self {
        Self {
            max_buffers,
            max_bytes,
            cached_buffers: CachePadded::new(AtomicUsize::new(0)),
            cached_bytes: CachePadded::new(AtomicUsize::new(0)),
            non_empty_mask: CachePadded::new(AtomicU16::new(0)),
            shards: std::array::from_fn(|_| CachePadded::new(Mutex::new(Vec::new()))),
        }
    }

    pub(crate) fn checkout(&self, store: &Store, min_len: usize) -> Result<AlignedBuf> {
        let needed = min_len
            .max(DIRECT_ALIGN)
            .checked_next_multiple_of(DIRECT_ALIGN)
            .ok_or(Error::InvalidArgument(
                "direct I/O buffer size overflow".into(),
            ))?;
        let mask = self.non_empty_mask.load(Ordering::Acquire);
        if mask != 0 {
            let start = current_pool_shard();
            let mut remaining = mask.rotate_right(start as u32);
            while remaining != 0 {
                let offset = remaining.trailing_zeros() as usize;
                remaining &= remaining - 1;
                let idx = (start + offset) & POOL_SHARD_MASK;
                let mut shard = self.shards[idx].lock();
                if let Some(pos) = shard.iter().position(|buf| buf.capacity() >= needed) {
                    let mut buf = shard.swap_remove(pos);
                    if shard.is_empty() {
                        self.non_empty_mask
                            .fetch_and(!(1u16 << idx), Ordering::Release);
                    }
                    let cap = buf.capacity();
                    self.cached_buffers.fetch_sub(1, Ordering::AcqRel);
                    self.cached_bytes.fetch_sub(cap, Ordering::AcqRel);
                    drop(shard);
                    buf.set_len(needed)?;
                    return Ok(buf);
                }
            }
        }
        AlignedBuf::new_leased(store, needed)
    }

    fn try_reserve_slot(&self, cap: usize) -> bool {
        let mut cur_bufs = self.cached_buffers.load(Ordering::Acquire);
        loop {
            if cur_bufs >= self.max_buffers {
                return false;
            }
            match self.cached_buffers.compare_exchange_weak(
                cur_bufs,
                cur_bufs + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur_bufs = actual,
            }
        }
        let mut cur_bytes = self.cached_bytes.load(Ordering::Acquire);
        loop {
            let Some(next_bytes) = cur_bytes.checked_add(cap) else {
                self.cached_buffers.fetch_sub(1, Ordering::AcqRel);
                return false;
            };
            if next_bytes > self.max_bytes {
                self.cached_buffers.fetch_sub(1, Ordering::AcqRel);
                return false;
            }
            match self.cached_bytes.compare_exchange_weak(
                cur_bytes,
                next_bytes,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur_bytes = actual,
            }
        }
    }

    pub(crate) fn checkin(&self, mut buf: AlignedBuf) {
        let cap = buf.capacity();
        if cap > self.max_bytes || self.max_buffers == 0 || !self.try_reserve_slot(cap) {
            return;
        }
        let idx = current_pool_shard();
        let mut shard = self.shards[idx].lock();
        let _ = buf.set_len(cap);
        shard.push(buf);
        self.non_empty_mask.fetch_or(1u16 << idx, Ordering::Release);
    }
}

#[inline]
pub(crate) fn is_aligned_ptr(ptr: *const u8) -> bool {
    (ptr as usize).is_multiple_of(DIRECT_ALIGN)
}

#[inline]
pub(crate) fn is_aligned_range(offset: u64, len: usize) -> bool {
    offset.is_multiple_of(DIRECT_ALIGN as u64) && len.is_multiple_of(DIRECT_ALIGN)
}
