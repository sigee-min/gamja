//! 4 KiB-aligned stack and heap buffers charged to `MemoryLease`, plus bounded freelist pooling.
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use super::DIRECT_ALIGN;
use crate::{Error, PAGE_BYTES, Result, Store, budget::MemoryLease};
use model::CachePadded;
use parking_lot::Mutex;
#[cfg(any(target_os = "linux", test))]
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

    #[cfg(test)]
    pub(crate) const fn from_array(bytes: [u8; PAGE_BYTES]) -> Self {
        Self(bytes)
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
    #[cfg(test)]
    staged_observer: Option<StagedAllocObserver>,
}

#[cfg(test)]
#[derive(Default)]
struct StagedAllocCounters {
    live_bytes: AtomicUsize,
    peak_bytes: AtomicUsize,
}

/// Test-only, queue/scope-local observer of live and peak heap bytes allocated via
/// [`AlignedBuf::new_staged`], tracked directly at the `alloc`/`Drop` lifetime boundary.
///
/// Each observer owns isolated counters and binds to the active thread via
/// [`StagedAllocObserver::enter`], so unrelated staged writes on other queues or threads
/// cannot affect its live or peak readings during parallel test execution.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct StagedAllocObserver {
    counters: std::sync::Arc<StagedAllocCounters>,
}

#[cfg(test)]
pub(crate) struct StagedAllocScopeGuard {
    previous: Option<StagedAllocObserver>,
}

#[cfg(test)]
impl Drop for StagedAllocScopeGuard {
    fn drop(&mut self) {
        ACTIVE_STAGED_OBSERVER.with(|cell| {
            *cell.borrow_mut() = self.previous.take();
        });
    }
}

#[cfg(test)]
thread_local! {
    static ACTIVE_STAGED_OBSERVER: std::cell::RefCell<Option<StagedAllocObserver>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
impl StagedAllocObserver {
    pub(crate) fn new() -> Self {
        Self {
            counters: std::sync::Arc::new(StagedAllocCounters::default()),
        }
    }

    pub(crate) fn enter(&self) -> StagedAllocScopeGuard {
        let previous = ACTIVE_STAGED_OBSERVER.with(|cell| cell.borrow_mut().replace(self.clone()));
        StagedAllocScopeGuard { previous }
    }

    fn current() -> Option<Self> {
        ACTIVE_STAGED_OBSERVER.with(|cell| cell.borrow().clone())
    }

    fn record_alloc(&self, bytes: usize) {
        let live = self.counters.live_bytes.fetch_add(bytes, Ordering::AcqRel) + bytes;
        self.counters.peak_bytes.fetch_max(live, Ordering::AcqRel);
    }

    fn record_dealloc(&self, bytes: usize) {
        let prev = self.counters.live_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(prev >= bytes, "staged byte counter underflow");
    }

    pub(crate) fn live_bytes(&self) -> usize {
        self.counters.live_bytes.load(Ordering::Acquire)
    }

    pub(crate) fn peak_bytes(&self) -> usize {
        self.counters.peak_bytes.load(Ordering::Acquire)
    }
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
#[cfg(any(target_os = "linux", test))]
pub(crate) struct StagingWriter<'a> {
    buf: &'a mut [MaybeUninit<u8>],
    written: usize,
}

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
struct RawAlignedAlloc {
    ptr: NonNull<u8>,
    layout: Layout,
    #[cfg(test)]
    staged_observer: Option<StagedAllocObserver>,
}

#[cfg(any(target_os = "linux", test))]
impl Drop for RawAlignedAlloc {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some(observer) = &self.staged_observer {
            observer.record_dealloc(self.layout.size());
        }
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
            #[cfg(test)]
            staged_observer: None,
        })
    }

    /// Allocates a 4 KiB-aligned buffer of `len` bytes without zero-filling bytes
    /// overwritten by `fill`, then zero-fills any unwritten tail `[written..len]` so
    /// the returned buffer is always initialized and never exposes stale bytes.
    #[cfg(any(target_os = "linux", test))]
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
        #[cfg(test)]
        let staged_observer = StagedAllocObserver::current();
        #[cfg(test)]
        if let Some(observer) = &staged_observer {
            observer.record_alloc(len);
        }
        #[cfg_attr(not(test), allow(unused_mut))]
        let mut guard = RawAlignedAlloc {
            ptr,
            layout,
            #[cfg(test)]
            staged_observer,
        };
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
        #[cfg(test)]
        let staged_observer = guard.staged_observer.take();
        std::mem::forget(guard);
        Ok(Self {
            ptr,
            len,
            capacity: len,
            layout,
            _lease: lease,
            #[cfg(test)]
            staged_observer,
        })
    }

    /// Overwrites `[0..written]` via `fill` and zero-fills `[written..self.len]` so reused
    /// buffers never expose stale bytes from previous writes.
    #[cfg(test)]
    pub(crate) fn overwrite_and_zero_tail(&mut self, fill: impl FnOnce(&mut StagingWriter<'_>)) {
        let len = self.len;
        // SAFETY: `self.ptr` points to `self.capacity >= len` uniquely borrowed bytes;
        // `MaybeUninit<u8>` has identical layout to `u8`.
        let uninit = unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr().cast::<MaybeUninit<u8>>(), len)
        };
        let mut writer = StagingWriter {
            buf: uninit,
            written: 0,
        };
        fill(&mut writer);
        let written = writer.written;
        if written < len {
            // SAFETY: `written < len <= self.capacity`.
            unsafe {
                std::ptr::write_bytes(self.ptr.as_ptr().add(written), 0, len - written);
            }
        }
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
        #[cfg(test)]
        if let Some(observer) = &self.staged_observer {
            observer.record_dealloc(self.layout.size());
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_buf_new_staged_full_overwrite_and_zero_tail_padding() -> Result<()> {
        let observer = StagedAllocObserver::new();
        let _scope = observer.enter();
        assert_eq!(observer.live_bytes(), 0);

        // 1. Full overwrite across multiple slices preserves alignment and exact bytes.
        let head = vec![0x5Au8; 1024];
        let tail = vec![0xC3u8; PAGE_BYTES - 1024];
        let full = AlignedBuf::new_staged(PAGE_BYTES, None, |writer| {
            writer.write_slice(&head);
            writer.write_slice(&tail);
            assert_eq!(writer.written(), PAGE_BYTES);
        })?;
        assert_eq!(observer.live_bytes(), PAGE_BYTES);
        assert!(is_aligned_ptr(full.as_slice().as_ptr()));
        assert_eq!(full.len(), PAGE_BYTES);
        assert_eq!(&full[..1024], head.as_slice());
        assert_eq!(&full[1024..], tail.as_slice());

        // 2. Partial write zero-fills only the unwritten tail [written..len].
        let prefix = vec![0x7Eu8; 1234];
        let mut partial = AlignedBuf::new_staged(2 * PAGE_BYTES, None, |writer| {
            writer.write_slice(&prefix);
            assert_eq!(writer.written(), prefix.len());
        })?;
        assert_eq!(observer.live_bytes(), 3 * PAGE_BYTES);
        assert_eq!(observer.peak_bytes(), 3 * PAGE_BYTES);
        assert!(is_aligned_ptr(partial.as_slice().as_ptr()));
        assert_eq!(&partial[..prefix.len()], prefix.as_slice());
        assert!(
            partial[prefix.len()..].iter().all(|&b| b == 0),
            "unwritten tail bytes must be zeroed"
        );

        // 3. Reused buffer overwrite clears any prior stale bytes in the unwritten tail.
        partial.as_mut_slice().fill(0xAA);
        let shorter = vec![0x33u8; 512];
        partial.overwrite_and_zero_tail(|writer| {
            writer.write_slice(&shorter);
        });
        assert_eq!(&partial[..shorter.len()], shorter.as_slice());
        assert!(
            partial[shorter.len()..].iter().all(|&b| b == 0),
            "reused buffer tail must not retain stale bytes"
        );

        // 4. Rejects zero and unaligned lengths without leaking tracked bytes.
        assert!(AlignedBuf::new_staged(0, None, |_| {}).is_err());
        assert!(AlignedBuf::new_staged(PAGE_BYTES + 1, None, |_| {}).is_err());

        drop(full);
        assert_eq!(observer.live_bytes(), 2 * PAGE_BYTES);
        drop(partial);
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), 3 * PAGE_BYTES);
        Ok(())
    }
}
