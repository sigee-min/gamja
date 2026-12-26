//! Canonical RAII rollback guards for 2-phase `SlabPort` -> `Store::commit_kv_ops` writes.
//!
//! Any [`ExtentPtr`] allocated or pinned through [`ScopedSlabWrite`] (borrowed `&dyn SlabPort`)
//! or [`StagedExtents`] (owned `Arc<dyn SlabPort>`) is automatically released via
//! [`SlabPort::release_batch`] on [`Drop`] until ownership transfers to another guard or the
//! durable submission.

use super::{ExtentPtr, SlabPort};
use model::{Result, cdc::Sketch};
use std::{io::Read, sync::Arc};

/// Staged external resources that travel with the submission which will name them.
///
/// Until the commit border the guard owns them and a drop releases them. The border calls
/// [`CommitGuard::hand_over`] before the first operation that can make any part durable, or
/// that passes it to an executor which outlives the caller. The guard is empty from then on,
/// so nothing can release: not an error, a cancellation, an unwind or a drop.
pub trait CommitGuard: Send {
    fn hand_over(&mut self);
}

/// The guards one submission owns.
#[derive(Default)]
pub struct CommitGuards(Vec<Box<dyn CommitGuard>>);

impl CommitGuards {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    pub fn push(&mut self, guard: Box<dyn CommitGuard>) {
        self.0.push(guard);
    }

    /// Takes over everything that `other` owns.
    pub fn append(&mut self, other: &mut Self) {
        self.0.append(&mut other.0);
    }
}

impl CommitGuard for CommitGuards {
    fn hand_over(&mut self) {
        for guard in &mut self.0 {
            guard.hand_over();
        }
        self.0.clear();
    }
}

impl CommitGuard for StagedExtents {
    fn hand_over(&mut self) {
        let _ = self.disarm_after_kv_commit();
    }
}

/// Borrowed RAII rollback guard for 2-phase `SlabPort` -> `Store::commit_kv_ops` writes.
///
/// Eliminates error-path extent leaks by construction: dropping an armed guard automatically
/// calls `slab.release_batch(&extents)`. Transfer ownership to the submission before publication.
#[must_use = "transfer ownership or staged extents will be released on drop"]
pub struct ScopedSlabWrite<'a> {
    slab: &'a dyn SlabPort,
    extents: Vec<ExtentPtr>,
    disarmed: bool,
}

impl<'a> ScopedSlabWrite<'a> {
    /// Open an empty armed rollback guard over `slab`.
    pub fn new(slab: &'a dyn SlabPort) -> Self {
        Self {
            slab,
            extents: Vec::new(),
            disarmed: false,
        }
    }

    /// Open an armed rollback guard pre-sized for `capacity` extents.
    pub fn with_capacity(slab: &'a dyn SlabPort, capacity: usize) -> Self {
        Self {
            slab,
            extents: Vec::with_capacity(capacity),
            disarmed: false,
        }
    }

    /// Put a single raw chunk into `slab` and return `(ptr, guard)` armed for rollback.
    pub fn put_staged(slab: &'a dyn SlabPort, raw: &[u8]) -> Result<(ExtentPtr, Self)> {
        let mut guard = Self::with_capacity(slab, 1);
        let ptr = guard.put(raw)?;
        Ok((ptr, guard))
    }

    /// Store one raw chunk in `slab` and track its [`ExtentPtr`] for automatic rollback.
    pub fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.slab.put(raw)?;
        self.extents.push(ptr);
        Ok(ptr)
    }

    /// Store a batch of `(raw_chunk, Sketch)` slices and track all returned pointers.
    pub fn put_batch(&mut self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.slab.put_batch(chunks)?;
        self.extents.extend_from_slice(&ptrs);
        Ok(ptrs)
    }

    /// Stream-chunk `input` into `slab` and track all returned pointers.
    pub fn put_stream(&mut self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.slab.put_stream(input)?;
        self.extents.extend_from_slice(&ptrs);
        Ok(ptrs)
    }

    /// Store aligned frames in `slab` and track all returned pointers.
    pub fn put_aligned(&mut self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.slab.put_aligned(raw, frame_bytes)?;
        self.extents.extend_from_slice(&ptrs);
        Ok(ptrs)
    }

    /// Pin an existing live CAS extent and track the acquired reference for rollback.
    pub fn pin(&mut self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.slab.pin(ptr)?;
        self.extents.push(pinned);
        Ok(pinned)
    }

    /// Pin a batch of existing live CAS extents and track all acquired references.
    pub fn pin_batch(&mut self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        let pinned = self.slab.pin_batch(ptrs)?;
        self.extents.extend_from_slice(&pinned);
        Ok(pinned)
    }

    /// Adopt an already-acquired [`ExtentPtr`] into this rollback guard.
    pub fn track(&mut self, ptr: ExtentPtr) {
        self.extents.push(ptr);
    }

    /// Adopt multiple already-acquired [`ExtentPtr`]s into this rollback guard.
    pub fn track_batch(&mut self, ptrs: &[ExtentPtr]) {
        self.extents.extend_from_slice(ptrs);
    }

    /// Inspect currently staged pointers.
    pub fn extents(&self) -> &[ExtentPtr] {
        &self.extents
    }

    /// Number of currently staged extents.
    pub fn len(&self) -> usize {
        self.extents.len()
    }

    /// Returns `true` if no extents have been staged.
    pub fn is_empty(&self) -> bool {
        self.extents.is_empty()
    }

    /// Transfer the references to the next owner without releasing them.
    pub fn disarm_after_kv_commit(mut self) -> Vec<ExtentPtr> {
        self.disarmed = true;
        std::mem::take(&mut self.extents)
    }

    /// Explicitly release all staged extents immediately and disarm.
    pub fn rollback_now(mut self) {
        self.release_if_armed();
        self.disarmed = true;
    }

    fn release_if_armed(&mut self) {
        if !self.disarmed && !self.extents.is_empty() {
            let _ = self.slab.release_batch(&self.extents);
            self.extents.clear();
        }
    }
}

impl Drop for ScopedSlabWrite<'_> {
    fn drop(&mut self) {
        self.release_if_armed();
    }
}

/// Owned (`Arc<dyn SlabPort>`) RAII rollback guard for long-lived staged transactions
/// (`TableWriteTx`, `rdb::mvcc::TxState`, `CellDurableStore`, `NativeBlob`).
///
/// Supports savepoint truncation (`truncate_and_release`) and automatically releases all
/// staged extents via `SlabPort::release_batch` if dropped before [`StagedExtents::disarm_after_kv_commit`].
pub struct StagedExtents {
    slab: Arc<dyn SlabPort>,
    extents: Vec<ExtentPtr>,
    disarmed: bool,
}

impl StagedExtents {
    /// Create an empty armed guard backed by `slab`.
    pub fn new(slab: Arc<dyn SlabPort>) -> Self {
        Self::with_capacity(slab, 0)
    }

    /// Create an armed guard pre-sized for `capacity` extents.
    pub fn with_capacity(slab: Arc<dyn SlabPort>, capacity: usize) -> Self {
        Self {
            slab,
            extents: Vec::with_capacity(capacity),
            disarmed: false,
        }
    }

    /// Create an armed guard adopting already-staged `extents`.
    pub fn from_extents(slab: Arc<dyn SlabPort>, extents: Vec<ExtentPtr>) -> Self {
        Self {
            slab,
            extents,
            disarmed: false,
        }
    }

    /// Borrow the underlying [`SlabPort`].
    pub fn slab(&self) -> &Arc<dyn SlabPort> {
        &self.slab
    }

    /// Store one raw chunk in `slab` and track its [`ExtentPtr`] for rollback.
    pub fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.slab.put(raw)?;
        self.disarmed = false;
        self.extents.push(ptr);
        Ok(ptr)
    }

    /// Store a batch of `(raw_chunk, Sketch)` slices and track all returned pointers.
    pub fn put_batch(&mut self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.slab.put_batch(chunks)?;
        self.disarmed = false;
        self.extents.extend_from_slice(&ptrs);
        Ok(ptrs)
    }

    /// Pin an existing live CAS extent and track the acquired reference for rollback.
    pub fn pin(&mut self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.slab.pin(ptr)?;
        self.disarmed = false;
        self.extents.push(pinned);
        Ok(pinned)
    }

    /// Pin a batch of existing live CAS extents and track all acquired references.
    pub fn pin_batch(&mut self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        let pinned = self.slab.pin_batch(ptrs)?;
        self.disarmed = false;
        self.extents.extend_from_slice(&pinned);
        Ok(pinned)
    }

    /// Track an already-acquired [`ExtentPtr`].
    pub fn track(&mut self, ptr: ExtentPtr) {
        self.disarmed = false;
        self.extents.push(ptr);
    }

    /// Track multiple already-acquired [`ExtentPtr`]s.
    pub fn track_batch(&mut self, ptrs: &[ExtentPtr]) {
        if !ptrs.is_empty() {
            self.disarmed = false;
            self.extents.extend_from_slice(ptrs);
        }
    }

    /// Inspect currently staged pointers.
    pub fn extents(&self) -> &[ExtentPtr] {
        &self.extents
    }

    /// Number of currently staged pointers.
    pub fn len(&self) -> usize {
        self.extents.len()
    }

    /// Returns `true` when no pointers are staged.
    pub fn is_empty(&self) -> bool {
        self.extents.is_empty()
    }

    /// Savepoint rollback helper: truncate staged extents back to `keep_len` and immediately
    /// release the discarded tail via `SlabPort::release_batch`.
    pub fn truncate_and_release(&mut self, keep_len: usize) {
        if self.extents.len() > keep_len {
            let excess = self.extents.split_off(keep_len);
            if !excess.is_empty() {
                let _ = self.slab.release_batch(&excess);
            }
        }
    }

    /// Transfer the references to the submission at handover or to the next owner.
    pub fn disarm_after_kv_commit(&mut self) -> Vec<ExtentPtr> {
        self.disarmed = true;
        std::mem::take(&mut self.extents)
    }

    /// Explicitly release all staged extents immediately and clear the guard.
    pub fn rollback_now(&mut self) {
        if !self.extents.is_empty() {
            let _ = self.slab.release_batch(&self.extents);
            self.extents.clear();
        }
        self.disarmed = true;
    }
}

impl Drop for StagedExtents {
    fn drop(&mut self) {
        if !self.disarmed && !self.extents.is_empty() {
            let _ = self.slab.release_batch(&self.extents);
            self.extents.clear();
        }
    }
}
