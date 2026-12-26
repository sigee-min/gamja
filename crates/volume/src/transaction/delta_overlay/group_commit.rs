//! Epoch-coalescing group commit pipeline for `OverlayWal`.

#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar + fail-closed poison fence for group commit.
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, PoisonError,
    atomic::{AtomicUsize, Ordering},
};

use std::time::Instant;

use super::{KvCommitFailure, KvOp, state::OverlayLease};
use crate::{
    CommitGuard, CommitGuards, Error, Limits, Result,
    budget::{Budget, ReplacementLease, exhausted},
    transaction::{Inner, Store, fenced, lock_error},
};

type OpSlice = (u32, u32, bool);

/// Contiguous byte-arena batch holding all coalesced `KvOp` payloads in a single
/// `Vec<u8>` buffer alongside compact `(key_len, val_len, is_put)` slice descriptors (`SF-61`).
#[derive(Default)]
pub(super) struct ArenaBatch {
    arena: Vec<u8>,
    slices: Vec<OpSlice>,
    pub(super) pending_batches: usize,
    pub(super) has_control: bool,
    // Declared after the buffers so their charge outlives their allocations.
    lease: Option<OverlayLease>,
}

impl ArenaBatch {
    pub(super) fn is_empty(&self) -> bool {
        self.slices.is_empty()
    }

    pub(super) fn op_count(&self) -> usize {
        self.slices.len()
    }

    /// Append ops already validated at the Store entry point.
    pub(super) fn push_ops(&mut self, budget: &Budget, ops: &[KvOp<'_>]) -> Result<()> {
        let payload_bytes = ops
            .iter()
            .try_fold(0usize, |bytes, op| {
                bytes
                    .checked_add(op.key().len())?
                    .checked_add(op.value().map_or(0, <[u8]>::len))
            })
            .ok_or_else(exhausted)?;
        self.reserve(budget, payload_bytes, ops.len())?;
        for &op in ops {
            let key = op.key();
            let key_len = key.len() as u32;
            self.arena.extend_from_slice(key);
            match op.value() {
                Some(value) => {
                    self.arena.extend_from_slice(value);
                    self.slices.push((key_len, value.len() as u32, true));
                }
                None => self.slices.push((key_len, 0, false)),
            }
        }
        self.pending_batches += 1;
        Ok(())
    }

    fn reserve(&mut self, budget: &Budget, payload_bytes: usize, op_count: usize) -> Result<()> {
        let arena_capacity = growth_capacity(&self.arena, payload_bytes)?;
        let slice_capacity = growth_capacity(&self.slices, op_count)?;
        let slice_size = size_of::<OpSlice>();
        let new_bytes = slice_capacity
            .checked_mul(slice_size)
            .and_then(|bytes| bytes.checked_add(arena_capacity))
            .ok_or_else(exhausted)?;
        if new_bytes == 0 {
            return Ok(());
        }

        let released = (if arena_capacity != 0 {
            self.arena.capacity()
        } else {
            0
        }) + if slice_capacity != 0 {
            self.slices.capacity() * slice_size
        } else {
            0
        };
        let lease = match &mut self.lease {
            Some(lease) => lease,
            slot @ None => slot.insert(OverlayLease::empty(budget)?),
        };
        lease.replace_allocations(new_bytes, released, || {
            // Allocate both replacements before modifying either old buffer.
            let mut arena = allocate(arena_capacity)?;
            let mut slices = allocate(slice_capacity)?;
            if arena_capacity != 0 {
                arena.extend_from_slice(&self.arena);
                self.arena = arena;
            }
            if slice_capacity != 0 {
                slices.extend_from_slice(&self.slices);
                self.slices = slices;
            }
            Ok(())
        })
    }

    pub(super) fn iter_ops(&self) -> impl Iterator<Item = KvOp<'_>> + '_ {
        let mut pos = 0usize;
        self.slices.iter().map(move |&(klen, vlen, is_put)| {
            let k_end = pos + klen as usize;
            let key = &self.arena[pos..k_end];
            if is_put {
                let v_end = k_end + vlen as usize;
                let val = &self.arena[k_end..v_end];
                pos = v_end;
                KvOp::Put(key, val)
            } else {
                pos = k_end;
                KvOp::Delete(key)
            }
        })
    }
}

fn growth_capacity<T>(buffer: &Vec<T>, additional: usize) -> Result<usize> {
    let required = buffer.len().checked_add(additional).ok_or_else(exhausted)?;
    if required <= buffer.capacity() {
        return Ok(0);
    }
    Ok(required.max(buffer.capacity().checked_mul(2).ok_or_else(exhausted)?))
}

fn allocate<T>(capacity: usize) -> Result<Vec<T>> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(capacity)
        .map_err(|_| exhausted())?;
    Ok(buffer)
}

struct EpochSignal {
    outcome: parking_lot::Mutex<Option<std::result::Result<u64, KvCommitFailure>>>,
}

impl EpochSignal {
    fn new() -> Self {
        Self {
            outcome: parking_lot::Mutex::new(None),
        }
    }

    fn set_result(&self, res: &std::result::Result<u64, KvCommitFailure>) {
        let encoded = match res {
            Ok(generation) => Ok(*generation),
            // Waiters observe exactly what the leader observed: both the error and
            // whether this epoch may have reached the WAL durability boundary.
            Err(failure) => Err(failure.duplicate()),
        };
        let mut guard = self.outcome.lock();
        *guard = Some(encoded);
    }

    fn try_get(&self) -> Option<std::result::Result<u64, KvCommitFailure>> {
        let guard = self.outcome.lock();
        guard.as_ref().map(|r| match r {
            Ok(generation) => Ok(*generation),
            Err(failure) => Err(failure.duplicate()),
        })
    }
}

struct GroupQueue {
    leader_active: bool,
    pending: ArenaBatch,
    pending_added_bytes: usize,
    pending_wal_bytes: usize,
    pending_signal: Arc<EpochSignal>,
    /// The earliest deadline among the pending writers.
    pending_deadline: Option<Instant>,
}

/// Group commit queue that coalesces concurrent `KvOp` writers into
/// a single contiguous `OverlayWal` frame and single durable `sync_data` per epoch.
pub(super) struct GroupCommitter {
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar + fail-closed poison fence.
    queue: Mutex<GroupQueue>,
    leader_cv: Condvar,
    space_cv: Condvar,
    max_group_bytes: usize,
    max_group_ops: AtomicUsize,
}

impl GroupCommitter {
    pub(super) fn new(limits: &Limits) -> Self {
        let max_group_bytes = (limits.memory_bytes / 16).clamp(16 * 1024, 4 * 1024 * 1024);
        let max_group_ops = limits.max_write_operations.max(64);
        Self {
            #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar + fail-closed poison fence.
            queue: Mutex::new(GroupQueue {
                leader_active: false,
                pending: ArenaBatch::default(),
                pending_added_bytes: 0,
                pending_wal_bytes: 0,
                pending_signal: Arc::new(EpochSignal::new()),
                pending_deadline: None,
            }),
            leader_cv: Condvar::new(),
            space_cv: Condvar::new(),
            max_group_bytes,
            max_group_ops: AtomicUsize::new(max_group_ops),
        }
    }

    pub(super) fn set_max_group_ops(&self, max_ops: usize) {
        self.max_group_ops.store(max_ops.max(1), Ordering::Relaxed);
    }

    pub(super) fn max_group_ops(&self) -> usize {
        self.max_group_ops.load(Ordering::Relaxed)
    }

    fn lock_queue(&self, inner: &Inner) -> Result<MutexGuard<'_, GroupQueue>> {
        self.queue.lock().map_err(|_| {
            inner.fenced.store(true, Ordering::Release);
            lock_error()
        })
    }

    pub(super) fn submit(
        &self,
        store: &Store,
        ops: &[KvOp<'_>],
        held: &mut CommitGuards,
        added_bytes: usize,
        wal_bytes: usize,
        deadline: Instant,
    ) -> std::result::Result<u64, KvCommitFailure> {
        // Coalesced epochs stay within the formatted lane so each fits an empty ring.
        let wal_body_limit = store.overlay_wal_body_limit();
        if wal_bytes > wal_body_limit {
            return Err(KvCommitFailure::RejectedBeforeDurability(
                Error::InvalidArgument(
                    "delta overlay WAL batch exceeds formatted lane capacity".into(),
                ),
            ));
        }
        let mut queue = self
            .lock_queue(&store.inner)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        if !queue.leader_active && queue.pending.is_empty() {
            queue.leader_active = true;
            drop(queue);
            let mut guard = LeaderGuard {
                committer: self,
                inner: &store.inner,
                signal: None,
            };
            let res = store.commit_overlay_epoch(ops, held, added_bytes, deadline);
            guard.finish(&res);
            return res;
        }
        let max_ops = self.max_group_ops.load(Ordering::Relaxed);
        while !queue.pending.is_empty()
            && (queue.pending_wal_bytes.saturating_add(wal_bytes) > wal_body_limit
                || queue.pending_added_bytes.saturating_add(added_bytes) > self.max_group_bytes
                || queue.pending.op_count().saturating_add(ops.len()) > max_ops)
        {
            if store.is_fenced() {
                return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
            }
            queue = self.space_cv.wait(queue).map_err(|_| {
                store.inner.fenced.store(true, Ordering::Release);
                KvCommitFailure::RejectedBeforeDurability(lock_error())
            })?;
        }
        if store.is_fenced() {
            return Err(KvCommitFailure::RejectedBeforeDurability(fenced()));
        }

        let signal = Arc::clone(&queue.pending_signal);
        // Budget reclamation only takes cache locks. All WAL/overlay state locks
        // are acquired after releasing the group queue.
        queue
            .pending
            .push_ops(&store.inner.budget, ops)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        // Commit border: another caller's thread may write these operations from here.
        held.hand_over();
        queue.pending.has_control |= model::io::current() == model::io::Class::Control;
        queue.pending_added_bytes = queue.pending_added_bytes.saturating_add(added_bytes);
        queue.pending_wal_bytes = queue.pending_wal_bytes.saturating_add(wal_bytes);
        let earliest = queue
            .pending_deadline
            .map_or(deadline, |at| at.min(deadline));
        queue.pending_deadline = Some(earliest);

        loop {
            if let Some(done) = signal.try_get() {
                return done;
            }
            if !queue.leader_active {
                queue.leader_active = true;
                let batch = std::mem::take(&mut queue.pending);
                let total_added_bytes = std::mem::take(&mut queue.pending_added_bytes);
                let total_wal_bytes = std::mem::take(&mut queue.pending_wal_bytes);
                // This writer's batch is among the pending ones.
                let earliest = queue.pending_deadline.take().unwrap_or(deadline);
                let epoch_signal =
                    std::mem::replace(&mut queue.pending_signal, Arc::new(EpochSignal::new()));
                self.space_cv.notify_all();
                drop(queue);

                let mut guard = LeaderGuard {
                    committer: self,
                    inner: &store.inner,
                    signal: Some(epoch_signal),
                };
                let is_control = batch.has_control;
                let commit = || {
                    store.commit_arena_overlay_epoch(
                        batch,
                        total_added_bytes,
                        total_wal_bytes,
                        earliest,
                    )
                };
                let res = if is_control {
                    model::io::with_class(model::io::Class::Control, commit)
                } else {
                    commit()
                };
                guard.finish(&res);
                return res;
            }
            queue = self.leader_cv.wait(queue).map_err(|_| {
                store.inner.fenced.store(true, Ordering::Release);
                KvCommitFailure::MayBeDurable(lock_error())
            })?;
        }
    }
}

struct LeaderGuard<'a> {
    committer: &'a GroupCommitter,
    inner: &'a Inner,
    signal: Option<Arc<EpochSignal>>,
}

impl LeaderGuard<'_> {
    fn finish(&mut self, res: &std::result::Result<u64, KvCommitFailure>) {
        if let Some(sig) = self.signal.take() {
            sig.set_result(res);
        }
        let mut queue = match self.committer.queue.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.inner.fenced.store(true, Ordering::Release);
                poisoned.into_inner()
            }
        };
        queue.leader_active = false;
        self.committer.leader_cv.notify_all();
        self.committer.space_cv.notify_all();
    }
}

impl Drop for LeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(sig) = self.signal.take() {
            self.inner.fenced.store(true, Ordering::Release);
            sig.set_result(&Err(KvCommitFailure::MayBeDurable(fenced())));
            let mut queue = self
                .committer
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queue.leader_active = false;
            self.committer.leader_cv.notify_all();
            self.committer.space_cv.notify_all();
        } else if std::thread::panicking() {
            self.inner.fenced.store(true, Ordering::Release);
            let mut queue = self
                .committer
                .queue
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            queue.leader_active = false;
            self.committer.leader_cv.notify_all();
            self.committer.space_cv.notify_all();
        }
    }
}
