//! Wait-free RCU snapshot admission, `EpochSlot` pinning, and online commit publication.

use std::{
    sync::{Arc, atomic::Ordering},
    time::Instant,
};

use super::{Snapshot, Value, pin_expired};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Budget, Class, Lease, VIEW_BYTES},
    device::{Group, SnapshotReader},
    page::{PageRead, VerifiedPage},
    transaction::{
        Inner, Permit, PublishedView, Store, current_view_shard,
        delta_overlay::OverlaySnapshot,
        fenced, lock_error,
        pins::{PinHandle, SLOT_PENDING, SnapshotPinRef},
    },
    tree::{Mutation, Tree, filter::PrefixFilter},
};

type AdmittedView = (
    SnapshotReader,
    Arc<PrefixFilter>,
    Arc<OverlaySnapshot>,
    Permit,
    SnapshotPinRef,
);

enum EpochAdmitOutcome {
    Admitted(
        SnapshotReader,
        Arc<PrefixFilter>,
        Arc<OverlaySnapshot>,
        PinHandle,
    ),
    Unchanged,
    OverflowFallback,
}

impl Store {
    /// Approval delivery must progress even when all client read views are pinned.
    /// Admit a WAL session for drain safety and hold the Group across the point
    /// read so publication and reclamation cannot move the root under us.
    /// Callers must serialize the projection with other edits to this key.
    /// The visitor may run under the Group lock, so decode only and perform
    /// any side effects after this method returns.
    pub fn read_projection_value<R>(
        &self,
        key: &[u8],
        visit: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        let _session =
            self.begin_overlay_write_wait(crate::transaction::DEFAULT_KV_COMMIT_TIMEOUT)?;
        // Overlay values are immutable. A miss can safely consult the tree
        // because a flush publishes its root before clearing the overlay.
        if let Some(value) = self.inner.delta_overlay.load().get(key) {
            return value.map(visit).transpose();
        }
        let _group = self.inner.lock_group()?;
        let reader = self.inner.published_reader()?;
        let _working = self.inner.reserve(
            crate::tree::POINT_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        let cached = CachedReader {
            reader: &reader,
            cache: &self.inner.cache,
            budget: &self.inner.budget,
        };
        super::get_value_with(&Tree::new(reader.root()), &cached, &self.inner, key, visit)
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let (reader, filter, overlay, permit, pin) = self
            .admit_published_view(None)?
            .ok_or_else(|| Error::Corruption("missing unconditional snapshot view".into()))?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        Ok(self.snapshot_from_reader(permit, memory, reader, filter, overlay, pin))
    }

    /// Return no new value when the caller cached this key at the exact published generation.
    /// Both paths require ordinary read admission. A miss reads from the captured root.
    pub fn get_if_gen_changed(
        &self,
        key: &[u8],
        generation: u64,
    ) -> Result<Option<(u64, Option<Value>)>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let Some((reader, filter, overlay, permit, pin)) =
            self.admit_published_view(Some(generation))?
        else {
            return Ok(None);
        };
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let view = self.snapshot_from_reader(permit, memory, reader, filter, overlay, pin);
        Ok(Some((view.generation(), view.get(key)?)))
    }

    /// Atomically load the published `(PublishedView, Arc<OverlaySnapshot>)` pair via wait-free
    /// `ArcSwap` loads and record the pinned generation in the caller's wait-free `EpochSlot`
    /// (falling back to the overflow `ReadViewShard` map only for `>256` views or same-thread
    /// nested views). Because publishers commit `published.store(new)` strictly before clearing
    /// `delta_overlay`, any consistent `(overlay1, published, overlay2)` observation with
    /// `Arc::ptr_eq(&overlay1, &overlay2)` and post-`SeqCst`-store `published` re-check is
    /// linearizable and never misses flushed entries or admitted readers.
    fn admit_published_view(
        &self,
        skip_if_generation: Option<u64>,
    ) -> Result<Option<AdmittedView>> {
        self.admit_published_view_with_hooks(
            skip_if_generation,
            |_, _, _| {},
            |_, _| {},
            |_, _, _| {},
        )
    }

    fn admit_published_view_with_hooks(
        &self,
        skip_if_generation: Option<u64>,
        on_after_stage: impl FnMut(u16, usize, u64),
        on_before_retry: impl FnMut(u16, usize),
        on_before_finalize: impl FnMut(u16, usize, u64),
    ) -> Result<Option<AdmittedView>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if self.inner.admission.is_poisoned() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(lock_error());
        }
        let mut guard = self.inner.reads.views.acquire_view_guard(
            &self.inner,
            self.limits().max_read_views,
            false,
        )?;
        if guard.has_epoch_slot() {
            match self.admit_via_epoch_slot(
                &mut guard,
                skip_if_generation,
                on_after_stage,
                on_before_retry,
                on_before_finalize,
            )? {
                EpochAdmitOutcome::Admitted(reader, filter, overlay, pin_handle) => {
                    return Ok(Some(
                        self.finish_admitted_view(reader, filter, overlay, pin_handle),
                    ));
                }
                EpochAdmitOutcome::Unchanged => return Ok(None),
                EpochAdmitOutcome::OverflowFallback => {
                    guard.release_epoch_slot_for_overflow();
                }
            }
        }
        self.admit_via_overflow_shard(&mut guard, skip_if_generation)
    }

    #[cfg(test)]
    pub(in crate::transaction) fn snapshot_with_admit_hooks(
        &self,
        on_after_stage: impl FnMut(u16, usize, u64),
        on_before_retry: impl FnMut(u16, usize),
        on_before_finalize: impl FnMut(u16, usize, u64),
    ) -> Result<Snapshot> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let (reader, filter, overlay, permit, pin) = self
            .admit_published_view_with_hooks(
                None,
                on_after_stage,
                on_before_retry,
                on_before_finalize,
            )?
            .ok_or_else(|| Error::Corruption("missing unconditional snapshot view".into()))?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        Ok(self.snapshot_from_reader(permit, memory, reader, filter, overlay, pin))
    }

    #[cfg(test)]
    pub(in crate::transaction) fn get_if_gen_changed_with_admit_hooks(
        &self,
        key: &[u8],
        generation: u64,
        on_after_stage: impl FnMut(u16, usize, u64),
        on_before_retry: impl FnMut(u16, usize),
        on_before_finalize: impl FnMut(u16, usize, u64),
    ) -> Result<Option<(u64, Option<Value>)>> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let Some((reader, filter, overlay, permit, pin)) = self.admit_published_view_with_hooks(
            Some(generation),
            on_after_stage,
            on_before_retry,
            on_before_finalize,
        )?
        else {
            return Ok(None);
        };
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let view = self.snapshot_from_reader(permit, memory, reader, filter, overlay, pin);
        Ok(Some((view.generation(), view.get(key)?)))
    }

    fn admit_via_epoch_slot(
        &self,
        guard: &mut crate::transaction::ViewSlotGuard<'_>,
        skip_if_generation: Option<u64>,
        mut on_after_stage: impl FnMut(u16, usize, u64),
        mut on_before_retry: impl FnMut(u16, usize),
        mut on_before_finalize: impl FnMut(u16, usize, u64),
    ) -> Result<EpochAdmitOutcome> {
        #[cfg(test)]
        let slot_idx = guard.epoch_slot_index().unwrap_or(0);
        #[cfg(not(test))]
        let slot_idx = 0u16;
        let mut attempt = 0usize;
        loop {
            if guard.is_epoch_slot_expired() {
                return Err(pin_expired());
            }
            let overlay_before = self.inner.delta_overlay.load();
            let published = self.inner.reads.published.load();
            let view = published
                .as_ref()
                .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
            let overlay_after = self.inner.delta_overlay.load();
            let overlay_changed = !Arc::ptr_eq(&overlay_before, &overlay_after);
            drop(overlay_after);
            if overlay_changed {
                continue;
            }
            let generation = view.reader.generation();
            if overlay_before.is_empty() && skip_if_generation == Some(generation) {
                return Ok(EpochAdmitOutcome::Unchanged);
            }
            if generation >= SLOT_PENDING {
                return Ok(EpochAdmitOutcome::OverflowFallback);
            }
            // Linearization point: stage reader generation (`SeqCst`) while holding exclusive
            // admission ownership, issue a `SeqCst` fence, then re-check `published` so
            // `min_active_reader_gen` cannot miss this reader.
            guard.stage_epoch_generation(generation)?;
            on_after_stage(slot_idx, attempt, generation);
            std::sync::atomic::fence(Ordering::SeqCst);
            let published_after = self.inner.reads.published.load();
            if published_after
                .as_ref()
                .is_some_and(|recheck| Arc::ptr_eq(view, recheck))
            {
                on_before_finalize(slot_idx, attempt, generation);
                let pin_handle = guard.finalize_epoch_slot()?;
                return Ok(EpochAdmitOutcome::Admitted(
                    view.reader.clone(),
                    view.filter.clone(),
                    Arc::clone(&overlay_before),
                    pin_handle,
                ));
            }
            on_before_retry(slot_idx, attempt);
            attempt += 1;
        }
    }

    fn admit_via_overflow_shard(
        &self,
        guard: &mut crate::transaction::ViewSlotGuard<'_>,
        skip_if_generation: Option<u64>,
    ) -> Result<Option<AdmittedView>> {
        let shard_idx = current_view_shard();
        let mut shard = self.inner.reads.views.lock_shard(shard_idx);
        let (reader, filter, overlay) = loop {
            let overlay_before = self.inner.delta_overlay.load();
            let published = self.inner.reads.published.load();
            let view = published
                .as_ref()
                .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
            let overlay_after = self.inner.delta_overlay.load();
            let overlay_matches = Arc::ptr_eq(&overlay_before, &overlay_after);
            drop(overlay_after);
            if overlay_matches {
                if overlay_before.is_empty() && skip_if_generation == Some(view.reader.generation())
                {
                    return Ok(None);
                }
                break (
                    view.reader.clone(),
                    view.filter.clone(),
                    Arc::clone(&overlay_before),
                );
            }
        };
        let overflow_pin = shard.insert(shard_idx, reader.generation(), Instant::now());
        guard.disarm();
        drop(shard);
        Ok(Some(self.finish_admitted_view(
            reader,
            filter,
            overlay,
            PinHandle::Overflow(overflow_pin),
        )))
    }

    fn finish_admitted_view(
        &self,
        reader: SnapshotReader,
        filter: Arc<PrefixFilter>,
        overlay: Arc<OverlaySnapshot>,
        pin_handle: PinHandle,
    ) -> AdmittedView {
        let pin = SnapshotPinRef::new(pin_handle.clone(), self.inner.reads.views.clone());
        (
            reader,
            filter,
            overlay,
            Permit::new_view(self.inner.clone(), pin_handle),
            pin,
        )
    }

    fn snapshot_from_reader(
        &self,
        permit: Permit,
        memory: Lease,
        reader: SnapshotReader,
        filter: Arc<PrefixFilter>,
        overlay: Arc<OverlaySnapshot>,
        pin: SnapshotPinRef,
    ) -> Snapshot {
        let tree = Tree::new(reader.root());
        Snapshot {
            reader,
            tree,
            filter,
            overlay,
            inner: self.inner.clone(),
            pin,
            _view_memory: memory,
            _permit: permit,
        }
    }
}

struct CachedReader<'a> {
    reader: &'a SnapshotReader,
    cache: &'a crate::transaction::cache::Cache,
    budget: &'a Budget,
}

impl PageRead for CachedReader<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        self.cache.read(self.reader, self.budget, address)
    }

    fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
        self.cache.read_verified(self.reader, self.budget, address)
    }
}

impl Inner {
    pub(in crate::transaction) fn published_reader(&self) -> Result<SnapshotReader> {
        if self.fenced.load(Ordering::Acquire) {
            return Err(fenced());
        }
        let view = self.reads.published.load();
        let published = view
            .as_ref()
            .ok_or_else(|| Error::ResourceExhausted("raw store is draining".into()))?;
        Ok(published.reader.clone())
    }

    pub(in crate::transaction) fn refresh_reserve_exhausted(&self, group: &Group) {
        if let Ok(exhausted) = group.is_kv_reserve_exhausted() {
            self.reserve_exhausted.store(exhausted, Ordering::Release);
        }
    }

    // The caller holds the writer mutex. Construct the reader before publishing wait-free via RCU.
    pub(in crate::transaction) fn finish_online_commit<T>(
        &self,
        group: &Group,
        commit: Result<T>,
        mutations: Option<(Tree, &[Mutation<'_>])>,
    ) -> Result<T> {
        let result = commit.and_then(|value| {
            let publish = || {
                let reader = group.snapshot_reader()?;
                let filter = if let Some((tree, ops)) = mutations {
                    let mut next_filter = (**self.reads.filter_state.lock()).clone();
                    let cached = CachedReader {
                        reader: &reader,
                        cache: &self.cache,
                        budget: &self.budget,
                    };
                    next_filter.apply_mutations(&cached, &tree, ops)?;
                    let filter = Arc::new(next_filter);
                    *self.reads.filter_state.lock() = filter.clone();
                    filter
                } else {
                    self.reads.filter_state.lock().clone()
                };
                self.reads
                    .published
                    .store(Some(Arc::new(PublishedView { reader, filter })));
                self.refresh_reserve_exhausted(group);
                Ok::<_, Error>(value)
            };
            publish().map_err(|error| {
                Error::OutcomeUnknown(
                    format!("durable root could not be published to readers: {error}").into(),
                )
            })
        });
        if result.is_err() {
            self.fenced.store(true, Ordering::Release);
        }
        result
    }

    pub(in crate::transaction) fn rebuild_filter_if_dirty_deletes(
        &self,
        group: &Group,
    ) -> Result<()> {
        let mut guard = self.reads.filter_state.lock();
        if guard.deletes_since_rebuild() == 0 {
            return Ok(());
        }
        let reader = group.snapshot_reader()?;
        let tree = Tree::new(reader.root());
        let cached = CachedReader {
            reader: &reader,
            cache: &self.cache,
            budget: &self.budget,
        };
        let mut next = (**guard).clone();
        next.rebuild_if_dirty_deletes(&cached, &tree)?;
        *guard = Arc::new(next);
        Ok(())
    }

    // Only after admission has closed and all online users have left.
    pub(in crate::transaction) fn retire_published_reader(&self) {
        self.reads.published.store(None);
    }
}
