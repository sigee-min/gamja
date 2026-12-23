use std::{
    collections::{BTreeMap, btree_map},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use super::{Inner, Snapshot, Store, fenced, reserve_working};
use crate::{
    Error, Result,
    device::{Group, OnlineReclaimStats, SegmentRef, SnapshotReader},
};

/// Maximum number of eligible `pending_free` segment entries staged into one online reclamation
/// batch. Bounds peak scratch memory in [`Store::reclaim_eligible_segments`] and
/// [`Group::reclaim_closed_segments_online`] regardless of total pending-free queue depth.
pub const MAX_RECLAIM_BATCH_SEGMENTS: usize = 1024;

/// Retired pages released together: each release empties the thread-local caches.
const RELEASE_BATCH_PAGES: u64 = 1024;

impl Inner {
    fn pages_short(&self, group: &Group) -> Result<bool> {
        Ok(self
            .delta_overlay
            .claims
            .is_short(group.writable_pages()?, group.page_floors().total()))
    }

    /// The writer's page step, under the Group lock. It releases in batches, and
    /// makes the root commit that passes both slots only when pages are short.
    pub(in crate::transaction) fn reclaim_pages(&self, group: &mut Group) -> Result<()> {
        let Some(oldest) = group.pages.oldest_pending() else {
            return Ok(());
        };
        let short = self.pages_short(group)?;
        if !short && group.pages.pending_pages() < RELEASE_BATCH_PAGES {
            return Ok(());
        }
        let min_reader = self.reads.views.min_active_reader_gen();
        if short
            && min_reader.is_none_or(|reader| reader > oldest)
            && group.retired_pages_need_root_commit()
        {
            let root = group.root();
            let commit = group.commit(root);
            self.finish_online_commit(group, commit, None)?;
        }
        self.release_pages(group)
    }

    /// Order: both root slots past the retirement, that root published, the last
    /// reader of it gone (revoked pins stay registered until they drain), every
    /// cached copy evicted, and only then a hole.
    fn release_pages(&self, group: &mut Group) -> Result<()> {
        if self.fenced.load(Ordering::Acquire) || self.admission.is_poisoned() {
            return Ok(());
        }
        let Some(published) = self
            .reads
            .published
            .load()
            .as_ref()
            .map(|view| view.reader.generation())
        else {
            return Ok(());
        };
        // Publication precedes this scan; a reader registering now sees it.
        let min_reader = self.reads.views.min_active_reader_gen();
        let oldest = group.pages.oldest_pending();
        let held = oldest
            .zip(min_reader)
            .is_some_and(|(oldest, reader)| reader <= oldest);
        let ready = group.releasable_pages(|retired_at| {
            published >= retired_at && min_reader.is_none_or(|reader| reader > retired_at)
        });
        group.pages.note_release(held, !ready.is_empty());
        if ready.is_empty() {
            return Ok(());
        }
        match ready.addresses() {
            Some(pages) => self.cache.evict(pages),
            None => self.cache.clear(),
        }
        group.pages.offer(ready);
        self.refresh_reserve_exhausted(group);
        Ok(())
    }
}

/// Epoch-deferred closed-segment retirement queue indexed by both physical segment order and
/// retirement generation histogram so pinned-reader eligibility checks are O(1) instead of
/// rescanning the full queue on every batch.
#[derive(Default)]
pub(crate) struct PendingFreeQueue {
    entries: BTreeMap<SegmentRef, u64>,
    gen_counts: BTreeMap<u64, usize>,
}

impl PendingFreeQueue {
    pub(crate) fn insert(&mut self, seg: SegmentRef, retired_at_gen: u64) -> bool {
        match self.entries.entry(seg) {
            btree_map::Entry::Vacant(slot) => {
                slot.insert(retired_at_gen);
                *self.gen_counts.entry(retired_at_gen).or_insert(0) += 1;
                true
            }
            btree_map::Entry::Occupied(mut slot) => {
                let old_gen = *slot.get();
                if retired_at_gen < old_gen {
                    *slot.get_mut() = retired_at_gen;
                    self.decrement_gen(old_gen);
                    *self.gen_counts.entry(retired_at_gen).or_insert(0) += 1;
                }
                false
            }
        }
    }

    pub(crate) fn remove(&mut self, seg: &SegmentRef) -> bool {
        let Some(old_gen) = self.entries.remove(seg) else {
            return false;
        };
        self.decrement_gen(old_gen);
        true
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.gen_counts.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn min_retired_at(&self) -> u64 {
        self.gen_counts.keys().next().copied().unwrap_or(0)
    }

    pub(crate) fn count_eligible(&self, min_reader: Option<u64>) -> (usize, u64) {
        match min_reader {
            None => (self.entries.len(), 0),
            Some(g) => {
                let mut eligible = 0usize;
                let mut steps = 0u64;
                for (_, &count) in self.gen_counts.range(..g) {
                    eligible = eligible.saturating_add(count);
                    steps = steps.saturating_add(1);
                }
                (eligible, steps)
            }
        }
    }

    pub(crate) fn iter(&self) -> btree_map::Iter<'_, SegmentRef, u64> {
        self.entries.iter()
    }

    fn decrement_gen(&mut self, retired_at_gen: u64) {
        if let btree_map::Entry::Occupied(mut slot) = self.gen_counts.entry(retired_at_gen) {
            if *slot.get() <= 1 {
                slot.remove();
            } else {
                *slot.get_mut() -= 1;
            }
        }
    }
}

impl Store {
    /// The writer's step while pages are short: release what may be released and
    /// leave the search for more to its own thread. Call it holding no Store lock.
    pub(in crate::transaction) fn reclaim_pages_if_short(&self) -> Result<()> {
        if !self.inner.delta_overlay.claims.marked_short() {
            return Ok(());
        }
        let mut group = self.inner.lock_group()?;
        if group.is_fenced() {
            return Ok(());
        }
        self.inner.reclaim_pages(&mut group)?;
        if self.inner.delta_overlay.claims.take_abandoned() {
            group.pages.wake();
        }
        if self.inner.pages_short(&group)? && group.pages.walk_due(group.generation()) {
            self.inner.delta_overlay.bg_flush.walk(&self.inner);
        }
        Ok(())
    }

    /// One walk for dead pages. It holds a snapshot pin, not the writer, so writes
    /// continue under it.
    pub(in crate::transaction) fn walk_pages(&self, cancel: &AtomicBool) -> Result<()> {
        let (mut walk, pinned) = {
            let mut group = self.inner.lock_group()?;
            if group.is_fenced()
                || !self.inner.pages_short(&group)?
                || !group.pages.walk_due(group.generation())
            {
                return Ok(());
            }
            let reader = group.snapshot_reader()?;
            let pinned = Snapshot::from_reader(self.inner.clone(), reader)?;
            let Some(walk) = group.begin_walk() else {
                return Ok(());
            };
            (walk, pinned)
        };
        let result = walk.run(&pinned.reader, cancel);
        // A revoked pin no longer protected what the walk read.
        let revoked = pinned.is_pin_revoked();
        drop(pinned);
        let mut group = self.inner.lock_group()?;
        if group.is_fenced() || revoked || cancel.load(Ordering::Relaxed) {
            group.pages.end_walk();
            return Ok(());
        }
        group.finish_walk(walk, result);
        self.inner.reclaim_pages(&mut group)?;
        // Short although every page was looked at: only removing data helps now.
        if !group.pages.walk_due(group.generation()) && self.inner.pages_short(&group)? {
            let claimed = self.inner.delta_overlay.claims.claimed();
            group.warn_pages_short(group.writable_pages()?, claimed);
        }
        Ok(())
    }

    /// Enqueue verified unreachable closed physical segments into the epoch-deferred `pending_free`
    /// queue at `retired_at_gen`. Active write cursors are conservatively excluded.
    ///
    /// Segments remain un-freed until [`Self::reclaim_eligible_segments`] observes
    /// `min_active_reader_gen > retired_at_gen` (or no active un-revoked readers hold `<= retired_at_gen`).
    /// `retired_at_gen` is the generation that proved them unreachable: a segment whose
    /// page hole was filled in that generation or later stays allocated.
    pub fn retire_closed_segments(
        &self,
        segments: &[SegmentRef],
        retired_at_gen: u64,
    ) -> Result<usize> {
        if self.is_fenced() {
            return Err(fenced());
        }
        if retired_at_gen == 0 {
            return Err(Error::InvalidArgument(
                "retired_at_gen must be nonzero".into(),
            ));
        }
        if segments.is_empty() {
            return Ok(0);
        }
        let active_cursors = self
            .inner
            .reads
            .published
            .load()
            .as_ref()
            .map(|view| SnapshotReader::active_cursor_segments(&view.reader))
            .unwrap_or_default();

        let mut group = self.inner.lock_group()?;
        let mut queue = self.inner.lock_pending_free()?;
        let mut newly_queued = 0usize;
        for &seg in segments {
            if seg.generation == 0 || seg.generation > retired_at_gen {
                continue;
            }
            // A hole filled since the proof made the extent reachable again.
            let extent = (seg.device, seg.segment);
            if group
                .pages
                .filled_at(extent)
                .is_some_and(|filled| filled >= retired_at_gen)
            {
                continue;
            }
            if active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
            {
                continue;
            }
            group.pages.retire_extent(seg);
            if queue.insert(seg, retired_at_gen) {
                newly_queued += 1;
            }
        }
        self.inner
            .reclaim
            .pending_free_count
            .store(queue.len() as u64, Ordering::Release);
        self.inner
            .reclaim
            .min_retired_at
            .store(queue.min_retired_at(), Ordering::Release);
        Ok(newly_queued)
    }

    /// Release epoch-eligible `pending_free` segments into the on-disk free-segment bank via
    /// the 3-bank atomic swap without draining concurrent readers or writers.
    pub fn reclaim_eligible_segments(&self) -> Result<OnlineReclaimStats> {
        self.reclaim_eligible_segments_wait(Duration::from_secs(2))
    }

    /// Bounded-wait variant of [`Self::reclaim_eligible_segments`].
    pub fn reclaim_eligible_segments_wait(&self, timeout: Duration) -> Result<OnlineReclaimStats> {
        self.reclaim_eligible_segments_with(timeout, MAX_RECLAIM_BATCH_SEGMENTS, |group, batch| {
            group.reclaim_closed_segments_online(batch)
        })
    }

    fn collect_eligible_batch(
        &self,
        min_reader: Option<u64>,
        active_cursors: &[SegmentRef],
        batch_limit: usize,
        batch: &mut Vec<SegmentRef>,
    ) -> Result<(u64, bool)> {
        batch.clear();
        let mut max_batch_retired = 0u64;
        let mut has_more = false;
        let queue = self.inner.lock_pending_free()?;
        if batch.capacity() == 0 && !queue.is_empty() {
            batch.reserve_exact(queue.len().min(batch_limit));
        }
        // `pending_free` is a `BTreeMap<SegmentRef, u64>` ordered by `(device, segment, generation)`,
        // so streaming into `batch` preserves `(device, segment)` order for the 1-page bitmap cache
        // without copying or sorting the full queue.
        for (&seg, &retired_at) in queue.iter() {
            if min_reader.is_some_and(|g| g <= retired_at) {
                continue;
            }
            if active_cursors
                .iter()
                .any(|c| c.device == seg.device && c.segment == seg.segment)
            {
                continue;
            }
            if batch.len() >= batch_limit {
                has_more = true;
                break;
            }
            batch.push(seg);
            max_batch_retired = max_batch_retired.max(retired_at);
        }
        Ok((max_batch_retired, has_more))
    }

    fn reclaim_eligible_segments_with<F>(
        &self,
        timeout: Duration,
        max_batch_segments: usize,
        mut reclaim_batch: F,
    ) -> Result<OnlineReclaimStats>
    where
        F: FnMut(&mut Group, &mut [SegmentRef]) -> Result<OnlineReclaimStats>,
    {
        if self.is_fenced() {
            return Err(fenced());
        }
        if self
            .inner
            .reclaim
            .pending_free_count
            .load(Ordering::Acquire)
            == 0
        {
            return Ok(OnlineReclaimStats::default());
        }

        // Lock-free O(1) pre-check: when an active reader pins at or below the minimum
        // `retired_at` generation in `pending_free`, zero entries can be eligible, so avoid
        // locking or scanning the queue at all.
        let min_reader = self.min_active_reader_gen_checked()?;
        let min_retired_at = self.inner.reclaim.min_retired_at.load(Ordering::Acquire);
        if min_retired_at == 0 || min_reader.is_some_and(|g| g <= min_retired_at) {
            return Ok(OnlineReclaimStats::default());
        }

        // Fast pre-check before taking writer admission: snapshot the starting eligible backlog
        // via the generation histogram so concurrent retirements cannot keep this sweep looping
        // beyond its initial queue and pinned queues never trigger full queue scans.
        let starting_eligible = {
            let queue = self.inner.lock_pending_free()?;
            let (eligible, _steps) = queue.count_eligible(min_reader);
            eligible
        };
        if starting_eligible == 0 {
            return Ok(OnlineReclaimStats::default());
        }

        let batch_limit = max_batch_segments.max(1);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::InvalidArgument("reclaim timeout overflow".into()))?;
        let mut remaining_budget = starting_eligible;
        let mut batches_completed = 0usize;
        let mut total = OnlineReclaimStats::default();
        let mut batch: Vec<SegmentRef> = Vec::new();

        while remaining_budget > 0 {
            let remaining_wait = if batches_completed == 0 {
                timeout
            } else {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                left
            };

            // Acquire and release the writer permit and group lock per batch so waiting
            // foreground writers in `CommitQueue` can make progress between bank rewrites.
            let _permit = match self.wait_writer_permit(remaining_wait) {
                Ok(permit) => permit,
                Err(error)
                    if batches_completed > 0
                        && !self.is_fenced()
                        && matches!(error, Error::ResourceExhausted(_)) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            let _working = reserve_working(&self.inner)?;
            let mut group = self.inner.lock_group()?;
            if group.is_fenced() {
                self.inner.fenced.store(true, Ordering::Release);
                return Err(fenced());
            }

            let pre_min_reader = self.min_active_reader_gen_checked()?;
            if pre_min_reader.is_some_and(|g| g < group.last_bank_swap_gen()) {
                break;
            }

            let active_cursors = group.active_cursor_segments();
            let this_batch_limit = batch_limit.min(remaining_budget);
            let (max_batch_retired, mut has_more) = self.collect_eligible_batch(
                pre_min_reader,
                &active_cursors,
                this_batch_limit,
                &mut batch,
            )?;
            if batch.is_empty() {
                break;
            }

            // Ensure both recovery root slots reference the active bank and generations >=
            // max_batch_retired, and advance `published` strictly past `max_batch_retired`
            // BEFORE the final reader check so no new reader can obtain `<= max_batch_retired`
            // after this point.
            if group.needs_pre_reclaim_commit(max_batch_retired) {
                let root = group.root();
                let commit = group.commit(root);
                self.inner.finish_online_commit(&group, commit, None)?;

                let post_min_reader = self.min_active_reader_gen_checked()?;
                if post_min_reader.is_some_and(|g| g < group.last_bank_swap_gen()) {
                    break;
                }
                if post_min_reader.is_some_and(|g| g <= max_batch_retired) {
                    let (_, refilled_has_more) = self.collect_eligible_batch(
                        post_min_reader,
                        &active_cursors,
                        this_batch_limit,
                        &mut batch,
                    )?;
                    has_more = refilled_has_more;
                    if batch.is_empty() {
                        break;
                    }
                }
            }

            match reclaim_batch(&mut group, &mut batch) {
                Ok(stats) => {
                    if stats.reclaimed_segments > 0 {
                        self.inner.finish_online_commit(&group, Ok(()), None)?;
                        if let Ok(free) = group.pending_free_segments() {
                            self.inner
                                .reclaim
                                .last_pending_free_segments
                                .store(free, Ordering::Relaxed);
                        }
                        total.reclaimed_segments = total
                            .reclaimed_segments
                            .saturating_add(stats.reclaimed_segments);
                        total.reclaimed_bytes =
                            total.reclaimed_bytes.saturating_add(stats.reclaimed_bytes);
                        total.generation = stats.generation;
                    }
                }
                Err(error) => {
                    if group.is_fenced() {
                        self.inner.fenced.store(true, Ordering::Release);
                    }
                    return Err(error);
                }
            }

            {
                let mut queue = self.inner.lock_pending_free()?;
                for &seg in &batch {
                    queue.remove(&seg);
                }
                self.inner
                    .reclaim
                    .pending_free_count
                    .store(queue.len() as u64, Ordering::Release);
                self.inner
                    .reclaim
                    .min_retired_at
                    .store(queue.min_retired_at(), Ordering::Release);
            }

            remaining_budget = remaining_budget.saturating_sub(batch.len());
            batches_completed += 1;

            if !has_more {
                break;
            }
        }

        Ok(total)
    }

    /// Close active payload append cursors online (0ms reader pause) so partially written segments
    /// become closed and eligible for background compaction/reclamation.
    pub fn seal_active_data_segments(&self) -> Result<u64> {
        if self.is_fenced() {
            return Err(fenced());
        }
        let _permit = self.wait_writer_permit(Duration::from_secs(2))?;
        let _working = reserve_working(&self.inner)?;
        let mut group = self.inner.lock_group()?;
        if group.is_fenced() {
            self.inner.fenced.store(true, Ordering::Release);
            return Err(fenced());
        }
        if !group.seal_active_data_segments()? {
            return Ok(group.generation());
        }
        let root = group.root();
        let result = group.commit(root);
        self.inner.finish_online_commit(&group, result, None)
    }

    /// Segments currently queued in the epoch-deferred `pending_free` buffer awaiting reader release.
    pub fn queued_pending_free_segments(&self) -> u64 {
        self.inner
            .reclaim
            .pending_free_count
            .load(Ordering::Acquire)
    }

    /// Previously allocated segments already marked reusable in the active on-disk free-segment bank.
    pub fn reusable_free_segments(&self) -> u64 {
        if let Some(view) = self.inner.reads.published.load().as_ref()
            && let Ok(count) = view.reader.pending_free_segments()
        {
            self.inner
                .reclaim
                .last_pending_free_segments
                .store(count, Ordering::Relaxed);
            return count;
        }
        self.inner
            .reclaim
            .last_pending_free_segments
            .load(Ordering::Relaxed)
    }

    /// Count of segments awaiting reclamation (`pending_free` epoch queue) plus segments marked
    /// reusable in the on-disk free bank, without taking the writer lock.
    pub fn pending_free_segments(&self) -> u64 {
        self.reusable_free_segments()
            .saturating_add(self.queued_pending_free_segments())
    }
}
