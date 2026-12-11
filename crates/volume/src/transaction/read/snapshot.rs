//! Point lookups, range scans, delta diffing, segment inspection, and `PageRead` on `Snapshot`.

use std::{cmp::Ordering, sync::Arc};

use super::{
    Scan, Snapshot, Value, collect_scan, collect_scan_prefix, get_value, get_value_with,
    pin_expired, read_payload, reserve_cursor, retain_value,
};
use crate::{
    Address, Error, PAGE_BYTES, Result,
    budget::{Class, VIEW_BYTES},
    device::{ClosedSegmentCursor, SegmentRef, SnapshotReader},
    page::{PageRead, VerifiedPage},
    transaction::{
        Inner, Permit, READ_VIEW_SHARDS, Store, current_epoch_shard, current_view_shard,
        pins::{PinHandle, SnapshotPinRef},
    },
    tree::{self, Tree, filter::PrefixFilter},
};

impl Snapshot {
    /// An admitted view belongs to one owner instance, even when another opens the same Group ID.
    pub fn belongs_to(&self, store: &Store) -> bool {
        Arc::ptr_eq(&self.inner, &store.inner)
    }

    /// True if this snapshot's pin was revoked by the starvation guard under disk pressure.
    pub fn is_pin_revoked(&self) -> bool {
        self.pin.is_revoked()
    }

    pub(crate) fn check_pin(&self) -> Result<()> {
        if self.pin.is_revoked() {
            return Err(pin_expired());
        }
        Ok(())
    }

    pub(super) fn enter_read_epoch(&self) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.inner.reads.epoch[current_epoch_shard()].0.read();
        if self.pin.is_revoked() {
            return Err(pin_expired());
        }
        Ok(guard)
    }

    pub fn space_stats(&self) -> Result<crate::device::SpaceStats> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.space_stats()
    }

    /// Active append cursor segments (data and metadata) captured by this immutable snapshot.
    pub fn active_cursor_segments(&self) -> Vec<SegmentRef> {
        self.reader.active_cursor_segments()
    }

    /// Enumerate up to `max_batch` allocated, non-free, closed physical segments with allocation
    /// generation `< allocated_before_gen`, advancing `cursor` in place.
    ///
    /// Clears `out` before populating it and returns `Ok(true)` if additional device/segment
    /// positions remain to be scanned.
    pub fn allocated_closed_segments_batch(
        &self,
        allocated_before_gen: u64,
        cursor: &mut ClosedSegmentCursor,
        max_batch: usize,
        out: &mut Vec<SegmentRef>,
    ) -> Result<bool> {
        let _epoch = self.enter_read_epoch()?;
        self.reader
            .allocated_closed_segments_batch(allocated_before_gen, cursor, max_batch, out)
    }

    /// Return the exact readable payload byte length (`[PAGE_BYTES .. seg_end)`) of a closed,
    /// allocated, non-free physical segment in this snapshot.
    pub fn closed_segment_payload_len(&self, seg: SegmentRef) -> Result<u64> {
        let _epoch = self.enter_read_epoch()?;
        self.reader.closed_segment_payload_len(seg)
    }

    pub(in crate::transaction) fn from_reader(
        inner: Arc<Inner>,
        reader: SnapshotReader,
    ) -> Result<Self> {
        let memory = inner.reserve(VIEW_BYTES, Class::General)?;
        let pin_handle = inner.reads.views.acquire_view_pin(
            &inner,
            inner.budget.limits().max_read_views,
            true,
            reader.generation(),
        )?;
        let overlay = inner.delta_overlay.snapshot();
        let pin = SnapshotPinRef::new(pin_handle.clone(), inner.reads.views.clone());
        Ok(Self {
            tree: Tree::new(reader.root()),
            filter: Arc::new(PrefixFilter::all_present()),
            reader,
            overlay,
            pin,
            _view_memory: memory,
            _permit: Permit::new_view(inner.clone(), pin_handle),
            inner,
        })
    }

    fn pin_shard_idx(&self) -> usize {
        match &self.pin.handle {
            PinHandle::EpochSlot { .. } => current_view_shard(),
            PinHandle::Overflow(pin) => (pin.view_id as usize) & (READ_VIEW_SHARDS - 1),
        }
    }

    /// Fork this exact protected root, including during an owner drain. Never admits a newer root.
    pub fn try_clone(&self) -> Result<Self> {
        self.check_pin()?;
        let memory = self.inner.reserve(VIEW_BYTES, Class::General)?;
        let _epoch = self.enter_read_epoch()?;
        let pin_handle = self.inner.reads.views.admit_clone_in_shard(
            self.pin_shard_idx(),
            self.inner.budget.limits().max_read_views,
            self.reader.generation(),
            &self.pin.handle,
        )?;
        drop(_epoch);
        let pin = SnapshotPinRef::new(pin_handle.clone(), self.inner.reads.views.clone());
        Ok(Self {
            reader: self.reader.clone(),
            tree: self.tree,
            filter: self.filter.clone(),
            overlay: self.overlay.clone(),
            inner: self.inner.clone(),
            pin,
            _view_memory: memory,
            _permit: Permit::new_view(self.inner.clone(), pin_handle),
        })
    }

    pub fn retain_bytes(&self, bytes: &[u8]) -> Result<Value> {
        retain_value(&self.inner, bytes)
    }

    /// Reserve scratch for this admitted root from its Store budget, including during drain.
    pub fn reserve_memory(&self, bytes: usize) -> Result<crate::budget::MemoryLease> {
        self.inner.reserve(bytes, Class::General)
    }

    pub fn generation(&self) -> u64 {
        self.reader.generation()
    }

    pub fn root(&self) -> Option<Address> {
        self.tree.root()
    }

    pub fn id(&self) -> [u8; 16] {
        self.reader.id()
    }

    /// Stream changed and removed rows strictly below a prefix, using immutable
    /// page addresses and value descriptors to skip shared subtrees and unchanged
    /// payloads. Both views must be pinned in this Store. Callback slices remain
    /// valid only during the call.
    pub fn visit_prefix_changes(
        &self,
        previous: &Self,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        self.check_pin()?;
        previous.check_pin()?;
        if !Arc::ptr_eq(&self.inner, &previous.inner) || previous.generation() > self.generation() {
            return Err(Error::InvalidArgument(
                "delta needs ordered snapshots of the same Store".into(),
            ));
        }
        if prefix.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("tree key exceeds 8192 bytes".into()));
        }
        let _old_cursor = reserve_cursor(&self.inner)?;
        let _new_cursor = reserve_cursor(&self.inner)?;
        let _row = self.reserve_memory(tree::MAX_VALUE_BYTES)?;
        if previous.overlay.is_empty() && self.overlay.is_empty() {
            return previous
                .tree
                .visit_prefix_changes(previous, &self.tree, self, prefix, visit);
        }
        self.visit_prefix_changes_with_overlay(previous, prefix, &mut visit)
    }

    fn visit_prefix_changes_with_overlay(
        &self,
        previous: &Self,
        prefix: &[u8],
        visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let mut overlay_deltas = self
            .overlay
            .prefix_deltas_after(&previous.overlay, prefix)
            .peekable();
        if previous.root() != self.root() {
            previous.tree.visit_prefix_changes(
                previous,
                &self.tree,
                self,
                prefix,
                |tree_key, tree_curr_val| {
                    while let Some(&(ov_key, _, _)) = overlay_deltas.peek() {
                        match ov_key.cmp(tree_key) {
                            Ordering::Less => {
                                let Some((key, prev_ov, curr_ov)) = overlay_deltas.next() else {
                                    break;
                                };
                                emit_overlay_delta(
                                    self, previous, None, key, prev_ov, curr_ov, visit,
                                )?;
                            }
                            Ordering::Equal => {
                                if let Some((key, prev_ov, curr_ov)) = overlay_deltas.next() {
                                    return emit_overlay_delta(
                                        self,
                                        previous,
                                        Some(tree_curr_val),
                                        key,
                                        prev_ov,
                                        curr_ov,
                                        visit,
                                    );
                                }
                                break;
                            }
                            Ordering::Greater => break,
                        }
                    }
                    visit(tree_key, tree_curr_val)
                },
            )?;
        }
        for (key, prev_ov, curr_ov) in overlay_deltas {
            emit_overlay_delta(self, previous, None, key, prev_ov, curr_ov, visit)?;
        }
        Ok(())
    }

    /// Zero-false-negatives membership check for an exact key in this snapshot.
    pub fn may_contain_key(&self, key: &[u8]) -> bool {
        if self.pin.is_revoked() {
            return true;
        }
        if let Some(entry) = self.overlay.get(key) {
            return entry.is_some();
        }
        self.filter.may_contain_key(key)
    }

    /// Zero-false-negatives membership check for any key starting with `prefix` in this snapshot.
    pub fn may_contain_prefix(&self, prefix: &[u8]) -> bool {
        if self.pin.is_revoked() {
            return true;
        }
        if prefix.is_empty() {
            return !self.filter.is_empty() || self.overlay.has_any_live();
        }
        if self.overlay.has_live_prefix(prefix) {
            return true;
        }
        self.filter.may_contain_prefix(prefix)
    }

    #[inline]
    fn sample_read_start(&self) -> Option<std::time::Instant> {
        // Sample 1 in 64 point reads to avoid two `Instant::now()` syscalls per lookup.
        let seq = self
            .inner
            .read_sample_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (seq & 63 == 0).then(std::time::Instant::now)
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Value>> {
        self.inner.count_key_reads(1);
        let started = self.sample_read_start();
        let result = self.get_measured(key);
        let bytes = result
            .as_ref()
            .ok()
            .and_then(|v| v.as_ref())
            .map_or(0, |v| v.len() as u64);
        self.inner.metrics.observe_optional(
            false,
            bytes,
            started.map(|s| s.elapsed()),
            result.is_err(),
        );
        result
    }

    /// Zero-copy point lookup invoking `f` directly on overlay `Arc<[u8]>` slices and
    /// inline B+Tree leaf slices without `retain_value` or `Budget::reserve` on inline hits.
    pub fn get_with<R>(&self, key: &[u8], f: impl FnOnce(&[u8]) -> Result<R>) -> Result<Option<R>> {
        self.inner.count_key_reads(1);
        let started = self.sample_read_start();
        let mut bytes = 0u64;
        let result = self.get_with_measured(key, |slice| {
            bytes = slice.len() as u64;
            f(slice)
        });
        self.inner.metrics.observe_optional(
            false,
            if result.is_ok() { bytes } else { 0 },
            started.map(|s| s.elapsed()),
            result.is_err(),
        );
        result
    }

    fn get_measured(&self, key: &[u8]) -> Result<Option<Value>> {
        self.check_pin()?;
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
        }
        if let Some(entry) = self.overlay.get(key) {
            return match entry {
                Some(bytes) => Ok(Some(retain_value(&self.inner, bytes)?)),
                None => Ok(None),
            };
        }
        if !self.filter.may_contain_key(key) {
            return Ok(None);
        }
        let _working = self.inner.reserve(
            tree::POINT_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        get_value(&self.tree, self, &self.inner, key)
    }

    fn get_with_measured<R>(
        &self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        self.check_pin()?;
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
        }
        if let Some(entry) = self.overlay.get(key) {
            return match entry {
                Some(bytes) => f(bytes).map(Some),
                None => Ok(None),
            };
        }
        if !self.filter.may_contain_key(key) {
            return Ok(None);
        }
        let _working = self.inner.reserve(
            tree::POINT_WORKING_BYTES + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        get_value_with(&self.tree, self, &self.inner, key, f)
    }

    /// Read a bounded batch from this root. Values are borrowed for each callback.
    pub fn visit_inline_sorted(
        &self,
        keys: &[&[u8]],
        mut visit: impl FnMut(usize, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        self.inner.count_key_reads(keys.len() as u64);
        let started = std::time::Instant::now();
        self.check_pin()?;
        let _working = self.inner.reserve(
            Tree::inline_batch_working_bytes(keys.len())? + crate::budget::BACKEND_WORKING_BYTES,
            Class::General,
        )?;
        let mut returned = 0;
        let result = if self.overlay.is_empty() {
            self.tree.visit_inline_sorted(self, keys, |i, value| {
                returned += value.map_or(0, |bytes| bytes.len() as u64);
                visit(i, value)
            })
        } else {
            self.visit_inline_sorted_with_overlay(keys, &mut returned, &mut visit)
        };
        self.inner
            .metrics
            .observe(false, returned, started.elapsed(), result.is_err());
        result
    }

    fn visit_inline_sorted_with_overlay(
        &self,
        keys: &[&[u8]],
        returned: &mut u64,
        visit: &mut impl FnMut(usize, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        for key in keys {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("tree key exceeds 8192 bytes".into()));
            }
        }
        if keys.windows(2).any(|pair| pair[0] > pair[1]) {
            return Err(Error::InvalidArgument(
                "inline lookup keys must be sorted".into(),
            ));
        }
        if keys.is_empty() {
            return Ok(());
        }
        let mut overlay_hits: Vec<(usize, Option<&[u8]>)> = Vec::new();
        let mut miss_indices: Vec<usize> = Vec::with_capacity(keys.len());
        let mut tree_keys: Vec<&[u8]> = Vec::with_capacity(keys.len());
        for (idx, &key) in keys.iter().enumerate() {
            if let Some(entry) = self.overlay.get(key) {
                overlay_hits.push((idx, entry));
            } else {
                miss_indices.push(idx);
                tree_keys.push(key);
            }
        }
        let mut hit_pos = 0usize;
        if !tree_keys.is_empty() {
            self.tree
                .visit_inline_sorted(self, &tree_keys, |tree_idx, value| {
                    let orig_idx = miss_indices[tree_idx];
                    flush_overlay_hits(&overlay_hits, &mut hit_pos, orig_idx, returned, visit)?;
                    *returned += value.map_or(0, |bytes| bytes.len() as u64);
                    visit(orig_idx, value)
                })?;
        }
        flush_overlay_hits(&overlay_hits, &mut hit_pos, usize::MAX, returned, visit)
    }

    pub fn scan_prefix(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.scan_prefix_until(prefix, after, None, limit)
    }

    /// Scans `prefix` keys strictly after `after` and below `end_exclusive` without materializing past it.
    pub fn scan_prefix_until(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        end_exclusive: Option<&[u8]>,
        limit: usize,
    ) -> Result<Scan> {
        let opposite = end_exclusive.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        self.scan_prefix_bounded(prefix, after, opposite, false, limit)
    }

    /// Scans `prefix` keys strictly past `cursor` up to `opposite` without materializing out-of-range values.
    pub fn scan_prefix_bounded(
        &self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: std::ops::Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan_prefix(self, prefix, cursor, opposite, reverse, limit)
    }

    /// Construct a bounded cursor-paginated prefix-scan iterator over this snapshot,
    /// short-circuiting in `O(1)` when `may_contain_prefix(prefix)` is `false`.
    pub fn scan_prefix_iter<'a>(
        &'a self,
        prefix: &'a [u8],
        page_size: usize,
    ) -> crate::scan::PageCursorIter<'a, Scan, crate::scan::SnapshotPageFetcher<'a>> {
        crate::scan::PageCursorIter::snapshot(self, prefix, page_size)
    }

    pub fn scan(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(
            &self.tree,
            &self.overlay,
            self,
            &self.inner,
            after,
            limit,
            false,
        )
    }

    pub fn scan_reverse(&self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.check_pin()?;
        let _working = reserve_cursor(&self.inner)?;
        collect_scan(
            &self.tree,
            &self.overlay,
            self,
            &self.inner,
            before,
            limit,
            true,
        )
    }

    pub fn journal_segment_bytes(&self, address: Address) -> Result<u64> {
        self.check_pin()?;
        self.inner.journal_segment_bytes(address)
    }

    pub fn read_bytes(&self, address: Address, output: &mut [u8]) -> Result<()> {
        let _epoch = self.enter_read_epoch()?;
        read_payload(&self.inner, &self.reader, address, output)
    }
}

impl PageRead for Snapshot {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        let _epoch = self.enter_read_epoch()?;
        self.inner
            .cache
            .read(&self.reader, &self.inner.budget, address)
    }

    fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
        let _epoch = self.enter_read_epoch()?;
        self.inner
            .cache
            .read_verified(&self.reader, &self.inner.budget, address)
    }
}

fn emit_overlay_delta(
    curr_snap: &Snapshot,
    prev_snap: &Snapshot,
    tree_curr_val: Option<Option<&[u8]>>,
    key: &[u8],
    prev_ov: Option<Option<&[u8]>>,
    curr_ov: Option<Option<&[u8]>>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    match (prev_ov, curr_ov) {
        (Some(prev_val), Some(curr_val)) => {
            if prev_val != curr_val {
                visit(key, curr_val)?;
            }
            Ok(())
        }
        (None, Some(curr_val)) => {
            emit_diff_against_prev_tree(prev_snap, &curr_snap.inner, key, curr_val, visit)
        }
        (Some(prev_val), None) => match tree_curr_val {
            Some(curr_val) => {
                if prev_val != curr_val {
                    visit(key, curr_val)?;
                }
                Ok(())
            }
            None => emit_diff_against_curr_tree(curr_snap, key, prev_val, visit),
        },
        (None, None) => Ok(()),
    }
}

fn emit_diff_against_prev_tree(
    prev_snap: &Snapshot,
    inner: &Inner,
    key: &[u8],
    curr_val: Option<&[u8]>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let changed = match get_value_with(&prev_snap.tree, prev_snap, inner, key, |prev_bytes| {
        Ok(curr_val != Some(prev_bytes))
    })? {
        Some(differs) => differs,
        None => curr_val.is_some(),
    };
    if changed {
        visit(key, curr_val)?;
    }
    Ok(())
}

fn emit_diff_against_curr_tree(
    curr_snap: &Snapshot,
    key: &[u8],
    prev_val: Option<&[u8]>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let mut found_in_tree = false;
    get_value_with(
        &curr_snap.tree,
        curr_snap,
        &curr_snap.inner,
        key,
        |curr_bytes| {
            found_in_tree = true;
            if prev_val != Some(curr_bytes) {
                visit(key, Some(curr_bytes))?;
            }
            Ok(())
        },
    )?;
    if !found_in_tree && prev_val.is_some() {
        visit(key, None)?;
    }
    Ok(())
}

fn flush_overlay_hits(
    overlay_hits: &[(usize, Option<&[u8]>)],
    hit_pos: &mut usize,
    before_idx: usize,
    returned: &mut u64,
    visit: &mut impl FnMut(usize, Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    while let Some(&(hit_idx, hit_val)) = overlay_hits.get(*hit_pos) {
        if hit_idx >= before_idx {
            break;
        }
        *returned += hit_val.map_or(0, |bytes| bytes.len() as u64);
        visit(hit_idx, hit_val)?;
        *hit_pos += 1;
    }
    Ok(())
}
