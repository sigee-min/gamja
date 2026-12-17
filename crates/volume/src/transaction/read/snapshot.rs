//! Point lookups, range scans, segment inspection, and `PageRead` on `Snapshot`.

use std::sync::Arc;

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

    /// Whether the tree generation alone describes this key in this snapshot.
    /// An overlay tombstone overrides the tree just like a replacement value.
    pub fn key_uses_tree(&self, key: &[u8]) -> Result<bool> {
        self.check_pin()?;
        Ok(!self.overlay.contains_key(key))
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

    /// Return the stored length from the overlay or checked leaf descriptor.
    /// Does not fetch or verify external bodies. Materialization still verifies them.
    pub fn value_len(&self, key: &[u8]) -> Result<Option<usize>> {
        self.inner.count_key_reads(1);
        let started = self.sample_read_start();
        let result = self.point_lookup(key, |overlay| match overlay {
            Some(bytes) => Ok(Some(bytes.len())),
            None => self.tree.value_len(self, key),
        });
        self.inner.metrics.observe_optional(
            false,
            0,
            started.map(|s| s.elapsed()),
            result.is_err(),
        );
        result
    }

    fn get_measured(&self, key: &[u8]) -> Result<Option<Value>> {
        self.point_lookup(key, |overlay| match overlay {
            Some(bytes) => retain_value(&self.inner, bytes).map(Some),
            None => get_value(&self.tree, self, &self.inner, key),
        })
    }

    fn get_with_measured<R>(
        &self,
        key: &[u8],
        f: impl FnOnce(&[u8]) -> Result<R>,
    ) -> Result<Option<R>> {
        self.point_lookup(key, |overlay| match overlay {
            Some(bytes) => f(bytes).map(Some),
            None => get_value_with(&self.tree, self, &self.inner, key, f),
        })
    }

    // Skip misses and tombstones. None delegates to the tree under the point lease.
    fn point_lookup<R>(
        &self,
        key: &[u8],
        read: impl FnOnce(Option<&[u8]>) -> Result<Option<R>>,
    ) -> Result<Option<R>> {
        self.check_pin()?;
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
        }
        if let Some(entry) = self.overlay.get(key) {
            return match entry {
                Some(bytes) => read(Some(bytes)),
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
        read(None)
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

    /// A CPU-only scheduling hint. A miss, contended cache or invalid page is inconclusive.
    /// Reuse must still validate the current index entry and payload through an admitted reader.
    pub fn cached_key_absent(&self, key: &[u8]) -> bool {
        if self.pin.is_revoked() {
            return false;
        }
        if let Some(entry) = self.overlay.get(key) {
            return entry.is_none();
        }
        if !self.filter.may_contain_key(key) {
            return true;
        }
        let Ok(_working) = self
            .inner
            .reserve(tree::POINT_WORKING_BYTES, Class::General)
        else {
            return false;
        };
        struct Cached<'a>(&'a Snapshot);
        impl PageRead for Cached<'_> {
            fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
                Ok(*self.read_verified_page(address)?.bytes())
            }
            fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
                let _epoch = self.0.enter_read_epoch()?;
                self.0
                    .inner
                    .cache
                    .peek_verified(address)
                    .ok_or_else(|| Error::Io(std::io::ErrorKind::WouldBlock.into()))
            }
        }
        matches!(self.tree.get(&Cached(self), key), Ok(None))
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
