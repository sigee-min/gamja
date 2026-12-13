#![forbid(unsafe_code)]
//! `as_of` timestamp/generation resolution, ancestor-chain lookup, [`View`],
//! [`OverlayView`], and zero-overhead [`BranchView::MainFast`] dispatch.

use crate::{
    codec::{State, decode_ref_with_format},
    iter::{ScanRange, scan_merged_layers},
    keys::{self, OverlayEntry, OverlayHistoryEntry},
};
use bytes::Bytes;
use contracts::branch::{
    AsOfPoint, BranchFrameFormat, BranchId, BranchRef, BranchScope, BranchSelector, BranchStatus,
};
use model::{Error, Result};
use std::borrow::Cow;
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Maximum nested parent branch chain depth supported by branch overlay views.
pub const MAX_BRANCH_DEPTH: usize = 16;

/// Maximum page size accepted by [`OverlayView::scan_merged`].
pub const MAX_MERGED_SCAN: usize = 4096;

/// Returns `true` when `selector` targets the live `"main"` trunk (`0ns` fast path).
#[inline]
pub fn is_main_latest_selector(selector: Option<&BranchSelector>) -> bool {
    selector.is_none_or(BranchSelector::is_main_latest)
}

fn effective_latest_gen(snap: &Snapshot) -> Result<u64> {
    let mut latest = snap.generation();
    if let Some(main_last) = snap.get_with(keys::MAIN_LAST_GEN, |raw| {
        if raw.len() == 8 {
            model::binary::read_u64_be(raw)
        } else {
            Err(Error::Corruption("invalid main last_write_gen".into()))
        }
    })? {
        latest = latest.max(main_last);
    }
    Ok(latest)
}

/// Resolve an [`AsOfPoint`] against a `volume::Snapshot` into a store generation.
pub fn resolve_as_of_snapshot(snap: &Snapshot, as_of: AsOfPoint) -> Result<u64> {
    as_of.validate()?;
    let current_gen = effective_latest_gen(snap)?;
    match as_of {
        AsOfPoint::Latest => Ok(current_gen),
        AsOfPoint::Generation(g) => {
            if g > current_gen {
                return Err(Error::NotFound);
            }
            Ok(g)
        }
        AsOfPoint::TimestampMs(ts) => {
            if !snap.may_contain_prefix(keys::TS) {
                return Err(Error::NotFound);
            }
            let bound = keys::branch_ts_upper_bound(ts);
            let page = snap.scan_reverse(Some(&bound), 1)?;
            let Some((key, _)) = page.entries.first() else {
                return Err(Error::NotFound);
            };
            if !key.starts_with(keys::TS) {
                return Err(Error::NotFound);
            }
            let (entry_ts, entry_gen) = keys::decode_branch_ts_key(key)?;
            if entry_ts > ts {
                return Err(Error::NotFound);
            }
            Ok(entry_gen)
        }
    }
}

/// Fetch branch metadata from a snapshot (`"main"` synthesizes a live trunk descriptor).
pub fn get_branch_from_snapshot(snap: &Snapshot, branch_id: &BranchId) -> Result<BranchRef> {
    if branch_id.is_main() {
        return Ok(BranchRef {
            branch_id: BranchId::main(),
            parent_branch: None,
            scope: BranchScope::Namespace("main".into()),
            base_generation: snap.generation(),
            base_timestamp_ms: 0,
            created_at_ms: 0,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: None,
        });
    }
    stored_branch_from_snapshot(snap, branch_id).map(|(meta, _)| meta)
}

/// Read a persisted catalog entry with its original format for a guarded rewrite.
pub fn stored_branch_from_snapshot(
    snap: &Snapshot,
    branch_id: &BranchId,
) -> Result<(BranchRef, BranchFrameFormat)> {
    let key = keys::branch_meta_key(branch_id);
    snap.get_with(&key, decode_ref_with_format)?
        .ok_or(Error::NotFound)
}

/// Whether a retained child depends on this parent's overlay history.
pub fn has_live_child(snap: &Snapshot, parent: &BranchId) -> Result<bool> {
    let found = snap
        .scan_prefix_iter(keys::META, volume::tree::MAX_SCAN)
        .visit_until(|_, raw| {
            let entry = crate::codec::decode_ref(raw)?;
            if entry.status != BranchStatus::Deleted && entry.parent_branch.as_ref() == Some(parent)
            {
                Ok(std::ops::ControlFlow::Break(()))
            } else {
                Ok(std::ops::ControlFlow::Continue(()))
            }
        })?;
    Ok(found.is_some())
}

/// Read a base-layer key as of `as_of_gen`, using `base_snapshot` if pinned or `\x82branch_hist/`.
pub fn read_base_at(
    snap: &Snapshot,
    base_snapshot: Option<&Snapshot>,
    as_of_gen: u64,
    key: &[u8],
) -> Result<Option<Bytes>> {
    if let Some(base) = base_snapshot
        && base.generation() == as_of_gen
    {
        return Ok(base.get(key)?.map(Bytes::from_owner));
    }
    if snap.may_contain_prefix(keys::HIST) {
        let hist_pfx = keys::branch_hist_prefix(key)?;
        let after = keys::branch_hist_key(key, as_of_gen)?;
        // Binary keys may contain the separator, so a prefix hit can belong
        // to a longer key. Only interpret the matching preimage's value.
        let found =
            volume::PageCursorIter::from_fetcher(&hist_pfx, 8, |cursor: Option<&[u8]>, limit| {
                snap.scan_prefix(&hist_pfx, cursor.or(Some(&after)), limit)
            })
            .visit_until(|candidate, value| {
                let (user_key, generation) = keys::decode_branch_hist_key(candidate)?;
                if user_key != key || generation <= as_of_gen {
                    return Ok(std::ops::ControlFlow::Continue(()));
                }
                Ok(std::ops::ControlFlow::Break(
                    match keys::decode_overlay_value(value)? {
                        OverlayEntry::Live(bytes) => Some(Bytes::copy_from_slice(bytes)),
                        OverlayEntry::Tombstone => None,
                    },
                ))
            })?;
        if let Some(value) = found {
            return Ok(value);
        }
    }
    Ok(snap.get(key)?.map(Bytes::from_owner))
}

/// Read one branch overlay key as of `cutoff`, returning:
/// - `Ok(Some(Some(bytes)))`: live value in this branch overlay
/// - `Ok(Some(None))`: tombstone in this branch overlay (masks ancestor/base)
/// - `Ok(None)`: absent in this branch overlay (fall through to parent/base)
fn read_branch_overlay_at(
    snap: &Snapshot,
    branch_id: &BranchId,
    cutoff: Option<u64>,
    user_key: &[u8],
) -> Result<Option<Option<Bytes>>> {
    if let Some(cutoff_gen) = cutoff
        && snap.may_contain_prefix(&keys::branch_ohist_branch_prefix(branch_id))
    {
        let ohist_pfx = keys::branch_ohist_prefix(branch_id, user_key)?;
        let initial_after = keys::branch_ohist_key(branch_id, user_key, cutoff_gen)?;
        let found = volume::PageCursorIter::from_fetcher(
            &ohist_pfx,
            8,
            |after: Option<&[u8]>, limit: usize| {
                snap.scan_prefix(&ohist_pfx, after.or(Some(&initial_after)), limit)
            },
        )
        .visit_until(|hkey, hval| {
            let (_, hk_user, _) = keys::decode_branch_ohist_key(hkey)?;
            if hk_user == user_key {
                let resolved = match keys::decode_overlay_history_value(hval)? {
                    OverlayHistoryEntry::Live(bytes) => Some(Some(Bytes::copy_from_slice(bytes))),
                    OverlayHistoryEntry::Tombstone => Some(None),
                    OverlayHistoryEntry::Absent => None,
                };
                return Ok(std::ops::ControlFlow::Break(resolved));
            }
            Ok(std::ops::ControlFlow::Continue(()))
        })?;
        if let Some(resolved) = found {
            return Ok(resolved);
        }
    }
    let okey = keys::branch_overlay_key(branch_id, user_key)?;
    snap.get(&okey)?
        .map(keys::decode_overlay_value_owner)
        .transpose()
}

fn read_branch_state_snap(
    snap: &Snapshot,
    branch_id: &BranchId,
    base_generation: u64,
) -> Result<Option<State>> {
    if let Some(state) = snap.get_with(&keys::branch_state_key(branch_id), State::decode)? {
        return Ok(Some(state));
    }
    Ok(snap
        .get_with(
            &keys::branch_pin_key(base_generation, branch_id),
            State::decode_pin,
        )?
        .flatten())
}

/// Resolved ancestor overlay chain + base generation over an already-captured `volume::Snapshot`.
#[derive(Clone, Debug)]
pub struct View {
    pub chain: Vec<BranchId>,
    pub overlay_cutoffs: Vec<Option<u64>>,
    pub as_of_gen: u64,
}

impl View {
    /// Resolve a [`BranchSelector`] against `snap`.
    pub fn open(snap: &Snapshot, selector: &BranchSelector) -> Result<Self> {
        selector.validate()?;
        let branch_id = selector.branch_id()?.unwrap_or_else(BranchId::main);
        Self::open_branch(snap, &branch_id, Some(selector.as_of_point()))
    }

    /// Resolve a `branch_id` + optional [`AsOfPoint`] against `snap`.
    pub fn open_branch(
        snap: &Snapshot,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Self> {
        if branch_id.is_main() {
            let as_of_gen = match as_of {
                Some(point) => resolve_as_of_snapshot(snap, point)?,
                None => snap.generation(),
            };
            return Ok(Self {
                chain: Vec::new(),
                overlay_cutoffs: Vec::new(),
                as_of_gen,
            });
        }

        let mut chain = Vec::new();
        let mut overlay_cutoffs = vec![None];
        let mut cur = branch_id.clone();
        let mut root_base_gen = snap.generation();
        for depth in 0..MAX_BRANCH_DEPTH {
            let meta = get_branch_from_snapshot(snap, &cur)?;
            if meta.status == BranchStatus::Deleted {
                return Err(Error::NotFound);
            }
            if depth == 0 {
                root_base_gen = meta.base_generation;
            }
            let next_cutoff = match meta.parent_branch {
                Some(ref parent) if !parent.is_main() => {
                    read_branch_state_snap(snap, &cur, meta.base_generation)?
                        .map(|s| s.base_target_overlay_gen)
                }
                _ => None,
            };
            chain.push(meta.branch_id);
            match meta.parent_branch {
                Some(parent) if !parent.is_main() => {
                    overlay_cutoffs.push(next_cutoff);
                    cur = parent;
                }
                _ => break,
            }
            if depth + 1 == MAX_BRANCH_DEPTH {
                return Err(Error::InvalidArgument(
                    "branch parent chain exceeds maximum nesting depth".into(),
                ));
            }
        }
        let as_of_gen = match as_of {
            Some(AsOfPoint::Latest) | None => root_base_gen,
            Some(point) => resolve_as_of_snapshot(snap, point)?,
        };
        Ok(Self {
            chain,
            overlay_cutoffs,
            as_of_gen,
        })
    }

    /// Point lookup across ancestor overlays, falling back to `as_of_gen`.
    pub fn get_key(&self, snap: &Snapshot, user_key: &[u8]) -> Result<Option<Bytes>> {
        self.get_key_with_base(snap, None, user_key)
    }

    /// Point lookup across ancestor overlays, falling back to `base_snapshot` or `as_of_gen`.
    pub fn get_key_with_base(
        &self,
        snap: &Snapshot,
        base_snapshot: Option<&Snapshot>,
        user_key: &[u8],
    ) -> Result<Option<Bytes>> {
        for (idx, bid) in self.chain.iter().enumerate() {
            let cutoff = self.overlay_cutoffs.get(idx).copied().flatten();
            if let Some(resolved) = read_branch_overlay_at(snap, bid, cutoff, user_key)? {
                return Ok(resolved);
            }
        }
        read_base_at(snap, base_snapshot, self.as_of_gen, user_key)
    }

    /// Streaming k-way merged range scan across ancestor overlays, history, and base snapshot.
    pub fn scan_merged_range(
        &self,
        snap: &Snapshot,
        start_inclusive: &[u8],
        end_exclusive: Option<&[u8]>,
        after_exclusive: Option<&[u8]>,
        forward: bool,
        visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        self.scan_with_base(
            snap,
            ScanArgs {
                base_snapshot: None,
                range: ScanRange {
                    start_inclusive,
                    end_exclusive,
                    after_exclusive,
                    forward,
                },
            },
            visit,
        )
    }

    /// Streaming k-way merged range scan with an optional pinned `base_snapshot`.
    pub fn scan_with_base(
        &self,
        snap: &Snapshot,
        args: ScanArgs<'_>,
        visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        scan_merged_layers(
            snap,
            args.base_snapshot,
            &self.chain,
            &self.overlay_cutoffs,
            self.as_of_gen,
            args.range,
            visit,
        )
    }
}

/// Parameters for [`View::scan_with_base`].
#[derive(Clone, Copy)]
pub struct ScanArgs<'a> {
    pub base_snapshot: Option<&'a Snapshot>,
    pub range: ScanRange<'a>,
}

/// Zero-overhead dispatch view: `main` + `Latest` bypasses directly to `&Snapshot` (0ns).
pub enum BranchView<'a> {
    MainFast(&'a Snapshot),
    Overlay(OverlayView),
}

impl<'a> BranchView<'a> {
    /// Open a read view. When `branch_id` is `None` or `"main"` and `as_of` is `None` or `Latest`,
    /// returns [`BranchView::MainFast`] immediately with zero allocations or catalog lookups.
    pub fn open(
        store: &Arc<Store>,
        snapshot: &'a Snapshot,
        branch_id: Option<&BranchId>,
        as_of: Option<AsOfPoint>,
    ) -> Result<Self> {
        let is_main = branch_id.is_none_or(BranchId::is_main);
        let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
        if is_main && is_latest {
            return Ok(Self::MainFast(snapshot));
        }
        let target = branch_id.cloned().unwrap_or_else(BranchId::main);
        Ok(Self::Overlay(OverlayView::open(
            Arc::clone(store),
            &target,
            as_of,
        )?))
    }

    /// Point lookup across ancestor overlays, falling back to `as_of_gen`.
    pub fn get_bytes(&self, key: &[u8]) -> Result<Option<Bytes>> {
        match self {
            Self::MainFast(snap) => Ok(snap.get(key)?.map(Bytes::from_owner)),
            Self::Overlay(view) => view.get_bytes(key),
        }
    }

    /// Zero-copy point lookup passing the resolved value slice directly to `visit`.
    pub fn get_with<T>(
        &self,
        key: &[u8],
        visit: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        match self {
            Self::MainFast(snap) => snap.get_with(key, visit),
            Self::Overlay(view) => view.get_with(key, visit),
        }
    }

    /// Point lookup across fast path or branch overlay + time-travel base.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.get_bytes(key)?.map(|b| b.to_vec()))
    }

    /// Prefix scan across fast path or merged branch overlay + time-travel base.
    pub fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        match self {
            Self::MainFast(snap) => {
                let scan = snap.scan_prefix(prefix, after, limit.min(volume::tree::MAX_SCAN))?;
                Ok(scan
                    .entries
                    .iter()
                    .filter(|(k, _)| !keys::is_internal_branch_key(k))
                    .cloned()
                    .collect())
            }
            Self::Overlay(view) => view.scan_merged(prefix, after, limit),
        }
    }
}

/// Isolated COW branch & time-travel read overlay view over `volume::Store`.
#[derive(Clone)]
pub struct OverlayView {
    store: Arc<Store>,
    branch_id: BranchId,
    resolved: View,
    base_snapshot: Option<Arc<Snapshot>>,
}

impl OverlayView {
    /// Open a view for `branch_id` (optionally pinned to `as_of`).
    pub fn open(store: Arc<Store>, branch_id: &BranchId, as_of: Option<AsOfPoint>) -> Result<Self> {
        let snap = store.snapshot()?;
        let resolved = View::open_branch(&snap, branch_id, as_of)?;
        Ok(Self {
            store,
            branch_id: branch_id.clone(),
            resolved,
            base_snapshot: None,
        })
    }

    /// Attach an exact pinned base `Snapshot` matching `as_of_generation` for direct base reads.
    pub fn with_base_snapshot(mut self, base: Arc<Snapshot>) -> Result<Self> {
        if base.generation() != self.resolved.as_of_gen {
            return Err(Error::InvalidArgument(
                "base snapshot generation does not match branch as_of_generation".into(),
            ));
        }
        self.base_snapshot = Some(base);
        Ok(self)
    }

    /// Borrow the underlying `volume::Store`.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Borrow the target [`BranchId`].
    pub fn branch_id(&self) -> &BranchId {
        &self.branch_id
    }

    /// Effective `as_of` store generation pinned by this view.
    pub const fn as_of_generation(&self) -> u64 {
        self.resolved.as_of_gen
    }

    /// Ancestor branch chain ordered from leaf (`branch_id`) to root parent before `"main"`.
    pub fn parent_chain(&self) -> &[BranchId] {
        &self.resolved.chain
    }

    /// Pin one Store snapshot for a series of lookups and scans using this overlay's branch resolution.
    pub fn snapshot(&self) -> Result<OverlaySnapshot<'_>> {
        Ok(OverlaySnapshot {
            resolved: Cow::Borrowed(&self.resolved),
            base_snapshot: self.base_snapshot.as_deref(),
            snapshot: self.store.snapshot()?,
        })
    }

    /// Read `key` through the bounded parent overlay chain as zero-copy [`Bytes`].
    pub fn get_bytes(&self, key: &[u8]) -> Result<Option<Bytes>> {
        self.snapshot()?.get_bytes(key)
    }

    /// Zero-copy point lookup passing the resolved value slice directly to `visit`.
    pub fn get_with<T>(
        &self,
        key: &[u8],
        visit: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        match self.get_bytes(key)? {
            Some(bytes) => Ok(Some(visit(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Read `key` through the bounded parent overlay chain, falling back to `as_of_generation`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.get_bytes(key)?.map(|b| b.to_vec()))
    }

    /// Merged prefix scan combining parent overlay chain + historical/base snapshot.
    ///
    /// Tombstones (`0x00`) mask shadowed parent/base rows, and internal `\x82branch*` / `\x82br/`
    /// metadata keys are never returned.
    pub fn scan_merged(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.snapshot()?.scan_merged(prefix, after, limit)
    }
}

/// Point lookups and merged prefix scans through one branch resolution and one pinned Store snapshot.
pub struct OverlaySnapshot<'a> {
    resolved: Cow<'a, View>,
    base_snapshot: Option<&'a Snapshot>,
    snapshot: Snapshot,
}

impl OverlaySnapshot<'static> {
    /// Resolve `branch_id` (optionally at `as_of`) against an already-pinned Store snapshot.
    pub fn from_snapshot(
        snapshot: Snapshot,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Self> {
        let resolved = View::open_branch(&snapshot, branch_id, as_of)?;
        Ok(Self {
            resolved: Cow::Owned(resolved),
            base_snapshot: None,
            snapshot,
        })
    }

    /// Open one pinned Store snapshot and resolve `branch_id` (optionally at `as_of`) against it.
    pub fn open(store: &Store, branch_id: &BranchId, as_of: Option<AsOfPoint>) -> Result<Self> {
        Self::from_snapshot(store.snapshot()?, branch_id, as_of)
    }
}

impl OverlaySnapshot<'_> {
    /// Borrow the same Store snapshot for reads of referenced data.
    pub const fn store_snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    /// Resolve a key, including parent cutoffs and the view's historical base.
    pub fn get_bytes(&self, key: &[u8]) -> Result<Option<Bytes>> {
        self.resolved
            .get_key_with_base(&self.snapshot, self.base_snapshot, key)
    }

    /// Read `key` through the bounded parent overlay chain, falling back to `as_of_generation`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.get_bytes(key)?.map(|b| b.to_vec()))
    }

    /// Merged prefix scan combining parent overlay chain + historical/base snapshot on this pinned snapshot.
    pub fn scan_merged(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if limit == 0 || limit > MAX_MERGED_SCAN {
            return Err(Error::InvalidArgument(
                format!("scan_merged limit must be within 1..={MAX_MERGED_SCAN}").into(),
            ));
        }
        let end = keys::prefix_end(prefix);
        let mut out = Vec::with_capacity(limit.min(volume::tree::MAX_SCAN));
        self.resolved.scan_with_base(
            &self.snapshot,
            ScanArgs {
                base_snapshot: self.base_snapshot,
                range: ScanRange {
                    start_inclusive: prefix,
                    end_exclusive: end.as_deref(),
                    after_exclusive: after,
                    forward: true,
                },
            },
            |k, v| {
                out.push((k.to_vec(), v.to_vec()));
                Ok(out.len() < limit)
            },
        )?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::encode_ref;
    use std::time::Duration;
    use volume::{KvOp, Limits, device::Group};

    #[test]
    fn main_fast_get_and_branch_meta_lookup_use_get_with_over_unflushed_delta_overlay() {
        let dir = tempfile::tempdir().expect("tempdir");
        let group = Group::create_image(dir.path().join("branch-zc.img"), 16 << 20).expect("image");
        let store = Arc::new(Store::new(group, Limits::default()).expect("store"));

        // Persist base entries in the B+Tree first.
        store
            .transaction_wait(Duration::from_secs(5), |tx| {
                tx.put(b"k/base", b"base-value")?;
                tx.put(b"k/to-delete", b"will-be-deleted")?;
                Ok(())
            })
            .expect("base tx");

        // Write pure-KV updates + branch catalog metadata into the unflushed WAL delta_overlay.
        let bid = BranchId::parse("exp/overlay-meta").expect("branch id");
        let meta = BranchRef {
            branch_id: bid.clone(),
            parent_branch: None,
            scope: BranchScope::Table("events".into()),
            base_generation: store.generation().expect("gen"),
            base_timestamp_ms: 1_234,
            created_at_ms: 1_234,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: None,
        };
        let encoded_meta = encode_ref(&meta).expect("encode meta");
        let meta_key = keys::branch_meta_key(&bid);
        let corrupt_bid = BranchId::parse("exp/corrupt-meta").expect("corrupt branch id");
        let corrupt_meta_key = keys::branch_meta_key(&corrupt_bid);

        store
            .commit_kv_ops(
                &[
                    KvOp::Put(b"k/overlay-put", b"wal-value"),
                    KvOp::Put(b"k/base", b"wal-overwritten"),
                    KvOp::Delete(b"k/to-delete"),
                    KvOp::Put(&meta_key, &encoded_meta),
                    KvOp::Put(&corrupt_meta_key, b"not-gjbr01"),
                ],
                Duration::from_secs(5),
            )
            .expect("commit_kv_ops");

        let snap = store.snapshot().expect("snapshot");
        let view = BranchView::open(&store, &snap, None, None).expect("open MainFast");
        assert!(matches!(view, BranchView::MainFast(_)));

        assert_eq!(
            view.get(b"k/overlay-put").expect("overlay get"),
            Some(b"wal-value".to_vec())
        );
        assert_eq!(
            view.get(b"k/base").expect("overwritten get"),
            Some(b"wal-overwritten".to_vec())
        );
        assert_eq!(view.get(b"k/to-delete").expect("deleted get"), None);
        assert_eq!(view.get(b"k/missing").expect("missing get"), None);

        assert_eq!(
            get_branch_from_snapshot(&snap, &bid).expect("get_branch_from_snapshot"),
            meta
        );
        assert!(matches!(
            get_branch_from_snapshot(&snap, &BranchId::parse("exp/missing").unwrap()),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            get_branch_from_snapshot(&snap, &corrupt_bid),
            Err(Error::Corruption(_))
        ));
    }

    #[test]
    fn overlay_snapshot_pins_branch_resolution_scan_and_point_reads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let group =
            Group::create_image(dir.path().join("pinned-overlay.img"), 16 << 20).expect("image");
        let store = Arc::new(Store::new(group, Limits::default()).expect("store"));

        let bid = BranchId::parse("exp/pinned-snap").expect("branch id");
        let meta = BranchRef {
            branch_id: bid.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("proj".into()),
            base_generation: store.generation().expect("gen"),
            base_timestamp_ms: 1_000,
            created_at_ms: 1_000,
            overlay_key_count: 4,
            status: BranchStatus::Active,
            owner: None,
        };
        let meta_key = keys::branch_meta_key(&bid);
        let encoded_meta = encode_ref(&meta).expect("encode meta");

        let dentry_a = keys::branch_overlay_key(&bid, b"d/a").expect("dentry a");
        let dentry_b = keys::branch_overlay_key(&bid, b"d/b").expect("dentry b");
        let inode_a = keys::branch_overlay_key(&bid, b"i/1").expect("inode 1");
        let inode_b = keys::branch_overlay_key(&bid, b"i/2").expect("inode 2");
        let live_1 = keys::encode_live_value(b"1").expect("live 1");
        let live_2 = keys::encode_live_value(b"2").expect("live 2");
        let live_inode_a = keys::encode_live_value(b"alpha-v1").expect("live inode a");
        let live_inode_b = keys::encode_live_value(b"beta-v1").expect("live inode b");

        store
            .commit_kv_ops(
                &[
                    KvOp::Put(&meta_key, &encoded_meta),
                    KvOp::Put(&dentry_a, &live_1),
                    KvOp::Put(&dentry_b, &live_2),
                    KvOp::Put(&inode_a, &live_inode_a),
                    KvOp::Put(&inode_b, &live_inode_b),
                ],
                Duration::from_secs(5),
            )
            .expect("seed branch overlay");

        let pinned = OverlaySnapshot::open(&store, &bid, None).expect("open pinned snapshot");
        assert_eq!(store.activity().read_views, 1);

        // Validate scan_merged limit boundaries on OverlaySnapshot.
        assert!(matches!(
            pinned.scan_merged(b"d/", None, 0),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            pinned.scan_merged(b"d/", None, MAX_MERGED_SCAN + 1),
            Err(Error::InvalidArgument(_))
        ));

        // Interleave concurrent unlink of d/a + i/1 and rename of d/b -> d/c + i/2 mutation.
        let dentry_c = keys::branch_overlay_key(&bid, b"d/c").expect("dentry c");
        let tombstone = keys::encode_tombstone();
        let live_inode_b_renamed =
            keys::encode_live_value(b"charlie-v2").expect("live inode b renamed");
        store
            .commit_kv_ops(
                &[
                    KvOp::Put(&dentry_a, &tombstone),
                    KvOp::Put(&inode_a, &tombstone),
                    KvOp::Put(&dentry_b, &tombstone),
                    KvOp::Put(&dentry_c, &live_2),
                    KvOp::Put(&inode_b, &live_inode_b_renamed),
                ],
                Duration::from_secs(5),
            )
            .expect("mutate branch overlay");

        // The pinned snapshot still observes the coherent pre-mutation state for both scan and get.
        let scanned = pinned.scan_merged(b"d/", None, 16).expect("pinned scan");
        assert_eq!(
            scanned,
            vec![
                (b"d/a".to_vec(), b"1".to_vec()),
                (b"d/b".to_vec(), b"2".to_vec()),
            ]
        );
        assert_eq!(
            pinned.get(b"i/1").expect("pinned i/1"),
            Some(b"alpha-v1".to_vec())
        );
        assert_eq!(
            pinned.get(b"i/2").expect("pinned i/2"),
            Some(b"beta-v1".to_vec())
        );

        // A freshly opened snapshot observes the coherent post-mutation state.
        let after = OverlaySnapshot::open(&store, &bid, None).expect("open post-mutation snapshot");
        assert_eq!(
            after.scan_merged(b"d/", None, 16).expect("after scan"),
            vec![(b"d/c".to_vec(), b"2".to_vec())]
        );
        assert_eq!(after.get(b"i/1").expect("after i/1"), None);
        assert_eq!(
            after.get(b"i/2").expect("after i/2"),
            Some(b"charlie-v2".to_vec())
        );

        drop(after);
        drop(pinned);
        assert_eq!(store.activity().read_views, 0);
    }
}
