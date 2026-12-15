//! Read, prefix-scan, and atomic WAL commit operations over canonical `crates/branch` views.

use super::{
    RDB_COMMIT_SEQ_KEY, StoreCommitGuard, read_branch_state_snap, read_main_last_gen_snap,
    read_persisted_commit_seq_snap,
};
use crate::storage::{keys::is_rdb_row_key, tuple::collect_toast_ptrs_raw};
use branch::{BranchView, View, keys as bkeys, pin_cache_for_store};
use contracts::{
    branch::{AsOfPoint, BranchId},
    slab::ExtentPtr,
    storage::KvDurabilityPort,
};
use model::{Error, Result, time::now_ms};
use std::{ops::ControlFlow, sync::Arc};
use volume::{KvOp, Snapshot, Store};

/// Clamp an RDB `AS OF SYSTEM TIME` generation to `Latest` when it is at or beyond the latest
/// known store/branch generation (preserving SQL `AS OF SYSTEM TIME <large_seq>` semantics while
/// keeping `crates/branch::View::open_branch` strict for direct branch API callers).
fn clamp_rdb_as_of(snapshot: &Snapshot, as_of: Option<AsOfPoint>) -> Result<Option<AsOfPoint>> {
    match as_of {
        Some(AsOfPoint::TimestampMs(ms)) => Ok(Some(AsOfPoint::Generation(
            super::timestamp_sequence(snapshot, ms)?,
        ))),
        Some(AsOfPoint::Generation(g)) => {
            let latest = read_main_last_gen_snap(snapshot)?
                .max(read_persisted_commit_seq_snap(snapshot)?)
                .max(snapshot.generation());
            if g >= latest || !snapshot.may_contain_prefix(bkeys::HIST) {
                Ok(Some(AsOfPoint::Latest))
            } else {
                Ok(Some(AsOfPoint::Generation(g)))
            }
        }
        other => Ok(other),
    }
}

/// Read a single key through optional COW branch overlay + `as_of` history via `crates/branch`.
pub fn read_key(
    store: &Arc<Store>,
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    let as_of = clamp_rdb_as_of(snapshot, as_of)?;
    let is_main = branch_name.is_none();
    let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
    if is_main && is_latest {
        let view = BranchView::open(store, snapshot, None, None)?;
        return view.get_with(key, |bytes| Ok(bytes.to_vec()));
    }
    let bid = match branch_name {
        Some(name) => BranchId::parse(name)?,
        None => BranchId::main(),
    };
    let view = View::open_branch(snapshot, &bid, as_of)?;
    Ok(view.get_key(snapshot, key)?.map(|b| b.to_vec()))
}

/// Bounds for a streaming ordered KV range scan.
#[derive(Clone, Copy, Debug)]
pub struct RangeScanSpec<'a> {
    pub branch_name: Option<&'a str>,
    pub as_of: Option<AsOfPoint>,
    pub start_key: &'a [u8],
    pub start_inclusive: bool,
    pub end_key: Option<&'a [u8]>,
    pub end_inclusive: bool,
    pub page_size: usize,
}

fn in_upper_bound(key: &[u8], end: Option<&[u8]>, inclusive: bool) -> bool {
    match end {
        None => true,
        Some(bound) if inclusive => key <= bound,
        Some(bound) => key < bound,
    }
}

/// Stream all KV entries matching `prefix` via `volume::Snapshot::scan_prefix_iter`
/// (or `crates/branch::View::scan_merged_range` for COW branches / time travel),
/// terminating immediately when `visit` returns `ControlFlow::Break(())`.
pub fn visit_prefix_stream(
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    prefix: &[u8],
    page_size: usize,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<()>>,
) -> Result<()> {
    let as_of = clamp_rdb_as_of(snapshot, as_of)?;
    let is_main = branch_name.is_none();
    let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
    if is_main && is_latest {
        let mut iter = snapshot.scan_prefix_iter(prefix, page_size);
        let _ = iter.visit_until(|k, v| visit(k, v))?;
        return Ok(());
    }

    let bid = match branch_name {
        Some(name) => BranchId::parse(name)?,
        None => BranchId::main(),
    };
    let view = View::open_branch(snapshot, &bid, as_of)?;
    let end = bkeys::prefix_end(prefix);
    view.scan_merged_range(snapshot, prefix, end.as_deref(), None, true, |k, v| {
        Ok(matches!(visit(k, v)?, ControlFlow::Continue(())))
    })
}

/// Stream KV entries in `[start_key, end_key]` (respecting inclusive/exclusive flags) in
/// ascending key order, terminating immediately when `visit` returns `ControlFlow::Break(())`.
pub fn visit_range_stream(
    snapshot: &Snapshot,
    spec: RangeScanSpec<'_>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<()>>,
) -> Result<()> {
    let as_of = clamp_rdb_as_of(snapshot, spec.as_of)?;
    let is_main = spec.branch_name.is_none();
    let is_latest = as_of.is_none_or(AsOfPoint::is_latest);
    if is_main && is_latest {
        if spec.start_inclusive {
            if !in_upper_bound(spec.start_key, spec.end_key, spec.end_inclusive) {
                return Ok(());
            }
            if let Some(ControlFlow::Break(())) =
                snapshot.get_with(spec.start_key, |v| visit(spec.start_key, v))?
            {
                return Ok(());
            }
        }
        let limit = spec.page_size.clamp(1, volume::tree::MAX_SCAN);
        let mut cursor = spec.start_key.to_vec();
        loop {
            let page = snapshot.scan(Some(cursor.as_slice()), limit)?;
            if page.entries.is_empty() {
                break;
            }
            for (k, v) in &page.entries {
                if !in_upper_bound(k, spec.end_key, spec.end_inclusive) {
                    return Ok(());
                }
                if matches!(visit(k, v)?, ControlFlow::Break(())) {
                    return Ok(());
                }
            }
            match page.next_cursor.as_ref() {
                Some(next) if next.as_slice() > cursor.as_slice() => cursor = next.clone(),
                Some(_) => {
                    return Err(Error::Corruption("non-advancing range scan cursor".into()));
                }
                None => break,
            }
        }
        return Ok(());
    }

    let bid = match spec.branch_name {
        Some(name) => BranchId::parse(name)?,
        None => BranchId::main(),
    };
    let view = View::open_branch(snapshot, &bid, as_of)?;
    let end_excl = match (spec.end_key, spec.end_inclusive) {
        (Some(e), false) => Some(e.to_vec()),
        (Some(e), true) => bkeys::prefix_end(e),
        (None, _) => None,
    };
    let after_excl = if spec.start_inclusive {
        None
    } else {
        Some(spec.start_key)
    };
    view.scan_merged_range(
        snapshot,
        spec.start_key,
        end_excl.as_deref(),
        after_excl,
        true,
        |k, v| {
            if !spec.start_inclusive && k <= spec.start_key {
                return Ok(true);
            }
            if !in_upper_bound(k, spec.end_key, spec.end_inclusive) {
                return Ok(false);
            }
            Ok(matches!(visit(k, v)?, ControlFlow::Continue(())))
        },
    )
}

/// Scan all keys matching `prefix` through optional COW branch overlay + `as_of` history via `crates/branch`.
pub fn scan_prefix_all(
    _store: &Arc<Store>,
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    prefix: &[u8],
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    visit_prefix_stream(
        snapshot,
        branch_name,
        as_of,
        prefix,
        volume::tree::MAX_SCAN,
        |k, v| {
            out.push((k.to_vec(), v.to_vec()));
            Ok(ControlFlow::Continue(()))
        },
    )?;
    Ok(out)
}

/// A logical KV mutation to be committed to either the main trunk (with pin-gated COW history)
/// or a COW branch overlay via `Store::commit_kv_ops`.
#[derive(Clone, Debug)]
pub enum LogicalMutation {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// Post-commit TOAST ownership outcome returned by [`commit_branch_mutations_locked`].
#[derive(Clone, Debug, Default)]
pub struct CommitOutcome {
    /// Previously committed TOAST `ExtentPtr`s that are now unreferenced (not retained by any
    /// active branch pin or parent overlay) and safe to release via `SlabPort::release_batch`.
    pub retired_toast_to_release: Vec<ExtentPtr>,
    pub(crate) published: std::collections::HashSet<[u8; 32]>,
}

/// Typed request for an atomic, store-serialized RDB branch/trunk mutation batch.
pub struct BranchCommitRequest<'a> {
    pub store: &'a Arc<Store>,
    pub durability: &'a dyn KvDurabilityPort,
    pub scope_id: u64,
    pub branch_name: Option<&'a str>,
    pub commit_seq: u64,
    pub mutations: &'a [LogicalMutation],
    pub outbox_records: &'a [(Vec<u8>, Vec<u8>)],
}

/// Atomically commit `req.mutations`, strictly monotonic `RDB_COMMIT_SEQ_KEY`, and any
/// transactional `req.outbox_records` through shard-scoped [`KvDurabilityPort`] (`TKV1`) while
/// holding the authoritative per-store [`StoreCommitGuard`].
pub fn commit_branch_mutations_locked(
    guard: &StoreCommitGuard<'_>,
    req: BranchCommitRequest<'_>,
) -> Result<CommitOutcome> {
    commit_at(guard, req, now_ms(), CommitMode::Ddl)
}

pub(crate) enum CommitMode<'a> {
    Transaction,
    Ddl,
    Reclaim(&'a mut super::ReclaimPage),
}

pub(crate) fn commit_at(
    guard: &StoreCommitGuard<'_>,
    req: BranchCommitRequest<'_>,
    ts_ms: u64,
    mut mode: CommitMode<'_>,
) -> Result<CommitOutcome> {
    if req.mutations.is_empty() && req.outbox_records.is_empty() {
        return Ok(CommitOutcome::default());
    }
    if guard.store_id() != req.store.id() {
        return Err(Error::conflict(
            "StoreCommitGuard store_id mismatch during RDB branch commit",
        ));
    }
    let pre_snap = req.store.snapshot()?;
    let prev_seq =
        read_persisted_commit_seq_snap(&pre_snap)?.max(read_main_last_gen_snap(&pre_snap)?);
    if req.commit_seq <= prev_seq {
        return Err(Error::conflict(format!(
            "non-monotonic RDB commit_seq {} <= persisted {}",
            req.commit_seq, prev_seq
        )));
    }

    let mut owned_ops: Vec<(Vec<u8>, Option<Vec<u8>>)> =
        Vec::with_capacity(req.mutations.len() * 2 + req.outbox_records.len() + 3);
    let mut toast = super::toast::ToastBatch::default();

    if let Some(bname) = req.branch_name {
        let bid = BranchId::parse(bname)?;
        let meta = branch::view::get_branch_from_snapshot(&pre_snap, &bid)?;
        if meta.status != contracts::branch::BranchStatus::Active
            || !matches!(meta.scope, contracts::branch::BranchScope::Database(_))
        {
            return Err(Error::conflict("inactive RDB branch"));
        }
        let has_child = branch::view::needs_overlay_history(&pre_snap, &bid)?;
        let mut state = read_branch_state_snap(&pre_snap, &bid)?;
        let overlay_gen =
            contracts::branch_cow::next_history_generation(0, state.last_overlay_gen)?
                .max(req.commit_seq);
        for m in req.mutations {
            let key = match m {
                LogicalMutation::Put(k, _) | LogicalMutation::Delete(k) => k,
            };
            let okey = bkeys::branch_overlay_key(&bid, key)?;
            let prev_overlay = pre_snap.get_with(&okey, |v| Ok(v.to_vec()))?;
            let old = match prev_overlay
                .as_deref()
                .map(bkeys::decode_overlay_value)
                .transpose()?
            {
                Some(bkeys::OverlayEntry::Live(raw)) => Some(raw),
                _ => None,
            };
            toast.stage(&okey, m, old, has_child)?;
            // Overlay edit, optional pre-image, branch state and commit sequence.
            if let CommitMode::Reclaim(page) = &mut mode
                && !page.admit(
                    req.store,
                    owned_ops.len() + 3 + usize::from(has_child),
                    &mut toast.retire,
                )?
            {
                break;
            }
            if has_child {
                let ohist_key = bkeys::branch_ohist_key(&bid, key, overlay_gen)?;
                let ohist_val = match prev_overlay {
                    Some(raw) => raw,
                    None => bkeys::encode_absent().to_vec(),
                };
                owned_ops.push((ohist_key, Some(ohist_val)));
            }
            match m {
                LogicalMutation::Put(_, v) => {
                    owned_ops.push((okey, Some(bkeys::encode_live_value(v)?)));
                }
                LogicalMutation::Delete(_) => {
                    owned_ops.push((okey, Some(bkeys::encode_tombstone().to_vec())));
                }
            }
        }
        state.last_overlay_gen = overlay_gen;
        owned_ops.push((bkeys::branch_state_key(&bid), Some(state.encode().to_vec())));
    } else if !req.mutations.is_empty() {
        let pin_cache = pin_cache_for_store(req.store.id());
        let pins_active = pin_cache.has_any_pins_snap(&pre_snap)?;
        let stamp_marker = pins_active && branch::should_stamp_ready_marker(&pre_snap)?;
        for m in req.mutations {
            let (key, change) = match m {
                LogicalMutation::Put(k, _) => (k, bkeys::HistoryChangeKind::Put),
                LogicalMutation::Delete(k) => (k, bkeys::HistoryChangeKind::Delete),
            };
            let prev = pre_snap.get_with(key, |v| Ok(v.to_vec()))?;
            toast.stage(key, m, prev.as_deref(), pins_active)?;
            // Main edit and commit sequence. Pinned writes also publish the
            // history pair, timestamp, main generation and optional marker.
            if let CommitMode::Reclaim(page) = &mut mode
                && !page.admit(
                    req.store,
                    owned_ops.len() + 2 + 4 * usize::from(pins_active) + usize::from(stamp_marker),
                    &mut toast.retire,
                )?
            {
                break;
            }
            if pins_active {
                let (hist_key, hist_gen_key) = bkeys::branch_hist_pair_keys(key, req.commit_seq)?;
                let hist_val = match prev {
                    Some(old) => bkeys::encode_live_value(&old)?,
                    None => bkeys::encode_tombstone().to_vec(),
                };
                owned_ops.push((hist_key, Some(hist_val)));
                owned_ops.push((hist_gen_key, Some(change.encode().to_vec())));
            }
            match m {
                LogicalMutation::Put(k, v) => owned_ops.push((k.clone(), Some(v.clone()))),
                LogicalMutation::Delete(k) => owned_ops.push((k.clone(), None)),
            }
        }
        if pins_active {
            let ts_key = super::timestamp_key(ts_ms, req.commit_seq);
            owned_ops.push((ts_key, Some(req.commit_seq.to_be_bytes().to_vec())));
            let prev_main = read_main_last_gen_snap(&pre_snap)?;
            if req.commit_seq > prev_main {
                owned_ops.push((
                    bkeys::MAIN_LAST_GEN.to_vec(),
                    Some(req.commit_seq.to_be_bytes().to_vec()),
                ));
            }
            if stamp_marker {
                owned_ops.push((
                    bkeys::HIST_GEN_MARKER.to_vec(),
                    Some(bkeys::HIST_GEN_MARKER_VALUE.to_vec()),
                ));
            }
        }
    }

    if let CommitMode::Reclaim(page) = &mode
        && let Some((key, _)) = &page.checkpoint
    {
        owned_ops.push((key.clone(), Some(req.commit_seq.to_be_bytes().to_vec())));
    }
    owned_ops.push((
        RDB_COMMIT_SEQ_KEY.to_vec(),
        Some(req.commit_seq.to_be_bytes().to_vec()),
    ));

    for (outbox_key, outbox_val) in req.outbox_records {
        owned_ops.push((outbox_key.clone(), Some(outbox_val.clone())));
    }

    let kv_ops: Vec<KvOp<'_>> = owned_ops
        .iter()
        .map(|(k, v)| match v {
            Some(bytes) => KvOp::Put(k.as_slice(), bytes.as_slice()),
            None => KvOp::Delete(k.as_slice()),
        })
        .collect();
    toast.commit(
        &req,
        &pre_snap,
        &kv_ops,
        !matches!(mode, CommitMode::Transaction),
        match mode {
            CommitMode::Reclaim(page) => page.checkpoint.as_ref().map(|x| x.1),
            _ => None,
        },
    )
}

/// Multiset difference `committed_allocs \ live_in_writes`: releases any TOAST extent allocated
/// earlier in a transaction that was subsequently overwritten or deleted before `COMMIT`.
pub(crate) fn superseded_intra_tx_toast(
    writes: &std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    committed_allocs: &[ExtentPtr],
) -> Result<Vec<ExtentPtr>> {
    let mut live_counts: std::collections::HashMap<ExtentPtr, usize> =
        std::collections::HashMap::new();
    for (k, v) in writes {
        if is_rdb_row_key(k)
            && let Some(raw) = v.as_deref()
        {
            for ptr in collect_toast_ptrs_raw(raw)? {
                *live_counts.entry(ptr).or_insert(0) += 1;
            }
        }
    }
    let mut superseded = Vec::new();
    for &ptr in committed_allocs {
        if let Some(cnt) = live_counts.get_mut(&ptr)
            && *cnt > 0
        {
            *cnt -= 1;
        } else {
            superseded.push(ptr);
        }
    }
    Ok(superseded)
}
