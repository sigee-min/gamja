//! Read, prefix-scan, and atomic WAL commit operations over canonical `crates/branch` views.

use super::{
    RDB_COMMIT_SEQ_KEY, StoreCommitGuard, read_branch_state_snap, read_main_last_gen_snap,
    read_persisted_commit_seq_snap,
};
use crate::storage::{keys::is_rdb_row_key, tuple::collect_toast_ptrs_raw};
use branch::{View, keys as bkeys, pin_cache_for_store};
use contracts::{
    branch::{AsOfPoint, BranchId},
    slab::ExtentPtr,
    storage::KvDurabilityPort,
};
use model::{Error, Result, time::now_ms};
use std::{ops::ControlFlow, sync::Arc};
use volume::{KvOp, Snapshot, Store};

/// Clamp SQL `AS OF SYSTEM TIME` generation to `Latest` when at or beyond the latest
/// known store/branch generation.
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

fn open_overlay_view(
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
) -> Result<Option<View>> {
    let as_of = clamp_rdb_as_of(snapshot, as_of)?;
    if branch_name.is_none() && as_of.is_none_or(AsOfPoint::is_latest) {
        return Ok(None);
    }
    let bid = match branch_name {
        Some(name) => BranchId::parse(name)?,
        None => BranchId::main(),
    };
    Ok(Some(View::open_branch(snapshot, &bid, as_of)?))
}

/// Read a single key through optional COW branch overlay + `as_of` history via `crates/branch`.
pub fn read_key(
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    if let Some(view) = open_overlay_view(snapshot, branch_name, as_of)? {
        return Ok(view.get_key(snapshot, key)?.map(|b| b.to_vec()));
    }
    snapshot.get_with(key, |bytes| Ok(bytes.to_vec()))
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

/// Bounded raw-snapshot ordered traversal for prefix or range bounds,
/// enforcing cursor monotonicity and supporting optional forward cursor seeks.
pub(super) fn visit_raw_ordered(
    snap: &Snapshot,
    prefix: Option<&[u8]>,
    after: Option<&[u8]>,
    end: Option<(&[u8], bool)>,
    page_size: usize,
    mut visit: impl FnMut(&[u8], &[u8], &mut Option<Vec<u8>>) -> Result<bool>,
) -> Result<()> {
    if prefix.is_some_and(|p| !snap.may_contain_prefix(p)) {
        return Ok(());
    }
    let limit = page_size.clamp(1, volume::tree::MAX_SCAN);
    let mut cursor = after.map(ToOwned::to_owned);
    loop {
        let page = match prefix {
            Some(p) => snap.scan_prefix(p, cursor.as_deref(), limit)?,
            None => snap.scan(cursor.as_deref(), limit)?,
        };
        if page.entries.is_empty() {
            return Ok(());
        }
        let page_start = cursor.clone();
        for (k, v) in &page.entries {
            if let Some((bound, inclusive)) = end
                && !in_upper_bound(k, Some(bound), inclusive)
            {
                return Ok(());
            }
            if cursor.as_deref().is_some_and(|prev| prev >= k.as_slice()) {
                continue;
            }
            cursor = Some(k.clone());
            if !visit(k, v, &mut cursor)? {
                return Ok(());
            }
        }
        if page.next_cursor.is_none() {
            return Ok(());
        }
        if cursor.as_deref() <= page_start.as_deref() {
            return Err(Error::Corruption("non-advancing scan cursor".into()));
        }
    }
}

pub(crate) fn visit_raw_prefix(
    snap: &Snapshot,
    prefix: &[u8],
    page_size: usize,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    visit_raw_ordered(snap, Some(prefix), None, None, page_size, |k, v, _| {
        visit(k, v)?;
        Ok(true)
    })
}

/// Stream all KV entries matching `prefix`, terminating immediately on `ControlFlow::Break(())`.
pub fn visit_prefix_stream(
    snapshot: &Snapshot,
    branch_name: Option<&str>,
    as_of: Option<AsOfPoint>,
    prefix: &[u8],
    page_size: usize,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<()>>,
) -> Result<()> {
    if let Some(view) = open_overlay_view(snapshot, branch_name, as_of)? {
        let end = bkeys::prefix_end(prefix);
        return view.scan_merged_range(snapshot, prefix, end.as_deref(), None, true, |k, v| {
            Ok(matches!(visit(k, v)?, ControlFlow::Continue(())))
        });
    }
    visit_raw_ordered(snapshot, Some(prefix), None, None, page_size, |k, v, _| {
        Ok(matches!(visit(k, v)?, ControlFlow::Continue(())))
    })
}

/// Stream KV entries in `[start_key, end_key]` (respecting inclusive/exclusive flags) in
/// ascending key order, terminating immediately on `ControlFlow::Break(())`.
pub fn visit_range_stream(
    snapshot: &Snapshot,
    spec: RangeScanSpec<'_>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<ControlFlow<()>>,
) -> Result<()> {
    if let Some(view) = open_overlay_view(snapshot, spec.branch_name, spec.as_of)? {
        let end_excl = match (spec.end_key, spec.end_inclusive) {
            (Some(e), false) => Some(e.to_vec()),
            (Some(e), true) => bkeys::prefix_end(e),
            (None, _) => None,
        };
        let after = (!spec.start_inclusive).then_some(spec.start_key);
        return view.scan_merged_range(
            snapshot,
            spec.start_key,
            end_excl.as_deref(),
            after,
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
        );
    }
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
    visit_raw_ordered(
        snapshot,
        None,
        Some(spec.start_key),
        spec.end_key.map(|e| (e, spec.end_inclusive)),
        spec.page_size,
        |k, v, _| Ok(matches!(visit(k, v)?, ControlFlow::Continue(()))),
    )
}

/// Scan all keys matching `prefix` through optional COW branch overlay + `as_of` history.
pub fn scan_prefix_all(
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

/// A logical KV mutation to be committed to either the main trunk or a COW branch overlay.
#[derive(Clone, Debug)]
pub enum LogicalMutation {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

impl LogicalMutation {
    pub(super) fn key(&self) -> &[u8] {
        match self {
            Self::Put(k, _) | Self::Delete(k) => k,
        }
    }
}

/// Post-commit TOAST ownership outcome returned by [`commit_branch_mutations_locked`].
#[derive(Clone, Debug, Default)]
pub struct CommitOutcome {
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
/// transactional `req.outbox_records` while holding the per-store [`StoreCommitGuard`].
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
            let key = m.key();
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
                let ohist_val = prev_overlay.unwrap_or_else(|| bkeys::encode_absent().to_vec());
                owned_ops.push((
                    bkeys::branch_ohist_key(&bid, key, overlay_gen)?,
                    Some(ohist_val),
                ));
            }
            let encoded = match m {
                LogicalMutation::Put(_, v) => bkeys::encode_live_value(v)?,
                LogicalMutation::Delete(_) => bkeys::encode_tombstone().to_vec(),
            };
            owned_ops.push((okey, Some(encoded)));
        }
        state.last_overlay_gen = overlay_gen;
        owned_ops.push((bkeys::branch_state_key(&bid), Some(state.encode().to_vec())));
    } else if !req.mutations.is_empty() {
        let pins_active = pin_cache_for_store(req.store.id()).has_any_pins_snap(&pre_snap)?;
        let stamp_marker = pins_active && branch::should_stamp_ready_marker(&pre_snap)?;
        for m in req.mutations {
            let (key, change) = match m {
                LogicalMutation::Put(k, _) => (k, bkeys::HistoryChangeKind::Put),
                LogicalMutation::Delete(k) => (k, bkeys::HistoryChangeKind::Delete),
            };
            let prev = pre_snap.get_with(key, |v| Ok(v.to_vec()))?;
            toast.stage(key, m, prev.as_deref(), pins_active)?;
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
            let seq_be = req.commit_seq.to_be_bytes().to_vec();
            owned_ops.push((
                super::timestamp_key(ts_ms, req.commit_seq),
                Some(seq_be.clone()),
            ));
            if req.commit_seq > read_main_last_gen_snap(&pre_snap)? {
                owned_ops.push((bkeys::MAIN_LAST_GEN.to_vec(), Some(seq_be)));
            }
            if stamp_marker {
                owned_ops.push((
                    bkeys::HIST_GEN_MARKER.to_vec(),
                    Some(bkeys::HIST_GEN_MARKER_VALUE.to_vec()),
                ));
            }
        }
    }

    let stamp_numeric_format = !req.mutations.is_empty()
        && !matches!(mode, CommitMode::Reclaim(_))
        && crate::storage::key_format::should_stamp_numeric_key_format(&pre_snap)?;
    let seq_be = req.commit_seq.to_be_bytes().to_vec();
    if let CommitMode::Reclaim(page) = &mode
        && let Some((key, _)) = &page.checkpoint
    {
        owned_ops.push((key.clone(), Some(seq_be.clone())));
    }
    if stamp_numeric_format {
        owned_ops.push((
            crate::storage::key_format::RDB_NUMERIC_KEY_FORMAT_KEY.to_vec(),
            Some(crate::storage::key_format::RDB_NUMERIC_KEY_FORMAT_VALUE.to_vec()),
        ));
    }
    owned_ops.push((RDB_COMMIT_SEQ_KEY.to_vec(), Some(seq_be)));
    owned_ops.extend(
        req.outbox_records
            .iter()
            .map(|(k, v)| (k.clone(), Some(v.clone()))),
    );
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
