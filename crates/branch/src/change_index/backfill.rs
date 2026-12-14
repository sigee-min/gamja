use super::{is_history_index_ready, maintenance::history_maintenance_lock};
use crate::keys::{self, HistoryChangeKind, OverlayEntry};
use contracts::branch_cow::BRANCH_OBJ_PREFIX;
use model::{Error, Result};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvGuard, KvOp, Snapshot, Store, tree::MAX_SCAN};

/// Default batch size for resumable `_hist` -> `hist_gen/` backfill commits.
pub const DEFAULT_BACKFILL_BATCH: usize = 512;

/// Owned KV mutation emitted by [`plan_backfill_step`] so callers can commit through either
/// `volume::Store::commit_kv_ops` or their replicated `KvDurabilityPort`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackfillOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// One bounded atomic commit step computed by [`plan_backfill_step`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackfillPlan {
    pub ops: Vec<BackfillOp>,
    pub indexed_entries: usize,
    pub finished: bool,
}

/// Outcome of a single resumable backfill step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackfillStepReport {
    pub indexed_entries: usize,
    pub finished: bool,
    pub already_ready: bool,
}

/// Cumulative outcome of running [`backfill_history_index`] to completion.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackfillReport {
    pub batches: usize,
    pub indexed_entries: usize,
    pub already_ready: bool,
}

/// Returns `true` when a store has retained history or active branch/timestamp metadata without
/// [`keys::HIST_GEN_MARKER`] and therefore requires resumable backfill on open.
///
/// Unbranched stores with no `_hist`, no `PIN`, and no `TS` return `false` so opening them
/// performs zero extra writes.
pub fn needs_history_index_backfill(snap: &Snapshot) -> Result<bool> {
    if is_history_index_ready(snap)? {
        return Ok(false);
    }
    Ok(snap.may_contain_prefix(keys::HIST)
        || snap.may_contain_prefix(keys::PIN)
        || snap.may_contain_prefix(keys::TS)
        || snap.get_with(keys::HIST_GEN_CURSOR, |_| Ok(()))?.is_some())
}

fn decode_change_from_next_preimage(raw: &[u8]) -> Result<HistoryChangeKind> {
    match keys::decode_overlay_value(raw)? {
        OverlayEntry::Live(_) => Ok(HistoryChangeKind::Put),
        OverlayEntry::Tombstone => Ok(HistoryChangeKind::Delete),
    }
}

/// Computes the smallest generation `g` whose exact history key `hist_pfx || g.to_be_bytes()`
/// sorts strictly after `hist_pfx || rem`, or `None` when no such `u64` generation exists.
fn next_exact_version_gen_after_suffix(rem: &[u8]) -> Option<u64> {
    if rem.len() < 8 {
        // Shorter decoded user key: `rem` has `0..8` bytes, so right-padding with zeros gives the
        // smallest 8-byte big-endian generation strictly greater than `rem` (same prefix, longer).
        let mut padded = [0u8; 8];
        padded[..rem.len()].copy_from_slice(rem);
        Some(u64::from_be_bytes(padded))
    } else {
        // Longer decoded user key (`rem.len() >= 9`; `rem.len() == 8` cannot occur because
        // `decoded_uk != user_key`): any 8-byte generation with `g <= rem[..8]` sorts at or before
        // `rem`, so the first candidate strictly after `rem` is `rem[..8] + 1` (or `None` when
        // `rem[..8] == [0xFF; 8]`).
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&rem[..8]);
        u64::from_be_bytes(prefix).checked_add(1)
    }
}

fn find_next_version_change_kind(
    snap: &Snapshot,
    user_key: &[u8],
    hist_pfx: &[u8],
    first_interleaved_hk: &[u8],
) -> Result<Option<HistoryChangeKind>> {
    let mut current_hk = first_interleaved_hk.to_vec();
    loop {
        // `current_hk` starts with `hist_pfx = \x82branch_hist/<user_key>\0` and decodes to a
        // different user key (`decoded_uk != user_key`). Depending on whether `decoded_uk` is
        // shorter or longer than `user_key`, `rem = &current_hk[hist_pfx.len()..]` has either
        // fewer than 8 bytes or more than 8 bytes.
        let rem = &current_hk[hist_pfx.len()..];
        let Some(min_next_gen) = next_exact_version_gen_after_suffix(rem) else {
            return Ok(None);
        };
        let candidate = keys::branch_hist_key(user_key, min_next_gen)?;
        if let Some(kind) = snap.get_with(&candidate, decode_change_from_next_preimage)? {
            return Ok(Some(kind));
        }
        let page = snap.scan_prefix(hist_pfx, Some(&candidate), 1)?;
        let Some((next_hk, next_hv)) = page.entries.first() else {
            return Ok(None);
        };
        let (next_uk, _) = keys::decode_branch_hist_key(next_hk)?;
        if next_uk == user_key {
            return decode_change_from_next_preimage(next_hv).map(Some);
        }
        current_hk = next_hk.clone();
    }
}

fn infer_change_kind(
    snap: &Snapshot,
    user_key: &[u8],
    next_entry: Option<&(Vec<u8>, Vec<u8>)>,
) -> Result<HistoryChangeKind> {
    if let Some((next_hk, next_hv)) = next_entry {
        let (next_uk, _) = keys::decode_branch_hist_key(next_hk)?;
        if next_uk == user_key {
            return decode_change_from_next_preimage(next_hv);
        }
        // Under the legacy `\x82branch_hist/<user_key>\0<gen>` encoding, both longer user keys
        // starting with `<user_key>\0` and shorter user keys whose `\0<gen>` tail matches the
        // trailing bytes of `<user_key>\0` can sort inside `branch_hist_prefix(user_key)` before
        // a later version of `user_key`.
        let hist_pfx = keys::branch_hist_prefix(user_key)?;
        if next_hk.starts_with(&hist_pfx)
            && let Some(kind) = find_next_version_change_kind(snap, user_key, &hist_pfx, next_hk)?
        {
            return Ok(kind);
        }
    }
    if snap.get_with(user_key, |_| Ok(()))?.is_some() {
        Ok(HistoryChangeKind::Put)
    } else {
        Ok(HistoryChangeKind::Delete)
    }
}

fn finish_empty_backfill(cursor: Option<Vec<u8>>) -> BackfillPlan {
    let mut ops = Vec::with_capacity(2);
    if cursor.is_some() {
        ops.push(BackfillOp::Delete(keys::HIST_GEN_CURSOR.to_vec()));
    }
    ops.push(BackfillOp::Put(
        keys::HIST_GEN_MARKER.to_vec(),
        keys::HIST_GEN_MARKER_VALUE.to_vec(),
    ));
    BackfillPlan {
        ops,
        indexed_entries: 0,
        finished: true,
    }
}

/// Plan one bounded, crash-resumable backfill batch from `\x82branch_hist/` to `\x82branch_hgen/`.
///
/// - Returns `Ok(None)` when [`keys::HIST_GEN_MARKER`] is already set.
/// - Reconstructs missing legacy entries from the next pre-image or live snapshot state.
/// - Requires object entries to already exist because object writers stage the pair atomically.
/// - Persists [`keys::HIST_GEN_CURSOR`] atomically with intermediate batches, and deletes the
///   cursor while setting [`keys::HIST_GEN_MARKER`] atomically in the final batch.
pub fn plan_backfill_step(snap: &Snapshot, batch_limit: usize) -> Result<Option<BackfillPlan>> {
    if is_history_index_ready(snap)? {
        return Ok(None);
    }
    let cursor = snap.get_with(keys::HIST_GEN_CURSOR, |raw| Ok(raw.to_vec()))?;
    if let Some(ref c) = cursor {
        keys::decode_branch_hist_key(c)?;
    }

    let limit = batch_limit.clamp(1, MAX_SCAN.saturating_sub(1));
    if !snap.may_contain_prefix(keys::HIST) {
        return Ok(Some(finish_empty_backfill(cursor)));
    }

    let page = snap.scan_prefix(keys::HIST, cursor.as_deref(), limit.saturating_add(1))?;
    if page.entries.is_empty() {
        return Ok(Some(finish_empty_backfill(cursor)));
    }

    let has_in_page_peek = page.entries.len() > limit;
    let process_count = page.entries.len().min(limit);
    let extra_peek = if !has_in_page_peek && page.next_cursor.is_some() {
        let last_hk = &page.entries[process_count - 1].0;
        snap.scan_prefix(keys::HIST, Some(last_hk), 1)?
            .entries
            .first()
            .cloned()
    } else {
        None
    };
    let peek_entry: Option<&(Vec<u8>, Vec<u8>)> = if has_in_page_peek {
        Some(&page.entries[limit])
    } else {
        extra_peek.as_ref()
    };

    let mut ops = Vec::with_capacity(process_count + 2);
    for i in 0..process_count {
        let (hk, _) = &page.entries[i];
        let (user_key, write_gen) = keys::decode_branch_hist_key(hk)?;
        let hgk = keys::branch_hist_gen_key(write_gen, user_key)?;
        if snap.get_with(&hgk, |_| Ok(()))?.is_some() {
            continue;
        }
        if user_key.starts_with(BRANCH_OBJ_PREFIX) {
            return Err(Error::corruption(
                "object history pre-image is missing its generation index entry",
            ));
        }
        let next_entry = if i + 1 < process_count {
            Some(&page.entries[i + 1])
        } else {
            peek_entry
        };
        let change = infer_change_kind(snap, user_key, next_entry)?;
        ops.push(BackfillOp::Put(hgk, change.encode().to_vec()));
    }

    let finished = peek_entry.is_none();
    if finished {
        if cursor.is_some() {
            ops.push(BackfillOp::Delete(keys::HIST_GEN_CURSOR.to_vec()));
        }
        ops.push(BackfillOp::Put(
            keys::HIST_GEN_MARKER.to_vec(),
            keys::HIST_GEN_MARKER_VALUE.to_vec(),
        ));
    } else {
        let last_hk = page.entries[process_count - 1].0.clone();
        ops.push(BackfillOp::Put(keys::HIST_GEN_CURSOR.to_vec(), last_hk));
    }

    Ok(Some(BackfillPlan {
        ops,
        indexed_entries: process_count,
        finished,
    }))
}

fn clamp_backfill_batch_for_store(store: &Store, requested: usize) -> usize {
    // Conditional TKV1 counts both the absence assertion and the index put.
    let max_entries = store.limits().max_write_operations.saturating_sub(2) / 2;
    requested.clamp(1, max_entries.max(1).min(MAX_SCAN.saturating_sub(1)))
}

/// Execute a single resumable backfill batch against `store`, committing via `commit`.
///
/// Serialized with all history GC owners on `store` via [`history_maintenance_lock`] so concurrent
/// GC cannot delete a planned pre-image before backfill commits its index entry or ready marker.
/// The commit callback must use [`commit_backfill_ops_with`] to preserve live index entries.
pub fn backfill_history_index_step_with(
    store: &Store,
    batch_limit: usize,
    mut commit: impl FnMut(&[BackfillOp]) -> Result<()>,
) -> Result<BackfillStepReport> {
    let effective = clamp_backfill_batch_for_store(store, batch_limit);
    let hist_lock = history_maintenance_lock(store);
    let _hist_guard = hist_lock.lock();
    let snap = store.snapshot()?;
    let Some(plan) = plan_backfill_step(&snap, effective)? else {
        return Ok(BackfillStepReport {
            indexed_entries: 0,
            finished: true,
            already_ready: true,
        });
    };
    drop(snap);
    commit(&plan.ops)?;
    Ok(BackfillStepReport {
        indexed_entries: plan.indexed_entries,
        finished: plan.finished,
        already_ready: false,
    })
}

/// Run the resumable backfill to completion against `store`, committing each bounded batch via `commit`.
pub fn backfill_history_index_with(
    store: &Store,
    batch_limit: usize,
    mut commit: impl FnMut(&[BackfillOp]) -> Result<()>,
) -> Result<BackfillReport> {
    let mut report = BackfillReport::default();
    loop {
        let step = backfill_history_index_step_with(store, batch_limit, &mut commit)?;
        if step.already_ready {
            if report.batches == 0 {
                report.already_ready = true;
            }
            break;
        }
        report.batches = report.batches.saturating_add(1);
        report.indexed_entries = report.indexed_entries.saturating_add(step.indexed_entries);
        if step.finished {
            break;
        }
    }
    Ok(report)
}

/// Commit a planned batch using the caller's atomic guarded KV route. After a live writer
/// wins a guard, remove its entries and retry the remaining puts and cursor change together.
pub fn commit_backfill_ops_with(
    store: &Store,
    ops: &[BackfillOp],
    mut commit: impl FnMut(&[KvGuard<'_>], &[KvOp<'_>]) -> Result<bool>,
) -> Result<()> {
    let mut kv_ops: Vec<KvOp<'_>> = ops
        .iter()
        .map(|op| match op {
            BackfillOp::Put(k, v) => KvOp::Put(k.as_slice(), v.as_slice()),
            BackfillOp::Delete(k) => KvOp::Delete(k.as_slice()),
        })
        .collect();
    loop {
        let guards: Vec<_> = kv_ops
            .iter()
            .filter_map(|op| match *op {
                KvOp::Put(key, _) if key.starts_with(keys::HIST_GEN) => Some(KvGuard::Absent(key)),
                _ => None,
            })
            .collect();
        if commit(&guards, &kv_ops)? {
            return Ok(());
        }

        let snap = store.snapshot()?;
        let previous_len = kv_ops.len();
        let mut remaining = Vec::with_capacity(previous_len);
        for op in kv_ops {
            if let KvOp::Put(key, _) = op
                && key.starts_with(keys::HIST_GEN)
                && snap.get_with(key, |_| Ok(()))?.is_some()
            {
                continue;
            }
            remaining.push(op);
        }
        if remaining.len() == previous_len {
            return Err(Error::conflict(
                "backfill absence assertion failed without a visible index entry",
            ));
        }
        kv_ops = remaining;
    }
}

pub(crate) fn commit_backfill_ops_local(store: &Store, ops: &[BackfillOp]) -> Result<()> {
    commit_backfill_ops_with(store, ops, |guards, kv_ops| {
        store.commit_kv_ops_checked(guards, kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
    })
}

/// Execute a single resumable backfill batch directly against a local `volume::Store`.
pub fn backfill_history_index_step(
    store: &Store,
    batch_limit: usize,
) -> Result<BackfillStepReport> {
    backfill_history_index_step_with(store, batch_limit, |ops| {
        commit_backfill_ops_local(store, ops)
    })
}

/// Run the resumable backfill to completion directly against a local `volume::Store`.
pub fn backfill_history_index(store: &Store, batch_limit: usize) -> Result<BackfillReport> {
    backfill_history_index_with(store, batch_limit, |ops| {
        commit_backfill_ops_local(store, ops)
    })
}
