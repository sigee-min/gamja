use super::maintenance::history_maintenance_lock;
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

// Old prefixes are migration inputs only. Their first remaining row is
// the durable cursor, including when a v1 generation index is already ready.
pub(super) fn pending_prefix(snap: &Snapshot) -> Result<Option<&'static [u8]>> {
    for prefix in [keys::LEGACY_HIST, keys::LEGACY_OHIST] {
        if snap.may_contain_prefix(prefix) && !snap.scan_prefix(prefix, None, 1)?.entries.is_empty()
        {
            return Ok(Some(prefix));
        }
    }
    Ok(None)
}

pub fn require_ordered_history(snap: &Snapshot) -> Result<()> {
    if pending_prefix(snap)?.is_some() {
        return Err(super::branch_history_index_pending());
    }
    Ok(())
}

fn migrate(snap: &Snapshot, prefix: &[u8]) -> Result<BackfillPlan> {
    // Values can approach the write budget individually. Move one
    // preimage and invalidate any old index cursor in a single commit.
    let (old, value) = snap
        .scan_prefix(prefix, None, 1)?
        .entries
        .first()
        .cloned()
        .ok_or_else(|| Error::corruption("missing migration row"))?;
    let bad = || Error::corruption("invalid old history key");
    let rest = &old[prefix.len()..];
    let (raw, version) = rest.split_at(rest.len().checked_sub(9).ok_or_else(bad)?);
    let generation = model::binary::read_u64_be(version.strip_prefix(&[0]).ok_or_else(bad)?)?;
    let key = if prefix == keys::LEGACY_HIST {
        keys::branch_hist_key(raw, generation)?
    } else {
        let (id, key) = keys::split_overlay_owner(raw)?;
        keys::branch_ohist_key(&id, key, generation)?
    };
    if snap.get_with(&key, |_| Ok(()))?.is_some() {
        return Err(Error::corruption("duplicate history migration destination"));
    }
    let mut ops = vec![BackfillOp::Put(key, value), BackfillOp::Delete(old)];
    if snap.get_with(keys::HIST_GEN_CURSOR, |_| Ok(()))?.is_some() {
        ops.push(BackfillOp::Delete(keys::HIST_GEN_CURSOR.to_vec()))
    }
    Ok(BackfillPlan {
        ops,
        indexed_entries: 0,
        finished: false,
    })
}

/// Returns `true` when a store has retained history or active branch/timestamp metadata without
/// [`keys::HIST_GEN_MARKER`] and therefore requires resumable backfill on open.
///
/// Unbranched stores with no `_hist`, no `PIN`, and no `TS` return `false` so opening them
/// performs zero extra writes.
pub fn needs_history_index_backfill(snap: &Snapshot) -> Result<bool> {
    if pending_prefix(snap)?.is_some() {
        return Ok(true);
    }
    if super::marker_ready(snap)? {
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

/// Plan one bounded, crash-resumable backfill batch from `\x82branch_hi2/` to `\x82branch_hgen/`.
///
/// - Returns `Ok(None)` when [`keys::HIST_GEN_MARKER`] is already set.
/// - Reconstructs missing legacy entries from the next pre-image or live snapshot state.
/// - Requires object entries to already exist because object writers stage the pair atomically.
/// - Persists [`keys::HIST_GEN_CURSOR`] atomically with intermediate batches, and deletes the
///   cursor while setting [`keys::HIST_GEN_MARKER`] atomically in the final batch.
pub fn plan_backfill_step(snap: &Snapshot, batch_limit: usize) -> Result<Option<BackfillPlan>> {
    let ready = super::marker_ready(snap)?;
    if let Some(prefix) = pending_prefix(snap)? {
        return migrate(snap, prefix).map(Some);
    }
    if ready {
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
        let hgk = keys::branch_hist_gen_key(write_gen, &user_key)?;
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
        let change = infer_change_kind(snap, &user_key, next_entry)?;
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
                KvOp::Put(key, _)
                    if [keys::HIST_GEN, keys::HIST, keys::OHIST]
                        .iter()
                        .any(|p| key.starts_with(p)) =>
                {
                    Some(KvGuard::Absent(key))
                }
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
