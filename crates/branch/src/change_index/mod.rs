#![forbid(unsafe_code)]
//! Generation-ordered branch history change index (`\x82branch_hgen/`):
//! - Single canonical drift enumeration API ([`changed_since`] / [`changed_since_counted`])
//! - Atomic `_hist` + `hist_gen/` GC pruning in lockstep

mod prune;

use crate::keys::{self, HistoryChangeKind};
pub use crate::pin_cache::{
    HistoryMaintenanceGuard, HistoryMaintenanceLock, history_maintenance_lock,
};
use model::{Error, Result};
use std::borrow::Cow;
use volume::{Snapshot, tree::MAX_SCAN};

pub use prune::{
    DEFAULT_PRUNE_BATCH, PruneOwner, PrunePlan, is_rdb_owned_history_key, plan_prune_history_batch,
    prune_history_through_with, prune_history_with, prune_unpinned_history,
    prune_unretained_history_with,
};

/// Return the lowest generation retained by a live history pin.
pub fn min_active_pin_generation(snap: &Snapshot) -> Result<Option<u64>> {
    min_active_pin_generation_at(snap, model::time::now_ms())
}

/// Use the catalog's expiry instant throughout a maintenance pass.
pub fn min_active_pin_generation_at(snap: &Snapshot, now_ms: u64) -> Result<Option<u64>> {
    pin_floor(snap, now_ms, |_| Ok(()))
}

fn pin_floor(
    snap: &Snapshot,
    now_ms: u64,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let mut min: Option<u64> = None;
    crate::history_pins::visit_history_pins_with_expiry(
        snap,
        now_ms,
        |generation| {
            min = Some(min.map_or(generation, |current| current.min(generation)));
            Ok(())
        },
        expired,
    )?;
    Ok(min)
}

/// Return the lowest generation referenced by any retained timestamp (`\x82branch_ts/`).
pub fn min_retained_timestamp_generation(snap: &Snapshot) -> Result<Option<u64>> {
    let mut min_gen: Option<u64> = None;
    snap.scan_prefix_iter(keys::TS, MAX_SCAN).visit(|key, _| {
        let (_, gen_num) = keys::decode_branch_ts_key(key)?;
        min_gen = Some(min_gen.map_or(gen_num, |cur| cur.min(gen_num)));
        Ok(())
    })?;
    Ok(min_gen)
}

/// Return the lowest generation retained by a live history pin or a recorded timestamp.
pub fn min_retained_history_generation(snap: &Snapshot, now_ms: u64) -> Result<Option<u64>> {
    retained_history_floor(snap, now_ms, |_| Ok(()))
}

/// Resolve the same floor while collecting expired keys for the catalog owner.
pub fn retained_history_floor(
    snap: &Snapshot,
    now_ms: u64,
    expired: impl FnMut(&[u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let min_pin = pin_floor(snap, now_ms, expired)?;
    let min_ts = min_retained_timestamp_generation(snap)?;
    Ok(match (min_pin, min_ts) {
        (Some(p), Some(t)) => Some(p.min(t)),
        (Some(p), None) => Some(p),
        (None, Some(t)) => Some(t),
        (None, None) => None,
    })
}

/// Canonical retryable error detail for [`BranchHistoryIndexPending`].
pub const BRANCH_HISTORY_INDEX_PENDING_MSG: &str =
    "BranchHistoryIndexPending: branch history generation index is incomplete";

/// Maximum entries returned by a single [`changed_since`] scan page.
pub const MAX_CHANGE_SCAN_LIMIT: usize = MAX_SCAN;

/// Typed domain error marker returned fail-closed by [`changed_since`] until the durable
/// [`keys::HIST_GEN_MARKER`] is committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchHistoryIndexPending;

impl From<BranchHistoryIndexPending> for Error {
    fn from(_: BranchHistoryIndexPending) -> Self {
        Error::ResourceExhausted(Cow::Borrowed(BRANCH_HISTORY_INDEX_PENDING_MSG))
    }
}

/// Construct the canonical retryable `BranchHistoryIndexPending` error (`Error::ResourceExhausted`,
/// HTTP 429 / RPC 503 / `is_backpressure() == true`).
pub fn branch_history_index_pending() -> Error {
    Error::from(BranchHistoryIndexPending)
}

/// Returns `true` when `err` is the canonical retryable [`BranchHistoryIndexPending`] error.
pub fn is_branch_history_index_pending(err: &Error) -> bool {
    matches!(
        err,
        Error::ResourceExhausted(msg) if msg.as_ref() == BRANCH_HISTORY_INDEX_PENDING_MSG
    )
}

/// One generation-ordered main-trunk drift entry returned by [`changed_since`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeEntry {
    pub generation: u64,
    pub key: Vec<u8>,
    pub change: HistoryChangeKind,
}

/// One bounded page of post-base drift returned by [`changed_since`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangePage {
    pub keys: Vec<ChangeEntry>,
    pub next_cursor: Option<Vec<u8>>,
}

/// Read counters collected during a [`changed_since_counted`] range scan.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChangeScanStats {
    /// Number of underlying `Snapshot::scan_prefix` range seeks executed.
    pub seeks: u64,
    /// Total `\x82branch_hgen/` index keys read from the snapshot.
    pub index_keys_read: u64,
}

/// Returns `true` when the durable [`keys::HIST_GEN_MARKER`] is present and matches
/// [`keys::HIST_GEN_FORMAT_VERSION`]. Fails closed with `Error::Corruption` on corrupt markers.
pub fn is_history_index_ready(snap: &Snapshot) -> Result<bool> {
    if !marker_ready(snap)? {
        return Ok(false);
    }
    // A ready marker cannot authorize an empty index over retained preimages.
    if !has_rows(snap, keys::HIST_GEN)? && has_rows(snap, keys::HIST)? {
        return Err(Error::corruption("branch history missing generation index"));
    }
    Ok(true)
}

/// Ordered point reads use preimages directly. Reject foreign key orderings
/// before a seek could mistake an unsupported row for an absent key.
pub fn require_ordered_history(snap: &Snapshot) -> Result<()> {
    for prefix in keys::UNSUPPORTED_HISTORY {
        if has_rows(snap, prefix)? {
            return Err(Error::corruption("unsupported branch history format"));
        }
    }
    Ok(())
}

fn marker_ready(snap: &Snapshot) -> Result<bool> {
    require_ordered_history(snap)?;
    Ok(snap
        .get_with(keys::HIST_GEN_MARKER, |raw| {
            if raw.len() != 2 {
                return Err(Error::Corruption(
                    "corrupt branch history index marker length".into(),
                ));
            }
            let ver = model::binary::read_u16_be(raw)?;
            if ver != keys::HIST_GEN_FORMAT_VERSION {
                return Err(Error::Corruption(
                    format!("unsupported branch history index format version {ver}").into(),
                ));
            }
            Ok(())
        })?
        .is_some())
}

fn has_rows(snap: &Snapshot, prefix: &[u8]) -> Result<bool> {
    Ok(snap.may_contain_prefix(prefix) && !snap.scan_prefix(prefix, None, 1)?.entries.is_empty())
}

/// Only an empty history can acquire its first marker in the writer's batch.
pub fn should_stamp_ready_marker(snap: &Snapshot) -> Result<bool> {
    if marker_ready(snap)? {
        return Ok(false);
    }
    for prefix in [keys::HIST, keys::OHIST, keys::HIST_GEN, keys::TS] {
        if has_rows(snap, prefix)? {
            return Err(branch_history_index_pending());
        }
    }
    Ok(true)
}

/// Require the durable index before inferring absence or releasing history.
pub fn require_history_index(snap: &Snapshot) -> Result<()> {
    if !is_history_index_ready(snap)? {
        return Err(branch_history_index_pending());
    }
    Ok(())
}

/// Enumerate main-trunk keys changed strictly after `base_generation` (`generation >= base + 1`)
/// via a generation-ordered range scan over `\x82branch_hgen/`.
///
/// - Cost is `O(post-base changes)` + 1 seek, independent of table size and retained pre-base history.
/// - Fails closed with retryable [`BranchHistoryIndexPending`] until [`keys::HIST_GEN_MARKER`] is set.
/// - Optionally filters returned entries to keys starting with `key_prefix` (e.g. a table prefix).
pub fn changed_since(
    snap: &Snapshot,
    key_prefix: Option<&[u8]>,
    base_generation: u64,
    cursor: Option<&[u8]>,
    limit: usize,
) -> Result<ChangePage> {
    Ok(changed_since_counted(snap, key_prefix, base_generation, cursor, limit)?.0)
}

/// Identical to [`changed_since`], also returning [`ChangeScanStats`] (seeks and index keys read).
pub fn changed_since_counted(
    snap: &Snapshot,
    key_prefix: Option<&[u8]>,
    base_generation: u64,
    cursor: Option<&[u8]>,
    limit: usize,
) -> Result<(ChangePage, ChangeScanStats)> {
    if limit == 0 {
        return Err(Error::InvalidArgument(
            "changed_since limit must be greater than zero".into(),
        ));
    }
    require_history_index(snap)?;
    let Some(seek_start) = keys::branch_hist_gen_seek_after(base_generation) else {
        return Ok((ChangePage::default(), ChangeScanStats::default()));
    };
    let mut scan_after: Vec<u8> = match cursor {
        Some(raw_cursor) => {
            keys::decode_branch_hist_gen_key(raw_cursor).map_err(|_| {
                Error::InvalidArgument("invalid changed_since pagination cursor".into())
            })?;
            if raw_cursor > seek_start.as_slice() {
                raw_cursor.to_vec()
            } else {
                seek_start.to_vec()
            }
        }
        None => seek_start.to_vec(),
    };

    if !snap.may_contain_prefix(keys::HIST_GEN) {
        return Ok((ChangePage::default(), ChangeScanStats::default()));
    }

    let filter = key_prefix.filter(|p| !p.is_empty());
    let target = limit.min(MAX_CHANGE_SCAN_LIMIT);
    let mut entries = Vec::with_capacity(target.min(256));
    let mut stats = ChangeScanStats::default();
    let mut next_cursor: Option<Vec<u8>> = None;

    loop {
        let remaining = target - entries.len();
        let fetch_limit = if filter.is_some() {
            target.clamp(64, MAX_CHANGE_SCAN_LIMIT)
        } else {
            remaining
        };
        let page = snap.scan_prefix(keys::HIST_GEN, Some(&scan_after), fetch_limit)?;
        stats.seeks = stats.seeks.saturating_add(1);
        stats.index_keys_read = stats
            .index_keys_read
            .saturating_add(page.entries.len() as u64);

        if page.entries.is_empty() {
            next_cursor = None;
            break;
        }

        let has_more = page.next_cursor.is_some();
        let mut filled = false;
        for (idx, (raw_key, raw_val)) in page.entries.iter().enumerate() {
            let (generation, user_key) = keys::decode_branch_hist_gen_key(raw_key)?;
            if filter.is_some_and(|pfx| !user_key.starts_with(pfx)) {
                continue;
            }
            let change = keys::decode_history_change_kind(raw_val)?;
            entries.push(ChangeEntry {
                generation,
                key: user_key.to_vec(),
                change,
            });
            if entries.len() == target {
                let more_in_page = idx + 1 < page.entries.len();
                if more_in_page || has_more {
                    next_cursor = Some(raw_key.clone());
                } else {
                    next_cursor = None;
                }
                filled = true;
                break;
            }
        }

        if filled || !has_more {
            break;
        }
        let Some((last_key, _)) = page.entries.last() else {
            break;
        };
        scan_after.clear();
        scan_after.extend_from_slice(last_key);
    }

    Ok((
        ChangePage {
            keys: entries,
            next_cursor,
        },
        stats,
    ))
}
