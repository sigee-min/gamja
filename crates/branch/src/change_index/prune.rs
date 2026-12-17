use super::{
    history_maintenance_lock, min_active_pin_generation, min_retained_history_generation,
    require_history_index,
};
use crate::keys;
use model::{Error, Result};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};
use volume::{Snapshot, Store, tree::MAX_SCAN};

/// Returns `true` when `user_key` belongs to the RDB SQL namespace (`\x83rdb/`, `\x82rdb/`, or
/// `\x83rdb_`). RDB pre-images carry retained TOAST `ExtentPtr`s and must be pruned exclusively by
/// `crates/rdb` alongside its durable release intents.
#[inline]
pub fn is_rdb_owned_history_key(user_key: &[u8]) -> bool {
    user_key.starts_with(contracts::storage::RDB_DATA_PREFIX)
        || user_key.starts_with(contracts::storage::RDB_KEY_PREFIX)
        || user_key.starts_with(contracts::storage::RDB_INTERNAL_PREFIX)
}

/// Non-RDB history owner eligible for index-driven atomic `_hist` + `hist_gen/` pruning.
///
/// RDB history is intentionally unrepresentable here: `crates/rdb` prunes `\x82branch_hi2/\x83rdb/`
/// directly so each deleted pre-image's TOAST `ExtentPtr`s are recorded in a durable release intent
/// inside the same atomic batch as its `\x82branch_hgen/` deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PruneOwner {
    /// Table engine history (`\x82tbl/*`).
    Table,
    /// Pool / block / object / generic branch history (excludes RDB and Table namespaces).
    Pool,
}

impl PruneOwner {
    /// Returns `true` when `user_key` belongs to this prune owner.
    #[inline]
    pub fn owns_key(self, user_key: &[u8]) -> bool {
        match self {
            Self::Table => user_key.starts_with(contracts::storage::TABLE_KEY_PREFIX),
            Self::Pool => {
                !is_rdb_owned_history_key(user_key)
                    && !user_key.starts_with(contracts::storage::TABLE_KEY_PREFIX)
            }
        }
    }
}

/// Default batch size (history entries per atomic commit) for `_hist` + `hist_gen/` GC pruning.
pub const DEFAULT_PRUNE_BATCH: usize = 256;

/// One bounded atomic GC deletion batch computed by [`plan_prune_history_batch`].
///
/// Every pruned history entry always contributes both its `\x82branch_hi2/` key and its matching
/// `\x82branch_hgen/` key to `delete_keys` so the two prefixes are pruned atomically together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrunePlan {
    pub delete_keys: Vec<Vec<u8>>,
    pub pruned_entries: usize,
    pub next_cursor: Option<Vec<u8>>,
    pub has_more: bool,
}

/// Plan one bounded atomic GC deletion batch removing both `\x82branch_hi2/` and `\x82branch_hgen/`
/// entries owned by `owner` with `write_gen <= max_gen_inclusive` (or all retained entries for
/// `owner` when `None`).
///
/// Scans `\x82branch_hgen/` directly and fails closed with [`BranchHistoryIndexPending`](super::BranchHistoryIndexPending) until
/// [`keys::HIST_GEN_MARKER`] is set.
pub fn plan_prune_history_batch(
    snap: &Snapshot,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
    batch_limit: usize,
) -> Result<PrunePlan> {
    require_history_index(snap)?;
    plan_prune_history_batch_from(snap, owner, max_gen_inclusive, None, batch_limit)
}

/// Resumable cursor-based variant of [`plan_prune_history_batch`] that skips entries belonging to
/// other history owners without re-scanning them across batches.
fn plan_prune_history_batch_from(
    snap: &Snapshot,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
    cursor: Option<&[u8]>,
    batch_limit: usize,
) -> Result<PrunePlan> {
    if !snap.may_contain_prefix(keys::HIST_GEN) {
        return Ok(PrunePlan::default());
    }
    if let Some(raw_cursor) = cursor {
        keys::decode_branch_hist_gen_key(raw_cursor).map_err(|_| {
            Error::InvalidArgument("invalid prune history pagination cursor".into())
        })?;
    }
    let limit = batch_limit.clamp(1, MAX_SCAN / 2);
    let end_exclusive = max_gen_inclusive.and_then(keys::branch_hist_gen_seek_after);
    let mut scan_after = cursor.map(ToOwned::to_owned);
    let mut delete_keys = Vec::with_capacity(limit.min(256) * 2);
    let mut pruned_entries = 0usize;
    let mut next_cursor: Option<Vec<u8>> = None;
    let mut has_more = false;

    loop {
        let remaining = limit - pruned_entries;
        let fetch_limit = remaining.clamp(64, MAX_SCAN);
        let page = snap.scan_prefix_until(
            keys::HIST_GEN,
            scan_after.as_deref(),
            end_exclusive.as_ref().map(|b| b.as_slice()),
            fetch_limit,
        )?;
        if page.entries.is_empty() {
            next_cursor = None;
            has_more = false;
            break;
        }
        let page_has_more = page.next_cursor.is_some();
        let mut filled = false;
        for (idx, (hgk, _)) in page.entries.iter().enumerate() {
            let (write_gen, user_key) = keys::decode_branch_hist_gen_key(hgk)?;
            if !owner.owns_key(user_key) {
                continue;
            }
            let hk = keys::branch_hist_key(user_key, write_gen)?;
            delete_keys.push(hk);
            delete_keys.push(hgk.clone());
            pruned_entries += 1;
            if pruned_entries == limit {
                let more_in_page = idx + 1 < page.entries.len();
                if more_in_page || page_has_more {
                    next_cursor = Some(hgk.clone());
                    has_more = true;
                } else {
                    next_cursor = None;
                    has_more = false;
                }
                filled = true;
                break;
            }
        }
        if filled || !page_has_more {
            break;
        }
        let Some((last_key, _)) = page.entries.last() else {
            break;
        };
        scan_after = Some(last_key.clone());
    }

    Ok(PrunePlan {
        delete_keys,
        pruned_entries,
        next_cursor,
        has_more,
    })
}

fn clamp_prune_batch_for_store(store: &Store, requested: usize) -> usize {
    let max_pairs = (store.limits().max_write_operations.saturating_sub(1) / 2).max(1);
    requested.clamp(1, max_pairs.min(MAX_SCAN / 2))
}

/// Resolve the ceiling once under the catalog lock, then commit paired
/// deletions from that same snapshot. The resolver may durably release cuts
/// before reclamation. Neither callback may re-enter the catalog lock.
pub fn prune_history_with(
    store: &Store,
    owner: PruneOwner,
    batch_limit: usize,
    resolve_max_gen: impl FnOnce(&Snapshot) -> Result<Option<u64>>,
    mut commit: impl FnMut(&[KvOp<'_>]) -> Result<()>,
) -> Result<usize> {
    // Serialize retroactive pin publication with the entire pass.
    let _catalog = keys::lock_catalog();
    let effective = clamp_prune_batch_for_store(store, batch_limit);
    let hist_lock = history_maintenance_lock(store);
    // Resolve anchors and enumerate pairs from the same immutable cut. Native
    // writers can publish newer cuts between commits, even with the Pool
    // catalog locked. Their pairs must never enter this pass, including when
    // the initial retention floor was unbounded.
    let snap = store.snapshot()?;
    require_history_index(&snap)?;
    let max_gen = resolve_max_gen(&snap)?;
    let owner_key = match owner {
        PruneOwner::Pool => keys::POOL_FLOOR,
        PruneOwner::Table => keys::TABLE_FLOOR,
    };
    let mut floor = keys::history_floor(&snap, owner_key)?;
    let mut total = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let hist_guard = hist_lock.lock();
        let plan =
            plan_prune_history_batch_from(&snap, owner, max_gen, cursor.as_deref(), effective)?;
        if plan.pruned_entries > 0 {
            // The last pair ends with the largest generation in this page.
            let (generation, _) =
                keys::decode_branch_hist_gen_key(&plan.delete_keys[plan.delete_keys.len() - 1])?;
            floor = floor.max(generation);
            let floor_bytes = floor.to_be_bytes();
            let mut ops: Vec<_> = plan
                .delete_keys
                .iter()
                .map(|key| KvOp::Delete(key))
                .collect();
            ops.push(KvOp::Put(owner_key, &floor_bytes));
            commit(&ops)?;
            total = total.saturating_add(plan.pruned_entries);
        }
        drop(hist_guard);
        if !plan.has_more {
            break;
        }
        cursor = plan.next_cursor;
    }
    Ok(total)
}

/// Prune through the requested ceiling, capped at the oldest active pin.
/// With no ceiling or pins, prune all owned entries. Delete each `_hist` and matching `hist_gen/` key in the exact same
/// atomic batch via `commit`.
pub fn prune_history_through_with(
    store: &Store,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
    batch_limit: usize,
    commit: impl FnMut(&[KvOp<'_>]) -> Result<()>,
) -> Result<usize> {
    prune_history_with(
        store,
        owner,
        batch_limit,
        |snap| {
            Ok(max_gen_inclusive
                .into_iter()
                .chain(min_active_pin_generation(snap)?)
                .min())
        },
        commit,
    )
}

/// Prune `owner`-owned history entries not retained by live pins or recorded timestamps,
/// removing pre-image and index pairs atomically.
pub fn prune_unretained_history_with(
    store: &Store,
    owner: PruneOwner,
    batch_limit: usize,
    commit: impl FnMut(&[KvOp<'_>]) -> Result<()>,
) -> Result<usize> {
    prune_history_with(
        store,
        owner,
        batch_limit,
        |snap| min_retained_history_generation(snap, model::time::now_ms()),
        commit,
    )
}

/// Prune all unpinned `owner`-owned history entries directly on a local `Store`.
pub fn prune_unpinned_history(store: &Store, owner: PruneOwner) -> Result<usize> {
    prune_history_through_with(store, owner, None, DEFAULT_PRUNE_BATCH, |keys| {
        store.commit_kv_ops(keys, DEFAULT_KV_COMMIT_TIMEOUT)
    })
}

