use super::{
    min_active_pin_generation, min_retained_history_generation, require_history_index,
    scan_history_gen_pages,
};
use crate::{keys, pin_cache::history_maintenance_lock};
use model::{Error, Result};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp};
use volume::{Snapshot, Store, tree::MAX_SCAN};

/// Returns `true` when `user_key` belongs to the RDB SQL namespace (`\x83rdb/`, `\x82rdb/`, or
/// `\x83rdb_`). RDB pre-images carry retained TOAST `ExtentPtr`s and must be pruned exclusively by
/// `crates/rdb` alongside its durable release intents.
#[inline]
fn is_rdb_owned_history_key(user_key: &[u8]) -> bool {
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

#[derive(Default)]
struct PrunePlan {
    delete_keys: Vec<Vec<u8>>,
    pruned_entries: usize,
    next_cursor: Option<Vec<u8>>,
}

/// Plan one bounded atomic GC deletion batch removing both `\x82branch_hi2/` and `\x82branch_hgen/`
/// entries owned by `owner` with `write_gen <= max_gen_inclusive` (or all retained entries for
/// `owner` when `None`), skipping entries belonging to other history owners across batches.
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
    let mut delete_keys = Vec::with_capacity(limit.min(256) * 2);
    let mut pruned_entries = 0usize;
    let (next_cursor, _) = scan_history_gen_pages(
        snap,
        cursor.map(ToOwned::to_owned),
        end_exclusive.as_ref().map(<[u8; 21]>::as_slice),
        limit,
        |remaining| remaining.clamp(64, MAX_SCAN),
        |hgk, _, write_gen, user_key| {
            if !owner.owns_key(user_key) {
                return Ok(false);
            }
            delete_keys.push(keys::branch_hist_key(user_key, write_gen)?);
            delete_keys.push(hgk.to_vec());
            pruned_entries += 1;
            Ok(true)
        },
    )?;

    Ok(PrunePlan {
        delete_keys,
        pruned_entries,
        next_cursor,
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
        let Some(next) = plan.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    Ok(total)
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
    prune_history_with(
        store,
        owner,
        DEFAULT_PRUNE_BATCH,
        min_active_pin_generation,
        |keys| store.commit_kv_ops(keys, DEFAULT_KV_COMMIT_TIMEOUT),
    )
}
