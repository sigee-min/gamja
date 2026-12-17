use super::{
    maintenance::{
        history_maintenance_lock, min_active_pin_generation, min_retained_history_generation,
    },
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

/// Prune unpinned `owner`-owned history entries (`write_gen <= min_active_pin_generation`, or all
/// entries for `owner` when no active branch pins remain), removing `_hist` and `hist_gen/`
/// atomically together via `commit`.
pub fn prune_unpinned_history_with(
    store: &Store,
    owner: PruneOwner,
    batch_limit: usize,
    commit: impl FnMut(&[KvOp<'_>]) -> Result<()>,
) -> Result<usize> {
    prune_history_through_with(store, owner, None, batch_limit, commit)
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

/// Prune unpinned history through the requested ceiling on a local `Store`.
pub fn prune_history_through(
    store: &Store,
    owner: PruneOwner,
    max_gen_inclusive: Option<u64>,
) -> Result<usize> {
    prune_history_through_with(
        store,
        owner,
        max_gen_inclusive,
        DEFAULT_PRUNE_BATCH,
        |keys| store.commit_kv_ops(keys, DEFAULT_KV_COMMIT_TIMEOUT),
    )
}

/// Prune all unpinned `owner`-owned history entries directly on a local `Store`.
pub fn prune_unpinned_history(store: &Store, owner: PruneOwner) -> Result<usize> {
    prune_unpinned_history_with(store, owner, DEFAULT_PRUNE_BATCH, |keys| {
        store.commit_kv_ops(keys, DEFAULT_KV_COMMIT_TIMEOUT)
    })
}

/// Prune all `owner`-owned history entries not retained by live pins or timestamps directly on a
/// local `Store`.
pub fn prune_unretained_history(store: &Store, owner: PruneOwner) -> Result<usize> {
    prune_unretained_history_with(store, owner, DEFAULT_PRUNE_BATCH, |keys| {
        store.commit_kv_ops(keys, DEFAULT_KV_COMMIT_TIMEOUT)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::branch::BranchId;
    use volume::{Limits, device::Group};

    #[test]
    fn one_floor_scan_for_many_batches_excludes_late_history() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("stable.img");
        let store = Store::new(Group::create_image(&path, 32 << 20)?, Limits::default())?;
        let pin = contracts::branch_cow::pins::key(
            64,
            contracts::branch_cow::pins::HistoryPinScope::Global,
            contracts::branch_cow::pins::HistoryPinKind::Branch,
            &BranchId::parse("keep")?,
        );
        let ts = keys::branch_ts_key(1, 48);
        store.transaction(|tx| {
            tx.put(keys::HIST_GEN_MARKER, &keys::HIST_GEN_MARKER_VALUE)?;
            tx.put(&pin, &[])?;
            tx.put(&ts, &48u64.to_be_bytes())?;
            for generation in 1..=64 {
                let (h, i) = keys::branch_hist_pair_keys(b"k", generation)?;
                tx.put(&h, &keys::encode_tombstone())?;
                tx.put(&i, &keys::HistoryChangeKind::Put.encode())?;
            }
            Ok(())
        })?;
        let mut scans = 0;
        let mut batches = 0;
        let total = prune_history_with(
            &store,
            PruneOwner::Pool,
            2,
            |snap| {
                scans += 1;
                min_retained_history_generation(snap, model::time::now_ms())
            },
            |deletes| {
                batches += 1;
                assert_eq!(deletes.len(), 5);
                store.commit_kv_ops(deletes, DEFAULT_KV_COMMIT_TIMEOUT)
            },
        )?;
        assert_eq!((scans, batches, total), (1, 24, 48));
        store.commit_kv_ops(
            &[KvOp::Delete(&pin), KvOp::Delete(&ts)],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        // Starting with no floor must still exclude pairs published after
        // planning, even when their index sorts beyond the current cursor.
        let late = keys::branch_ts_key(2, 64);
        let (hist, index) = keys::branch_hist_pair_keys(b"k", 65)?;
        let mut published = false;
        let removed = prune_unretained_history_with(&store, PruneOwner::Pool, 2, |deletes| {
            store.commit_kv_ops(deletes, DEFAULT_KV_COMMIT_TIMEOUT)?;
            if !published {
                published = true;
                store.commit_kv_ops(
                    &[
                        KvOp::Put(&late, &64u64.to_be_bytes()),
                        KvOp::Put(&hist, &keys::encode_live_value(b"before")?),
                        KvOp::Put(&index, &keys::HistoryChangeKind::Put.encode()),
                    ],
                    DEFAULT_KV_COMMIT_TIMEOUT,
                )?;
            }
            Ok(())
        })?;
        assert_eq!(removed, 16);
        drop(store);
        let store = Store::open(&[path], Limits::default())?;
        let snap = store.snapshot()?;
        assert!(snap.get(&hist)?.is_some() && snap.get(&index)?.is_some());
        assert_eq!(
            crate::read_base_at(&snap, None, 64, b"k")?.as_deref(),
            Some(b"before".as_slice())
        );
        drop(snap);
        store.commit_kv_ops(&[KvOp::Delete(&late)], DEFAULT_KV_COMMIT_TIMEOUT)?;
        assert_eq!(prune_unretained_history(&store, PruneOwner::Pool)?, 1);
        for prefix in [
            keys::HIST,
            keys::HIST_GEN,
            keys::TS,
            contracts::branch_cow::pins::PREFIX,
        ] {
            assert!(
                store
                    .snapshot()?
                    .scan_prefix(prefix, None, 1)?
                    .entries
                    .is_empty()
            );
        }
        Ok(())
    }
}
