//! Zero-copy `0ms` COW SQL database branching and `AS OF SYSTEM TIME` history I/O
//! unified onto canonical `crates/branch` (`BranchView`, `View`, `BranchSelector`,
//! `pin_cache_for_store`, `\x82branch*` / `\x82br/`) with branch-safe TOAST lifecycle.

mod adapter;
mod delta;
pub(crate) use delta::DeltaCut;
mod merge;
mod upgrade;
pub use adapter::RdbBranchAdapter;
mod commit_lock;
mod ops;
pub(crate) mod preflight;
mod toast;

pub use commit_lock::{StoreCommitGuard, StoreCommitLock, store_commit_lock};
pub use ops::{
    BranchCommitRequest, CommitOutcome, LogicalMutation, RangeScanSpec,
    commit_branch_mutations_locked, read_key, scan_prefix_all, visit_prefix_stream,
    visit_range_stream,
};
pub(crate) use ops::{commit_at, superseded_intra_tx_toast};

use super::{
    keys::{RDB_NS_PREFIX, is_rdb_row_key},
    tuple::toast::embedded_ptrs,
};
use crate::storage::commit_rdb_kv_ops_durable;
use branch::{codec::State, keys as bkeys, pin_cache_for_store};
use contracts::storage::{KvDurabilityPort, NoopKvDurabilityPort};
use contracts::{
    branch::BranchId,
    slab::{ExtentPtr, SlabPort},
};
use model::{Error, Result, time::now_ms};
use std::sync::Arc;
use volume::{KvOp, Snapshot, Store};

/// Persisted monotonic MVCC commit sequence key stored inside each shard [`Store`].
pub const RDB_COMMIT_SEQ_KEY: &[u8] = b"\x83rdb_sys/commit_seq";
const DELETE_BATCH_LIMIT: usize = volume::tree::MAX_SCAN;

// Keep the canonical ordered timestamp key layout, isolated from Pool's
// store-generation stamps. Only SQL sequences are meaningful to SQL history.
const RDB_TS: &[u8] = b"\x83rdb_sys/time/";

fn timestamp_key(ms: u64, seq: u64) -> Vec<u8> {
    [RDB_TS, &bkeys::branch_ts_key(ms, seq)].concat()
}

fn timestamp_sequence(snap: &Snapshot, ms: u64) -> Result<u64> {
    let bound = [RDB_TS, &bkeys::branch_ts_upper_bound(ms)].concat();
    let page = snap.scan_reverse(Some(&bound), 1)?;
    let key = page
        .entries
        .first()
        .and_then(|(k, _)| k.strip_prefix(RDB_TS))
        .ok_or(Error::NotFound)?;
    let (_, seq) = bkeys::decode_branch_ts_key(key)?;
    Ok(seq)
}

/// Read the persisted monotonic MVCC `commit_seq` from `store` (`0` if never written).
pub fn read_persisted_commit_seq(store: &Store) -> Result<u64> {
    let snap = store.snapshot()?;
    read_persisted_commit_seq_snap(&snap)
}

pub(super) fn read_persisted_commit_seq_snap(snap: &Snapshot) -> Result<u64> {
    snap.get_with(RDB_COMMIT_SEQ_KEY, |raw| {
        if raw.len() != 8 {
            return Err(Error::corruption("corrupt RDB persisted commit_seq length"));
        }
        Ok(u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    })
    .map(|opt| opt.unwrap_or(0))
}

pub(crate) fn read_main_last_gen_snap(snap: &Snapshot) -> Result<u64> {
    snap.get_with(bkeys::MAIN_LAST_GEN, |raw| {
        if raw.len() != 8 {
            return Err(Error::corruption("corrupt branch main last_write_gen"));
        }
        model::binary::read_u64_be(raw)
    })
    .map(|opt| opt.unwrap_or(0))
}

pub(super) fn read_branch_state_snap(snap: &Snapshot, branch_id: &BranchId) -> Result<State> {
    snap.get_with(&bkeys::branch_state_key(branch_id), State::decode)
        .map(|opt| opt.unwrap_or_default())
}

/// Pin an explicit `AS OF SYSTEM TIME` generation in `store` via canonical `\x82branch_pin/`
/// so subsequent mutations on `main` retain pre-images until unpinned.
pub fn pin_time_travel_point(
    store: &Arc<Store>,
    durability: &dyn KvDurabilityPort,
    pin_name: &str,
    commit_seq: u64,
) -> Result<()> {
    let bid = BranchId::parse(pin_name)?;
    let store_lock = store_commit_lock(store);
    let _store_guard = store_lock.lock();
    let pre_snap = store.snapshot()?;
    let main_last_gen = read_main_last_gen_snap(&pre_snap)?.max(commit_seq);
    let stamp_marker = branch::should_stamp_ready_marker(&pre_snap)?;
    drop(pre_snap);

    let now = now_ms();
    let pin_key = bkeys::branch_pin_key(commit_seq, &bid);
    let state = State {
        base_main_write_gen: commit_seq,
        base_target_overlay_gen: 0,
        last_overlay_gen: 0,
    };
    let encoded_state = state.encode();
    let ts_key = timestamp_key(now, commit_seq);
    let seq_be = commit_seq.to_be_bytes();
    let main_last_be = main_last_gen.to_be_bytes();

    let pin_cache = pin_cache_for_store(store.id());
    pin_cache.note_pin_created();
    let mut ops = vec![
        KvOp::Put(&pin_key, &encoded_state),
        KvOp::Put(&ts_key, &seq_be),
        KvOp::Put(bkeys::MAIN_LAST_GEN, &main_last_be),
    ];
    if stamp_marker {
        ops.push(KvOp::Put(
            bkeys::HIST_GEN_MARKER,
            &bkeys::HIST_GEN_MARKER_VALUE,
        ));
    }
    let res = commit_rdb_kv_ops_durable(store, durability, 0, &ops);
    if let Err(err) = res {
        pin_cache.note_pin_deleted();
        return Err(err);
    }
    Ok(())
}

/// Release an explicit time-travel pin created by [`pin_time_travel_point`] and prune any
/// unreferenced RDB history entries + their pinned TOAST extents.
pub(crate) fn unpin_time_travel_point(
    router: &dyn super::RdbStoreRouter,
    pin_name: &str,
    commit_seq: u64,
    slab: &dyn SlabPort,
) -> Result<usize> {
    let pin_key = bkeys::branch_pin_key(commit_seq, &BranchId::parse(pin_name)?);
    // One time-travel pin spans all mounted stores. Lock in stable order and
    // check every shard before removing the first copy.
    let mut stores = router.all_stores();
    stores.sort_by_key(|store| store.id());
    stores.dedup_by_key(|store| store.id());
    let locks: Vec<_> = stores
        .iter()
        .map(|store| store_commit_lock(store))
        .collect();
    let guards: Vec<_> = locks.iter().map(StoreCommitLock::lock).collect();
    let mut plans = Vec::new();
    for store in &stores {
        plans.push((
            router.durability_for_store(store)?,
            preflight::after_unpin(&store.snapshot()?, &pin_key)?,
        ));
    }
    let mut total = 0;
    for ((store, guard), (port, floor)) in stores.iter().zip(&guards).zip(plans) {
        commit_rdb_kv_ops_durable(store, port.as_ref(), 0, &[KvOp::Delete(&pin_key)])?;
        pin_cache_for_store(store.id()).note_pin_deleted();
        total += prune_unpinned_rdb_history_durable(guard, store, slab, port.as_ref(), floor)?;
    }
    Ok(total)
}

fn delete_overlay_prefix_with_toast(
    durability: &dyn contracts::storage::KvDurabilityPort,
    store: &Store,
    prefix: &[u8],
    is_ohist: bool,
    slab: &dyn SlabPort,
) -> Result<usize> {
    let mut total_deleted = 0usize;
    loop {
        let snap = store.snapshot()?;
        if !snap.may_contain_prefix(prefix) {
            break;
        }
        let page = snap.scan_prefix(
            prefix,
            None,
            DELETE_BATCH_LIMIT.min(store.limits().max_write_operations.saturating_sub(1).max(1)),
        )?;
        if page.entries.is_empty() {
            break;
        }
        let mut keys_to_del: Vec<Vec<u8>> = Vec::with_capacity(page.entries.len());
        let mut toast_ptrs: Vec<ExtentPtr> = Vec::new();
        for (k, v) in &page.entries {
            toast_ptrs.extend(preflight::overlay_ptrs(k, v, is_ohist)?);
            keys_to_del.push(k.clone());
        }
        drop(page);
        drop(snap);

        let intent = if !toast_ptrs.is_empty() {
            contracts::slab::release_intent::build_release_intent_entry(
                b"rdb-branch-purge",
                keys_to_del[0].as_slice(),
                &toast_ptrs,
            )?
        } else {
            None
        };
        let mut ops: Vec<KvOp<'_>> =
            Vec::with_capacity(keys_to_del.len() + usize::from(intent.is_some()));
        for k in &keys_to_del {
            ops.push(KvOp::Delete(k.as_slice()));
        }
        if let Some((ref ik, ref iv)) = intent {
            ops.push(KvOp::Put(ik.as_slice(), iv.as_slice()));
        }
        crate::storage::commit_rdb_kv_ops_durable(store, durability, 0, &ops)?;
        if intent.is_some() {
            let _ = drain_rdb_release_intents_durable(store, slab, durability)?;
        }
        total_deleted += keys_to_del.len();
    }
    Ok(total_deleted)
}

/// Find the lowest active `\x82branch_pin/` generation in `snap`, or `None` if zero pins exist.
pub fn min_active_pin_generation(snap: &Snapshot) -> Result<Option<u64>> {
    branch::min_active_pin_generation(snap)
}

/// Replay and delete all durable slab release intents persisted in an RDB shard `Store`.
///
/// Extents are released idempotently via [`SlabPort::release_idempotent_batch`] **before**
/// deleting their intent keys so interrupted branch purges or history prunes never leak orphan
/// TOAST references.
pub fn drain_rdb_release_intents(store: &Store, slab: &dyn SlabPort) -> Result<usize> {
    drain_rdb_release_intents_durable(store, slab, &NoopKvDurabilityPort)
}

pub(crate) fn drain_rdb_release_intents_durable(
    store: &Store,
    slab: &dyn SlabPort,
    durability: &dyn KvDurabilityPort,
) -> Result<usize> {
    use contracts::slab::release_intent::{RELEASE_INTENT_PREFIX, decode_release_intent_items};
    const INTENT_DRAIN_BATCH: usize = 64;
    let mut released_total = 0usize;
    loop {
        let snap = store.snapshot()?;
        if !snap.may_contain_prefix(RELEASE_INTENT_PREFIX) {
            break;
        }
        let page = snap.scan_prefix(RELEASE_INTENT_PREFIX, None, INTENT_DRAIN_BATCH)?;
        if page.entries.is_empty() {
            break;
        }
        let mut items = Vec::new();
        let mut intent_keys = Vec::with_capacity(page.entries.len());
        for (key, value) in &page.entries {
            items.extend(decode_release_intent_items(key, value)?);
            intent_keys.push(key.clone());
        }
        drop(page);
        drop(snap);

        if !items.is_empty() {
            slab.release_idempotent_batch(&items)?;
            released_total = released_total.saturating_add(items.len());
        }
        let del_ops: Vec<KvOp<'_>> = intent_keys
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        commit_rdb_kv_ops_durable(store, durability, 0, &del_ops)?;
    }
    Ok(released_total)
}

/// Prune unreferenced `\x82branch_hist/\x83rdb/*` pre-images whose `write_gen <= min_active_pin_gen`
/// (or all RDB history entries when zero branch pins remain) and release their retained TOAST extents.
///
/// Serialized per-store with `branch::history_maintenance_lock` so concurrent history-index
/// backfill cannot re-index a pre-image deleted by RDB GC.
pub fn prune_unpinned_rdb_history(store: &Store, slab: &dyn SlabPort) -> Result<usize> {
    let lock = store_commit_lock(store);
    let guard = lock.lock();
    let snap = store.snapshot()?;
    let floor = min_active_pin_generation(&snap)?;
    preflight::history(&snap, floor)?;
    drop(snap);
    prune_unpinned_rdb_history_durable(&guard, store, slab, &NoopKvDurabilityPort, floor)
}

pub(crate) fn prune_unpinned_rdb_history_durable(
    guard: &StoreCommitGuard<'_>,
    store: &Store,
    slab: &dyn SlabPort,
    durability: &dyn KvDurabilityPort,
    floor: Option<u64>,
) -> Result<usize> {
    if guard.store_id() != store.id() {
        return Err(Error::conflict("wrong history store guard"));
    }
    let _ = drain_rdb_release_intents_durable(store, slab, durability)?;
    let mut rdb_hist_prefix = Vec::with_capacity(bkeys::HIST.len() + RDB_NS_PREFIX.len());
    rdb_hist_prefix.extend_from_slice(bkeys::HIST);
    rdb_hist_prefix.extend_from_slice(RDB_NS_PREFIX);

    let page_limit =
        (store.limits().max_write_operations.saturating_sub(2) / 2).clamp(1, DELETE_BATCH_LIMIT);
    let hist_lock = branch::history_maintenance_lock(store);
    let mut total_pruned = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let hist_guard = hist_lock.lock();
        let snap = store.snapshot()?;
        // Never expand eligibility beyond the preflight cut if a lease expires.
        let min_pin = floor
            .into_iter()
            .chain(min_active_pin_generation(&snap)?)
            .min();
        if !snap.may_contain_prefix(&rdb_hist_prefix) {
            drop(snap);
            drop(hist_guard);
            if min_pin.is_none() {
                prune_branch_ts_if_no_history(store, durability)?;
            }
            break;
        }
        let page = snap.scan_prefix(&rdb_hist_prefix, cursor.as_deref(), page_limit)?;
        if page.entries.is_empty() {
            drop(page);
            drop(snap);
            drop(hist_guard);
            if min_pin.is_none() {
                prune_branch_ts_if_no_history(store, durability)?;
            }
            break;
        }
        let page_len = page.entries.len();
        let next_cursor = page.entries.last().map(|(k, _)| k.clone());
        let mut del_keys: Vec<Vec<u8>> = Vec::new();
        let mut pruned_in_page = 0usize;
        let mut removed_through = bkeys::history_floor(&snap, bkeys::RDB_FLOOR)?;
        let mut freed_toast: Vec<ExtentPtr> = Vec::new();
        for (hk, hv) in &page.entries {
            let (user_key, write_gen) = bkeys::decode_branch_hist_key(hk)?;
            let is_unneeded = match min_pin {
                None => true,
                Some(min_gen) => write_gen <= min_gen,
            };
            if is_unneeded {
                if is_rdb_row_key(user_key)
                    && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(hv)?
                {
                    freed_toast.extend(embedded_ptrs(raw)?);
                }
                del_keys.push(hk.clone());
                del_keys.push(bkeys::branch_hist_gen_key(write_gen, user_key)?);
                removed_through = removed_through.max(write_gen);
                pruned_in_page += 1;
            }
        }
        drop(page);
        drop(snap);

        let mut has_intent = false;
        if !del_keys.is_empty() {
            let intent = if !freed_toast.is_empty() {
                contracts::slab::release_intent::build_release_intent_entry(
                    b"rdb-hist-prune",
                    del_keys[0].as_slice(),
                    &freed_toast,
                )?
            } else {
                None
            };
            has_intent = intent.is_some();
            let mut ops: Vec<KvOp<'_>> =
                Vec::with_capacity(del_keys.len() + usize::from(has_intent));
            let watermark = removed_through.to_be_bytes();
            ops.push(KvOp::Put(bkeys::RDB_FLOOR, &watermark));
            for k in &del_keys {
                ops.push(KvOp::Delete(k.as_slice()));
            }
            if let Some((ref ik, ref iv)) = intent {
                ops.push(KvOp::Put(ik.as_slice(), iv.as_slice()));
            }
            commit_rdb_kv_ops_durable(store, durability, 0, &ops)?;
            total_pruned += pruned_in_page;
        }
        drop(hist_guard);
        if has_intent {
            let _ = drain_rdb_release_intents_durable(store, slab, durability)?;
        }
        cursor = next_cursor;
        if page_len < page_limit {
            if min_pin.is_none() {
                prune_branch_ts_if_no_history(store, durability)?;
            }
            break;
        }
    }
    Ok(total_pruned)
}

fn prune_branch_ts_if_no_history(store: &Store, durability: &dyn KvDurabilityPort) -> Result<()> {
    let hist_lock = branch::history_maintenance_lock(store);
    loop {
        let _hist_guard = hist_lock.lock();
        let snap = store.snapshot()?;
        if min_active_pin_generation(&snap)?.is_some() {
            return Ok(());
        }
        if !snap.may_contain_prefix(RDB_TS) {
            break;
        }
        let page = snap.scan_prefix(RDB_TS, None, DELETE_BATCH_LIMIT)?;
        if page.entries.is_empty() {
            break;
        }
        let keys: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
        drop(page);
        drop(snap);
        let ops: Vec<KvOp<'_>> = keys.iter().map(|k| KvOp::Delete(k.as_slice())).collect();
        commit_rdb_kv_ops_durable(store, durability, 0, &ops)?;
    }
    Ok(())
}
