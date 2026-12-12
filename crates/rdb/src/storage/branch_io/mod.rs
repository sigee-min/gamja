//! Zero-copy `0ms` COW SQL database branching and `AS OF SYSTEM TIME` history I/O
//! unified onto canonical `crates/branch` (`BranchView`, `View`, `BranchSelector`,
//! `pin_cache_for_store`, `\x82branch*` / `\x82br/`) with branch-safe TOAST lifecycle.

mod commit_lock;
mod ops;

pub use commit_lock::{StoreCommitGuard, StoreCommitLock, store_commit_lock};
pub(crate) use ops::superseded_intra_tx_toast;
pub use ops::{
    BranchCommitRequest, CommitOutcome, LogicalMutation, RangeScanSpec,
    commit_branch_mutations_locked, read_key, scan_prefix_all, visit_prefix_stream,
    visit_range_stream,
};

use super::{
    keys::{RDB_NS_PREFIX, is_rdb_row_key},
    tuple::collect_toast_ptrs_raw,
};
use branch::{
    codec::{State, decode_ref, encode_branch_ref},
    keys as bkeys, pin_cache_for_store,
};
use contracts::{
    branch::{BranchFrameFormat, BranchId, BranchRef, BranchScope, BranchStatus},
    slab::{ExtentPtr, SlabPort},
};
use model::{Error, Result, time::now_ms};
use std::sync::Arc;
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Snapshot, Store};

/// Persisted monotonic MVCC commit sequence key stored inside each shard [`Store`].
pub const RDB_COMMIT_SEQ_KEY: &[u8] = b"\x83rdb_sys/commit_seq";
const DELETE_BATCH_LIMIT: usize = volume::tree::MAX_SCAN;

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

pub(super) fn read_main_last_gen_snap(snap: &Snapshot) -> Result<u64> {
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

pub(super) fn has_active_child_branch(snap: &Snapshot, parent_id: &BranchId) -> Result<bool> {
    if !snap.may_contain_prefix(bkeys::META) {
        return Ok(false);
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(bkeys::META, cursor.as_deref(), volume::tree::MAX_SCAN)?;
        if page.entries.is_empty() {
            return Ok(false);
        }
        let len = page.entries.len();
        cursor = page.entries.last().map(|(k, _)| k.clone());
        for (_, val) in &page.entries {
            let meta = decode_ref(val)?;
            if meta.status == BranchStatus::Active && meta.parent_branch.as_ref() == Some(parent_id)
            {
                return Ok(true);
            }
        }
        if len < volume::tree::MAX_SCAN {
            return Ok(false);
        }
    }
}

/// Create a `0ms` COW branch record + generation pin in `store` for
/// `CREATE DATABASE <target> TEMPLATE <source>` using canonical `crates/branch` keys.
pub fn create_cow_branch(
    store: &Arc<Store>,
    branch_name: &str,
    parent_branch: Option<&str>,
    scope_name: &str,
    base_commit_seq: u64,
    frame_format: BranchFrameFormat,
) -> Result<BranchRef> {
    let branch_id = BranchId::parse(branch_name)?;
    let parent_id = parent_branch.map(BranchId::parse).transpose()?;
    let store_lock = store_commit_lock(store);
    let _store_guard = store_lock.lock();
    let now = now_ms();
    let pre_snap = store.snapshot()?;
    let base_main_write_gen = read_main_last_gen_snap(&pre_snap)?.max(base_commit_seq);
    let base_target_overlay_gen = match parent_id.as_ref().filter(|p| !p.is_main()) {
        Some(pid) => read_branch_state_snap(&pre_snap, pid)?.last_overlay_gen,
        None => 0,
    };
    let stamp_marker = branch::should_stamp_ready_marker(&pre_snap)?;
    drop(pre_snap);

    let meta = BranchRef {
        branch_id: branch_id.clone(),
        parent_branch: parent_id,
        scope: BranchScope::Namespace(scope_name.to_owned()),
        base_generation: base_commit_seq,
        base_timestamp_ms: now,
        created_at_ms: now,
        overlay_key_count: 0,
        status: BranchStatus::Active,
        owner: None,
    };
    let state = State {
        base_main_write_gen,
        base_target_overlay_gen,
        last_overlay_gen: 0,
    };
    let meta_key = bkeys::branch_meta_key(&branch_id);
    let encoded_meta = encode_branch_ref(&meta, frame_format)?;
    let pin_key = bkeys::branch_pin_key(base_commit_seq, &branch_id);
    let state_key = bkeys::branch_state_key(&branch_id);
    let encoded_state = state.encode();
    let ts_key = bkeys::branch_ts_key(now, base_commit_seq);
    let base_be = base_commit_seq.to_be_bytes();
    let main_last_be = base_main_write_gen.to_be_bytes();

    // Fail-closed: mark pin cache PRESENT before committing the pin key so no concurrent
    // main-trunk write can skip pre-image capture.
    let pin_cache = pin_cache_for_store(store.id());
    pin_cache.note_pin_created();
    let mut ops = vec![
        KvOp::Put(&meta_key, &encoded_meta),
        KvOp::Put(&pin_key, &encoded_state),
        KvOp::Put(&state_key, &encoded_state),
        KvOp::Put(&ts_key, &base_be),
        KvOp::Put(bkeys::MAIN_LAST_GEN, &main_last_be),
    ];
    if stamp_marker {
        ops.push(KvOp::Put(
            bkeys::HIST_GEN_MARKER,
            &bkeys::HIST_GEN_MARKER_VALUE,
        ));
    }
    let res = store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT);
    if let Err(err) = res {
        pin_cache.note_pin_deleted();
        return Err(err);
    }
    Ok(meta)
}

/// Pin an explicit `AS OF SYSTEM TIME` generation in `store` via canonical `\x82branch_pin/`
/// so subsequent mutations on `main` retain pre-images until unpinned.
pub fn pin_time_travel_point(store: &Arc<Store>, pin_name: &str, commit_seq: u64) -> Result<()> {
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
    let ts_key = bkeys::branch_ts_key(now, commit_seq);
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
    let res = store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT);
    if let Err(err) = res {
        pin_cache.note_pin_deleted();
        return Err(err);
    }
    Ok(())
}

/// Release an explicit time-travel pin created by [`pin_time_travel_point`] and prune any
/// unreferenced RDB history entries + their pinned TOAST extents.
pub fn unpin_time_travel_point(
    store: &Arc<Store>,
    pin_name: &str,
    commit_seq: u64,
    slab: &dyn SlabPort,
) -> Result<usize> {
    let bid = BranchId::parse(pin_name)?;
    let pin_key = bkeys::branch_pin_key(commit_seq, &bid);
    store.commit_kv_ops(&[KvOp::Delete(&pin_key)], DEFAULT_KV_COMMIT_TIMEOUT)?;
    pin_cache_for_store(store.id()).note_pin_deleted();
    prune_unpinned_rdb_history(store, slab)
}

/// Delete a COW branch overlay (`\x82br/<id>\0*`), overlay history (`\x82branch_ohist/<id>\0*`),
/// pin, and metadata from `store`, releasing branch-owned TOAST extents and pruning any
/// newly-unpinned `\x82branch_hist/\x83rdb/*` pre-images + their retained TOAST extents.
pub fn delete_cow_branch(
    store: &Arc<Store>,
    branch_name: &str,
    slab: &dyn SlabPort,
) -> Result<usize> {
    let bid = BranchId::parse(branch_name)?;
    let meta_key = bkeys::branch_meta_key(&bid);
    let snap = store.snapshot()?;
    let meta = snap.get_with(&meta_key, decode_ref)?;
    drop(snap);

    let overlay_pfx = bkeys::branch_overlay_prefix(&bid);
    let mut removed = delete_overlay_prefix_with_toast(store, &overlay_pfx, false, slab)?;
    let ohist_pfx = bkeys::branch_ohist_branch_prefix(&bid);
    removed += delete_overlay_prefix_with_toast(store, &ohist_pfx, true, slab)?;

    let state_key = bkeys::branch_state_key(&bid);
    let mut del_keys = vec![meta_key, state_key];
    if let Some(m) = meta {
        del_keys.push(bkeys::branch_pin_key(m.base_generation, &bid));
    } else {
        // Fallback sweep in case metadata was absent: locate any pin key belonging to `bid`.
        let snap = store.snapshot()?;
        if snap.may_contain_prefix(bkeys::PIN) {
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let page =
                    snap.scan_prefix(bkeys::PIN, cursor.as_deref(), volume::tree::MAX_SCAN)?;
                if page.entries.is_empty() {
                    break;
                }
                let len = page.entries.len();
                cursor = page.entries.last().map(|(k, _)| k.clone());
                for (k, _) in &page.entries {
                    if let Ok((_, pid)) = bkeys::decode_branch_pin_key(k)
                        && pid == bid
                    {
                        del_keys.push(k.clone());
                    }
                }
                if len < volume::tree::MAX_SCAN {
                    break;
                }
            }
        }
    }
    let ops: Vec<KvOp<'_>> = del_keys
        .iter()
        .map(|k| KvOp::Delete(k.as_slice()))
        .collect();
    store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    pin_cache_for_store(store.id()).note_pin_deleted();

    removed += prune_unpinned_rdb_history(store, slab)?;
    Ok(removed)
}

fn delete_overlay_prefix_with_toast(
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
        let page = snap.scan_prefix(prefix, None, DELETE_BATCH_LIMIT)?;
        if page.entries.is_empty() {
            break;
        }
        let mut keys_to_del: Vec<Vec<u8>> = Vec::with_capacity(page.entries.len());
        let mut toast_ptrs: Vec<ExtentPtr> = Vec::new();
        for (k, v) in &page.entries {
            let user_key = if is_ohist {
                bkeys::decode_branch_ohist_key(k).ok().map(|(_, uk, _)| uk)
            } else {
                bkeys::decode_branch_overlay_key(k).ok().map(|(_, uk)| uk)
            };
            if user_key.is_some_and(is_rdb_row_key)
                && let Ok(bkeys::OverlayHistoryEntry::Live(raw)) =
                    bkeys::decode_overlay_history_value(v)
            {
                toast_ptrs.extend(collect_toast_ptrs_raw(raw)?);
            }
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
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
        if intent.is_some() {
            let _ = drain_rdb_release_intents(store, slab)?;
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
        store.commit_kv_ops(&del_ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    }
    Ok(released_total)
}

/// Prune unreferenced `\x82branch_hist/\x83rdb/*` pre-images whose `write_gen <= min_active_pin_gen`
/// (or all RDB history entries when zero branch pins remain) and release their retained TOAST extents.
///
/// Serialized per-store with `branch::history_maintenance_lock` so concurrent history-index
/// backfill cannot re-index a pre-image deleted by RDB GC.
pub fn prune_unpinned_rdb_history(store: &Store, slab: &dyn SlabPort) -> Result<usize> {
    let _ = drain_rdb_release_intents(store, slab)?;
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
        let min_pin = min_active_pin_generation(&snap)?;
        if !snap.may_contain_prefix(&rdb_hist_prefix) {
            drop(snap);
            drop(hist_guard);
            if min_pin.is_none() {
                prune_branch_ts_if_no_history(store)?;
            }
            break;
        }
        let page = snap.scan_prefix(&rdb_hist_prefix, cursor.as_deref(), page_limit)?;
        if page.entries.is_empty() {
            drop(page);
            drop(snap);
            drop(hist_guard);
            if min_pin.is_none() {
                prune_branch_ts_if_no_history(store)?;
            }
            break;
        }
        let page_len = page.entries.len();
        let next_cursor = page.entries.last().map(|(k, _)| k.clone());
        let mut del_keys: Vec<Vec<u8>> = Vec::new();
        let mut pruned_in_page = 0usize;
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
                    freed_toast.extend(collect_toast_ptrs_raw(raw)?);
                }
                del_keys.push(hk.clone());
                del_keys.push(bkeys::branch_hist_gen_key(write_gen, user_key)?);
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
            for k in &del_keys {
                ops.push(KvOp::Delete(k.as_slice()));
            }
            if let Some((ref ik, ref iv)) = intent {
                ops.push(KvOp::Put(ik.as_slice(), iv.as_slice()));
            }
            store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
            total_pruned += pruned_in_page;
        }
        drop(hist_guard);
        if has_intent {
            let _ = drain_rdb_release_intents(store, slab)?;
        }
        cursor = next_cursor;
        if page_len < page_limit {
            if min_pin.is_none() {
                prune_branch_ts_if_no_history(store)?;
            }
            break;
        }
    }
    Ok(total_pruned)
}

fn prune_branch_ts_if_no_history(store: &Store) -> Result<()> {
    let hist_lock = branch::history_maintenance_lock(store);
    loop {
        let _hist_guard = hist_lock.lock();
        let snap = store.snapshot()?;
        if min_active_pin_generation(&snap)?.is_some() {
            return Ok(());
        }
        if snap.may_contain_prefix(bkeys::HIST)
            && !snap.scan_prefix(bkeys::HIST, None, 1)?.entries.is_empty()
        {
            return Ok(());
        }
        if !snap.may_contain_prefix(bkeys::TS) {
            break;
        }
        let page = snap.scan_prefix(bkeys::TS, None, DELETE_BATCH_LIMIT)?;
        if page.entries.is_empty() {
            break;
        }
        let keys: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
        drop(page);
        drop(snap);
        let ops: Vec<KvOp<'_>> = keys.iter().map(|k| KvOp::Delete(k.as_slice())).collect();
        store.commit_kv_ops(&ops, DEFAULT_KV_COMMIT_TIMEOUT)?;
    }
    Ok(())
}
