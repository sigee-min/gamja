//! Zero-copy `0ms` COW SQL database branching and `AS OF SYSTEM TIME` history I/O
//! unified onto canonical `crates/branch` (`BranchView`, `View`, `BranchSelector`,
//! `pin_cache_for_store`, `\x82branch*` / `\x82br/`) with branch-safe TOAST lifecycle.

mod adapter;
mod delta;
pub(crate) use delta::DeltaCut;
mod merge;
pub use adapter::RdbBranchAdapter;
mod ops;
mod toast;
pub(crate) use toast::{ReclaimPage, Retirement};

pub(crate) mod preflight {
    use super::{
        DELETE_BATCH_LIMIT, RDB_NS_PREFIX, Retirement, bkeys, is_rdb_row_key, now_ms,
        ops::visit_raw_prefix,
    };
    use contracts::branch::BranchId;
    use model::Result;
    use volume::Snapshot;

    pub(crate) fn rows(snap: &Snapshot, branch: Option<&str>, prefix: &[u8]) -> Result<()> {
        if let Some(name) = branch {
            return overlay(
                snap,
                &bkeys::branch_overlay_key(&BranchId::parse(name)?, prefix)?,
                false,
            );
        }
        visit_raw_prefix(snap, prefix, DELETE_BATCH_LIMIT, |k, v| {
            if is_rdb_row_key(k) {
                Retirement::default().collect(snap, k, v)?;
            }
            Ok(())
        })
    }

    pub(super) fn overlay(snap: &Snapshot, prefix: &[u8], history: bool) -> Result<()> {
        visit_raw_prefix(snap, prefix, DELETE_BATCH_LIMIT, |k, v| {
            collect_overlay(&mut Retirement::default(), snap, k, v, history)
        })
    }

    pub(super) fn collect_overlay(
        page: &mut Retirement,
        snap: &Snapshot,
        k: &[u8],
        v: &[u8],
        history: bool,
    ) -> Result<()> {
        let (owner, row) = if history {
            let (branch, key, _) = bkeys::decode_branch_ohist_key(k)?;
            (
                bkeys::branch_overlay_key(&branch, &key)?,
                is_rdb_row_key(&key),
            )
        } else {
            (
                k.to_vec(),
                is_rdb_row_key(bkeys::decode_branch_overlay_key(k)?.1),
            )
        };
        if row
            && let bkeys::OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(v)?
        {
            page.collect(snap, &owner, raw)?;
        }
        Ok(())
    }

    pub(crate) fn history(snap: &Snapshot, floor: Option<u64>) -> Result<()> {
        branch::require_ordered_history(snap)?;
        let prefix = bkeys::history_namespace(RDB_NS_PREFIX);
        visit_raw_prefix(snap, &prefix, DELETE_BATCH_LIMIT, |k, v| {
            let (key, generation) = bkeys::decode_branch_hist_key(k)?;
            if floor.is_none_or(|min| generation <= min)
                && is_rdb_row_key(&key)
                && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(v)?
            {
                Retirement::default().collect(snap, &key, raw)?;
            }
            Ok(())
        })
    }

    pub(super) fn after_unpin(snap: &Snapshot, pin: &[u8]) -> Result<Option<u64>> {
        let mut remove = snap
            .get(pin)?
            .map(|v| contracts::branch_cow::pins::decode(pin, &v).map(|p| p.generation))
            .transpose()?;
        let mut floor: Option<u64> = None;
        branch::history_pins::visit_history_pins(snap, now_ms(), |generation| {
            if remove == Some(generation) {
                remove = None;
            } else {
                floor = Some(floor.map_or(generation, |old| old.min(generation)));
            }
            Ok(())
        })?;
        history(snap, floor)?;
        Ok(floor)
    }
}

pub use branch::pin_cache::{StoreCommitGuard, StoreCommitLock, store_commit_lock};
pub use ops::{
    BranchCommitRequest, CommitOutcome, LogicalMutation, RangeScanSpec,
    commit_branch_mutations_locked, read_key, scan_prefix_all, visit_prefix_stream,
    visit_range_stream,
};
pub(crate) use ops::{CommitMode, commit_at, superseded_intra_tx_toast};

use super::keys::{RDB_NS_PREFIX, is_rdb_row_key};
use crate::storage::commit_rdb_kv_ops_durable;
use branch::{codec::State, keys as bkeys, pin_cache_for_store};
use contracts::{
    branch::BranchId,
    branch_cow::pins::{self, HistoryPinKind, HistoryPinScope},
    slab::SlabPort,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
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

fn read_u64_snap(snap: &Snapshot, key: &[u8], err: &'static str) -> Result<u64> {
    snap.get_with(key, |raw| {
        if raw.len() != 8 {
            return Err(Error::corruption(err));
        }
        model::binary::read_u64_be(raw)
    })
    .map(|opt| opt.unwrap_or(0))
}

pub(super) fn read_persisted_commit_seq_snap(snap: &Snapshot) -> Result<u64> {
    read_u64_snap(
        snap,
        RDB_COMMIT_SEQ_KEY,
        "corrupt RDB persisted commit_seq length",
    )
}

pub(crate) fn read_main_last_gen_snap(snap: &Snapshot) -> Result<u64> {
    read_u64_snap(
        snap,
        bkeys::MAIN_LAST_GEN,
        "corrupt branch main last_write_gen",
    )
}

pub(super) fn read_branch_state_snap(snap: &Snapshot, branch_id: &BranchId) -> Result<State> {
    Ok(branch::view::read_branch_state_snap(snap, branch_id)?.unwrap_or_default())
}

/// Pin an explicit `AS OF SYSTEM TIME` generation in `store` via `contracts::branch_cow::pins`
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
    let pin_key = pins::key(
        commit_seq,
        HistoryPinScope::Global,
        HistoryPinKind::TimeTravelPoint,
        &bid,
    );
    let ts_key = timestamp_key(now, commit_seq);
    let seq_be = commit_seq.to_be_bytes();
    let main_last_be = main_last_gen.to_be_bytes();

    let pin_cache = pin_cache_for_store(store.id());
    pin_cache.note_pin_created();
    let mut ops = vec![
        KvOp::Put(&pin_key, &[]),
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
    let pin_key = pins::key(
        commit_seq,
        HistoryPinScope::Global,
        HistoryPinKind::TimeTravelPoint,
        &BranchId::parse(pin_name)?,
    );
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
        let page = snap.scan_prefix(prefix, None, DELETE_BATCH_LIMIT)?;
        if page.entries.is_empty() {
            break;
        }
        let mut retired = Retirement::default();
        let mut budget = ReclaimPage::default();
        let mut ops = Vec::with_capacity(page.entries.len());
        for (k, v) in &page.entries {
            preflight::collect_overlay(&mut retired, &snap, k, v, is_ohist)?;
            if !budget.admit(store, ops.len() + 1, &mut retired)? {
                break;
            }
            ops.push(KvOp::Delete(k));
        }
        if retired.commit(store, durability, 0, &snap, &ops, None)? {
            drain_rdb_release_intents(store, slab)?;
        }
        total_deleted += ops.len();
    }
    Ok(total_deleted)
}

/// Find the lowest active `\x82branch_pin/` generation in `snap`, or `None` if zero pins exist.
pub fn min_active_pin_generation(snap: &Snapshot) -> Result<Option<u64>> {
    branch::min_active_pin_generation(snap)
}

pub use volume::drain_slab_release_intents as drain_rdb_release_intents;

/// Prune unreferenced `\x82branch_hi2/\x83rdb/*` pre-images whose `write_gen <= min_active_pin_gen`
/// (or all RDB history entries when zero branch pins remain) and release their retained TOAST extents.
///
/// Serialize with other history pruning on the same store.
pub fn prune_unpinned_rdb_history(store: &Store, slab: &dyn SlabPort) -> Result<usize> {
    let lock = store_commit_lock(store);
    let guard = lock.lock();
    let snap = store.snapshot()?;
    let floor = min_active_pin_generation(&snap)?;
    preflight::history(&snap, floor)?;
    drop(snap);
    prune_unpinned_rdb_history_durable(&guard, store, slab, &NoopKvDurabilityPort, floor)
}

/// The owner reserves live authority for one mutation at a time. Ordinary
/// DDL uses the same page machinery without an external publication.
#[derive(Default)]
pub(crate) struct ReclaimFence<'a> {
    pub(crate) checkpoint: Option<Vec<u8>>,
    pub(crate) reserve: Option<&'a mut Reserve<'a>>,
}
type Reserve<'a> =
    dyn FnMut(&mut dyn FnMut(model::KvCommitDeadline) -> Result<()>) -> Result<()> + 'a;

impl ReclaimFence<'_> {
    pub(crate) fn run(
        &mut self,
        effect: impl FnOnce(Option<model::KvCommitDeadline>) -> Result<()>,
    ) -> Result<()> {
        let Some(reserve) = &mut self.reserve else {
            return effect(None);
        };
        let mut once = Some(effect);
        reserve(&mut |deadline| {
            let run = once
                .take()
                .ok_or_else(|| Error::conflict("duplicate reclaim vote"))?;
            run(Some(deadline))
        })?;
        if once.is_some() {
            return Err(Error::outcome_unknown("missing reclaim vote"));
        }
        Ok(())
    }
}

pub(crate) fn prune_unpinned_rdb_history_durable(
    guard: &StoreCommitGuard<'_>,
    store: &Store,
    slab: &dyn SlabPort,
    durability: &dyn KvDurabilityPort,
    floor: Option<u64>,
) -> Result<usize> {
    prune_history(
        Some(guard),
        store,
        slab,
        durability,
        floor,
        RDB_NS_PREFIX,
        &mut ReclaimFence::default(),
    )
}

/// A prefix filter can return false positives. Confirm work before reserving
/// a signed step, then read the actual page again under the fence.
pub(crate) fn has_reclaim_page(store: &Store, prefix: &[u8], after: Option<&[u8]>) -> Result<bool> {
    Ok(!store
        .snapshot()?
        .scan_prefix(prefix, after, 1)?
        .entries
        .is_empty())
}

pub(crate) fn prune_history(
    guard: Option<&StoreCommitGuard<'_>>,
    store: &Store,
    slab: &dyn SlabPort,
    durability: &dyn KvDurabilityPort,
    floor: Option<u64>,
    prefix: &[u8],
    fence: &mut ReclaimFence<'_>,
) -> Result<usize> {
    if guard.is_some_and(|g| g.store_id() != store.id()) {
        return Err(Error::conflict("wrong history store guard"));
    }
    if guard.is_some() {
        drain_rdb_release_intents(store, slab)?;
    }
    let rdb_hist_prefix = bkeys::history_namespace(prefix);
    let hist_lock = branch::history_maintenance_lock(store);
    let mut total_pruned = 0usize;
    let mut cursor: Option<Vec<u8>> = None;
    let key = fence.checkpoint.clone();
    let writer = store_commit_lock(store);
    loop {
        if guard.is_none() && !has_reclaim_page(store, &rdb_hist_prefix, cursor.as_deref())? {
            break;
        }
        let mut done = false;
        let mut has_intent = false;
        fence.run(|deadline| {
            let _held = guard.is_none().then(|| writer.lock());
            let hist_guard = hist_lock.lock();
            let snap = store.snapshot()?;
            branch::require_ordered_history(&snap)?;
            // Never expand eligibility beyond the preflight cut if a lease expires.
            let min_pin = floor
                .into_iter()
                .chain(min_active_pin_generation(&snap)?)
                .min();
            let page = snap.scan_prefix(&rdb_hist_prefix, cursor.as_deref(), DELETE_BATCH_LIMIT)?;
            if page.entries.is_empty() {
                drop(page);
                drop(snap);
                drop(hist_guard);
                if prefix == RDB_NS_PREFIX && min_pin.is_none() {
                    prune_branch_ts_if_no_history(store, durability)?;
                }
                done = true;
                return Ok(());
            }
            let mut budget = ReclaimPage::default();
            budget.checkpoint = key.clone().zip(deadline);
            let mut del_keys: Vec<Vec<u8>> = Vec::new();
            let mut removed_through = bkeys::history_floor(&snap, bkeys::RDB_FLOOR)?;
            let mut retired = Retirement::default();
            let mut through = None;
            for (hk, hv) in &page.entries {
                let (user_key, write_gen) = bkeys::decode_branch_hist_key(hk)?;
                if min_pin.is_none_or(|min_gen| write_gen <= min_gen) {
                    if is_rdb_row_key(&user_key)
                        && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(hv)?
                    {
                        retired.collect(&snap, &user_key, raw)?;
                    }
                    // One floor watermark and both indexes of each removed pre-image.
                    if !budget.admit(store, 1 + del_keys.len() + 2, &mut retired)? {
                        break;
                    }
                    del_keys.push(hk.clone());
                    del_keys.push(bkeys::branch_hist_gen_key(write_gen, &user_key)?);
                    removed_through = removed_through.max(write_gen);
                }
                through = Some(hk);
            }
            cursor = through.cloned();
            drop(page);
            if !del_keys.is_empty() {
                let watermark = removed_through.to_be_bytes();
                let mut ops = vec![KvOp::Put(bkeys::RDB_FLOOR, &watermark)];
                ops.extend(del_keys.iter().map(|k| KvOp::Delete(k)));
                let checkpoint = model::ChunkId::from_bytes(&del_keys[0]);
                if let Some(k) = &key {
                    ops.push(KvOp::Put(k, &checkpoint.0));
                }
                has_intent = retired.commit(store, durability, 0, &snap, &ops, deadline)?;
                total_pruned += budget.rows;
            }
            drop(snap);
            drop(hist_guard);
            Ok(())
        })?;
        if done {
            break;
        }
        if has_intent {
            fence.run(|_| drain_rdb_release_intents(store, slab).map(drop))?;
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

#[test]
fn signed_reclaim_skips_empty_history_after_retained_key() -> Result<()> {
    use crate::storage::keys::{db_index_prefix, index_entry_key};
    use contracts::test_support::MemSlab;

    let dir = tempfile::tempdir()?;
    let group = volume::device::Group::create_image(dir.path().join("history"), 16 << 20)?;
    let store = Store::new(group, volume::Limits::default())?;
    // The retained key keeps the prefix positive even after the cursor passes it.
    let key = index_entry_key(1, 2, 3, b"value", None);
    let (history, index) = bkeys::branch_hist_pair_keys(&key, 2)?;
    store.commit_kv_ops(
        &[
            KvOp::Put(&history, &bkeys::encode_tombstone()),
            KvOp::Put(&index, &bkeys::HistoryChangeKind::Put.encode()),
            KvOp::Put(bkeys::HIST_GEN_MARKER, &bkeys::HIST_GEN_MARKER_VALUE),
        ],
        volume::DEFAULT_KV_COMMIT_TIMEOUT,
    )?;
    let mut votes = 0;
    let pruned = prune_history(
        None,
        &store,
        &MemSlab::default(),
        &NoopKvDurabilityPort,
        Some(1),
        &db_index_prefix(1),
        &mut ReclaimFence {
            checkpoint: None,
            reserve: Some(&mut |effect| {
                votes += 1;
                effect(model::KvCommitDeadline {
                    operation: model::OperationId(1),
                    before_ms: u64::MAX,
                })
            }),
        },
    )?;
    assert_eq!(pruned, 0);
    assert_eq!(votes, 1);
    Ok(())
}
