#![forbid(unsafe_code)]
//! Snapshot-to-main COW block volume restoration for detached block volumes.

use super::get_block_volume;
use crate::{
    block::format::{SCOPE_BYTES, SECTOR_KEY_BYTES, Scope, State, Status, load},
    branch::{BranchOverlayView, BranchStore, OwnedKvOp},
};
use branch::keys;
use contracts::{
    block::{BlockVolumeRestoreResp, BlockVolumeStatus, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, BranchStatus},
    routing::ShardId,
    storage::{KvBatchOp, encode_tkv1_ops},
};
use model::{Error, Result};
use std::collections::BTreeSet;

fn collect_restore_sector_keys(
    snap: &volume::Snapshot,
    scope: &Scope,
    sector_limit: u64,
    overlay: &BranchOverlayView,
) -> Result<BTreeSet<Vec<u8>>> {
    let mut keys_set = BTreeSet::new();
    // 1. Collect sectors modified inside the snapshot/branch ancestor overlay chain.
    for ancestor in overlay.parent_chain() {
        let mut pfx = keys::branch_overlay_prefix(ancestor);
        pfx.extend_from_slice(scope.key());
        let ov_base = keys::branch_overlay_prefix(ancestor);
        crate::scan_prefix_paged(snap, &pfx).visit(|k, _| {
            if let Some(uk) = k.strip_prefix(ov_base.as_slice())
                && uk.len() == SECTOR_KEY_BYTES
                && uk.starts_with(scope.key())
                && model::binary::read_u64_be(&uk[SCOPE_BYTES..])? < sector_limit
            {
                keys_set.insert(uk.to_vec());
            }
            Ok(())
        })?;
    }
    // 2. Collect sectors written on `main` after the snapshot's base generation via `\x82branch_hgen/`.
    let as_of_gen = overlay.as_of_generation();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = branch::changed_since(
            snap,
            Some(scope.key()),
            as_of_gen,
            cursor.as_deref(),
            crate::SCAN_PAGE,
        )?;
        for entry in page.keys {
            if entry.key.len() == SECTOR_KEY_BYTES
                && model::binary::read_u64_be(&entry.key[SCOPE_BYTES..])? < sector_limit
            {
                keys_set.insert(entry.key);
            }
        }
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    Ok(keys_set)
}

/// Restore a detached block volume's `main` sectors to the exact COW snapshot state of `branch_id`,
/// committing every restored batch through `branch_store`'s [`contracts::storage::KvDurabilityPort`].
///
/// Fails closed with `Error::Conflict` if the volume is currently attached, retired, relocating,
/// or if the shard is fenced/follower.
pub fn restore_volume_cow_branch(
    branch_store: &BranchStore,
    shard: Option<ShardId>,
    volume: VolumeId,
    branch_id: &BranchId,
) -> Result<BlockVolumeRestoreResp> {
    if branch_id.is_main() {
        return Err(Error::InvalidArgument(
            "cannot restore block volume from main".into(),
        ));
    }
    let store = branch_store.store();
    let durability = branch_store.bridge();
    durability.before_write(0)?;
    let volume_locks = crate::block::volume_locks_for_store(store.id());
    let _volume_guard = volume_locks.write(volume);
    let info = get_block_volume(store, shard, volume)?.ok_or(Error::NotFound)?;
    if info.status != BlockVolumeStatus::Detached {
        return Err(Error::Conflict(
            "cannot restore snapshot onto an attached or non-detached block volume; detach volume first".into(),
        ));
    }
    let branch_ref = branch_store.get_branch(branch_id)?;
    if branch_ref.status == BranchStatus::Deleted {
        return Err(Error::NotFound);
    }
    let expected_scope = BranchScope::Volume(volume.to_hex());
    if branch_ref.scope != expected_scope {
        return Err(Error::InvalidArgument(
            "snapshot branch does not belong to target block volume".into(),
        ));
    }

    let scope = Scope::new(info.shard, volume)?;
    let sector_limit = info.capacity_bytes / SECTOR_BYTES as u64;
    let overlay = branch_store.open_view(branch_id, None)?;
    let snap = store.snapshot()?;
    let affected = collect_restore_sector_keys(&snap, &scope, sector_limit, &overlay)?;

    let mut plan: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::with_capacity(affected.len());
    for sector_key in affected {
        let desired = overlay.get(&sector_key)?;
        let current = snap.get(&sector_key)?.map(|v| v.as_slice().to_vec());
        if desired != current {
            plan.push((sector_key, desired));
        }
    }
    let snap_gen = snap.generation();
    drop(snap);

    let now_ms = model::time::now_ms();
    if plan.is_empty() {
        durability.before_write(0)?;
        // Re-verify detached state before returning success on a no-op restore.
        let latest = load(store.get(scope.key())?)?;
        if latest.status != Status::Detached {
            return Err(Error::Conflict(
                "cannot restore snapshot onto an attached or non-detached block volume; detach volume first".into(),
            ));
        }
        return Ok(BlockVolumeRestoreResp {
            volume_id: info.volume_id,
            branch_id: branch_id.as_str().to_owned(),
            shard: info.shard,
            restored_sectors: 0,
            deleted_sectors: 0,
            committed_generation: snap_gen,
            restored_at_ms: now_ms,
        });
    }

    let limits = store.limits();
    let max_by_ops = limits.max_write_operations.saturating_sub(7) / 3;
    let max_by_bytes = limits.max_write_bytes / (SECTOR_KEY_BYTES * 2 + SECTOR_BYTES * 2 + 64);
    let batch_size = max_by_ops.min(max_by_bytes).clamp(1, 32);

    let mut restored_sectors = 0u64;
    let mut deleted_sectors = 0u64;
    let mut committed_generation = snap_gen;
    for chunk in plan.chunks(batch_size) {
        // Serialize planning snapshot, pin check, monotonic MAIN_LAST_GEN/history generation,
        // and TKV1 commit against concurrent restores and branch catalog mutations on the same store.
        // Lock order: volume_locks -> BRANCH_CATALOG_LOCK (matches clone_volume_cow_branch).
        let _catalog_guard = crate::branch::lock_catalog();
        let _frontier = branch_store.pin_cache().history_writer();
        durability.before_write(0)?;
        let snap = store.snapshot()?;
        let state_bytes = snap
            .get(scope.key())?
            .ok_or(Error::NotFound)?
            .as_slice()
            .to_vec();
        let state = State::decode(&state_bytes)?;
        if state.status != Status::Detached {
            return Err(Error::Conflict(
                "cannot restore snapshot onto an attached or non-detached block volume; detach volume first".into(),
            ));
        }
        let pinned = branch_store.pin_cache().has_any_pins_snap(&snap)?;
        let stamp_marker = pinned && branch::should_stamp_ready_marker(&snap)?;
        let main_last_gen = crate::branch::read_main_last_write_gen_snap(&snap)?;
        let write_gen =
            contracts::branch_cow::next_history_generation(snap.generation(), main_last_gen)?;
        let write_gen_bytes = write_gen.to_be_bytes();
        let ts_key = keys::branch_ts_key(now_ms, write_gen);

        let mut preimages: Vec<OwnedKvOp> = if pinned {
            Vec::with_capacity(chunk.len() * 2 + usize::from(stamp_marker))
        } else {
            Vec::new()
        };
        let mut chunk_restored = 0u64;
        let mut chunk_deleted = 0u64;
        for (sector_key, desired) in chunk {
            if pinned {
                let change = if desired.is_some() {
                    keys::HistoryChangeKind::Put
                } else {
                    keys::HistoryChangeKind::Delete
                };
                preimages.extend(crate::branch::record_main_preimage_ops(
                    &snap, sector_key, write_gen, change,
                )?);
            }
            match desired {
                Some(_) => chunk_restored = chunk_restored.saturating_add(1),
                None => chunk_deleted = chunk_deleted.saturating_add(1),
            }
        }
        if stamp_marker {
            preimages.push(OwnedKvOp::Put(
                keys::HIST_GEN_MARKER.to_vec(),
                keys::HIST_GEN_MARKER_VALUE.to_vec(),
            ));
        }
        drop(snap);

        let mut batch_ops: Vec<KvBatchOp<'_>> =
            Vec::with_capacity(preimages.len() + chunk.len() + 2);
        for pre in &preimages {
            match pre {
                OwnedKvOp::Put(k, v) => batch_ops.push(KvBatchOp::Put(k, v)),
                OwnedKvOp::Delete(k) => batch_ops.push(KvBatchOp::Delete(k)),
            }
        }
        for (sector_key, desired) in chunk {
            match desired {
                Some(bytes) => batch_ops.push(KvBatchOp::Put(sector_key, bytes)),
                None => batch_ops.push(KvBatchOp::Delete(sector_key)),
            }
        }
        batch_ops.push(KvBatchOp::Put(keys::MAIN_LAST_GEN, &write_gen_bytes));
        batch_ops.push(KvBatchOp::Put(&ts_key, &write_gen_bytes));

        let encoded = encode_tkv1_ops(
            batch_ops,
            chunk.len().saturating_mul(SECTOR_BYTES + 64) + 256,
        )?;
        if !durability.commit_kv_ops(0, &encoded, &mut contracts::slab::CommitGuards::new())? {
            crate::approval::table_kv::apply_tkv1_bytes(store, &encoded)?;
        }
        let gen_after = store.generation()?;
        durability.after_commit(0, gen_after)?;
        restored_sectors = restored_sectors.saturating_add(chunk_restored);
        deleted_sectors = deleted_sectors.saturating_add(chunk_deleted);
        committed_generation = gen_after.max(write_gen);
    }

    Ok(BlockVolumeRestoreResp {
        volume_id: info.volume_id,
        branch_id: branch_id.as_str().to_owned(),
        shard: info.shard,
        restored_sectors,
        deleted_sectors,
        committed_generation,
        restored_at_ms: now_ms,
    })
}
