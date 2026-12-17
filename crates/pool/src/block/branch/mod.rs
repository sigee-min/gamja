#![forbid(unsafe_code)]
//! O(1) COW block volume cloning, overlay I/O, diff, and restore via `BranchStore` + `BranchOverlayView`.

mod clone;
mod snapshot;

pub use clone::{BlockBranchVolume, clone_volume_cow_branch, open_volume_cow_branch};
pub use snapshot::restore_volume_cow_branch;

use super::format::{
    PREFIX, SCOPE_BYTES, SECTOR_KEY_BYTES, SHARD_PREFIX_BYTES, Scope, State, Status,
};
use contracts::{
    block::{BlockVolumeInfo, VolumeId},
    routing::ShardId,
};
use model::Result;
use volume::Store;

/// Maximum number of block volumes returned by a single [`list_block_volumes`] call.
pub const MAX_LIST_BLOCK_VOLUMES: usize = 1024;

fn volume_info_from_state(shard: ShardId, volume: VolumeId, state: State) -> BlockVolumeInfo {
    BlockVolumeInfo {
        volume_id: volume.to_hex(),
        shard,
        owner_epoch: state.owner_epoch,
        capacity_bytes: state.bytes,
        status: state.status.to_contract(),
        attachment_generation: state.attachment.generation,
    }
}

fn scope_skip_cursor(scope_prefix: &[u8]) -> [u8; SECTOR_KEY_BYTES] {
    let mut cursor = [0xFFu8; SECTOR_KEY_BYTES];
    let n = scope_prefix.len().min(SCOPE_BYTES);
    cursor[..n].copy_from_slice(&scope_prefix[..n]);
    cursor
}

/// Enumerate real block volumes persisted in `store` in `O(#volumes)` seeks (never scans sectors).
pub fn list_block_volumes(
    store: &Store,
    shard: Option<ShardId>,
    limit: usize,
) -> Result<Vec<BlockVolumeInfo>> {
    let cap = limit.clamp(1, MAX_LIST_BLOCK_VOLUMES);
    let snap = store.snapshot()?;
    let prefix: Vec<u8> = match shard {
        Some(s) => Scope::shard_prefix(s).to_vec(),
        None => PREFIX.to_vec(),
    };
    if !snap.may_contain_prefix(&prefix) {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    while out.len() < cap {
        let page = snap.scan_prefix(&prefix, cursor.as_deref(), 1)?;
        let Some((key, val)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(&prefix) {
            break;
        }
        if key.len() == SCOPE_BYTES {
            let shard_id = ShardId(model::binary::read_u32_be(
                &key[PREFIX.len()..SHARD_PREFIX_BYTES],
            )?);
            let vol_id = VolumeId(model::binary::read_bytes::<16>(
                &key[SHARD_PREFIX_BYTES..SCOPE_BYTES],
            )?);
            let state = State::decode(val)?;
            if state.status != Status::Retired {
                out.push(volume_info_from_state(shard_id, vol_id, state));
            }
            cursor = Some(scope_skip_cursor(key).to_vec());
        } else if key.len() > SCOPE_BYTES {
            cursor = Some(scope_skip_cursor(&key[..SCOPE_BYTES]).to_vec());
        } else {
            cursor = Some(key.clone());
        }
    }
    Ok(out)
}

/// Look up a single real block volume by `volume` ID (optionally constrained to `shard`).
pub fn get_block_volume(
    store: &Store,
    shard: Option<ShardId>,
    volume: VolumeId,
) -> Result<Option<BlockVolumeInfo>> {
    volume.validate()?;
    if let Some(s) = shard {
        let scope = Scope::new(s, volume)?;
        let snap = store.snapshot()?;
        let Some(state) = snap.get_with(scope.key(), State::decode)? else {
            return Ok(None);
        };
        return Ok(Some(volume_info_from_state(s, volume, state)));
    }
    let snap = store.snapshot()?;
    if !snap.may_contain_prefix(PREFIX) {
        return Ok(None);
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(PREFIX, cursor.as_deref(), 1)?;
        let Some((key, val)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(PREFIX) {
            break;
        }
        if key.len() == SCOPE_BYTES {
            let shard_id = ShardId(model::binary::read_u32_be(
                &key[PREFIX.len()..SHARD_PREFIX_BYTES],
            )?);
            let vol_id = VolumeId(model::binary::read_bytes::<16>(
                &key[SHARD_PREFIX_BYTES..SCOPE_BYTES],
            )?);
            if vol_id == volume {
                let state = State::decode(val)?;
                return Ok(Some(volume_info_from_state(shard_id, vol_id, state)));
            }
            cursor = Some(scope_skip_cursor(key).to_vec());
        } else if key.len() > SCOPE_BYTES {
            cursor = Some(scope_skip_cursor(&key[..SCOPE_BYTES]).to_vec());
        } else {
            cursor = Some(key.clone());
        }
    }
    Ok(None)
}

/// Visit every non-retired block volume stripe persisted in `snap` without a 1,024-record cap.
pub fn visit_live_block_volumes(
    snap: &volume::Snapshot,
    mut visit: impl FnMut(VolumeId) -> Result<()>,
) -> Result<()> {
    if !snap.may_contain_prefix(PREFIX) {
        return Ok(());
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(PREFIX, cursor.as_deref(), 1)?;
        let Some((key, val)) = page.entries.first() else {
            break;
        };
        if !key.starts_with(PREFIX) {
            break;
        }
        if key.len() == SCOPE_BYTES {
            let vol_id = VolumeId(model::binary::read_bytes::<16>(
                &key[SHARD_PREFIX_BYTES..SCOPE_BYTES],
            )?);
            let state = State::decode(val)?;
            if state.status != Status::Retired {
                visit(vol_id)?;
            }
            cursor = Some(scope_skip_cursor(key).to_vec());
        } else if key.len() > SCOPE_BYTES {
            cursor = Some(scope_skip_cursor(&key[..SCOPE_BYTES]).to_vec());
        } else {
            cursor = Some(key.clone());
        }
    }
    Ok(())
}

/// Return `true` if `store` still contains any non-retired block stripe for `volume`.
pub fn has_live_block_volume(store: &Store, volume: VolumeId) -> Result<bool> {
    volume.validate()?;
    let snap = store.snapshot()?;
    let mut found = false;
    visit_live_block_volumes(&snap, |vol_id| {
        if vol_id == volume {
            found = true;
        }
        Ok(())
    })?;
    Ok(found)
}
