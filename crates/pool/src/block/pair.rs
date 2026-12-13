//! Writer-acquisition sector pairing for `ReadySectorPairing::AtWriter`.
use super::{
    Access, NativeBlockShard, SECTOR_BYTES, Scope, Transaction, WRITE_WAIT, checked_end,
    io::{is_zero_sector, load_state_from_snapshot, sector_kv_op},
    write_sector,
};
use contracts::block::{BufferedSectorWrite, VolumeId, shared_approval_error};
use model::{Error, Result};
use parking_lot::RwLockReadGuard;

type LockPair<'a> = (RwLockReadGuard<'a, ()>, Option<RwLockReadGuard<'a, ()>>);

struct ValidatedPair<'a> {
    cross_volume: bool,
    first: Result<&'a [u8; SECTOR_BYTES]>,
    second: Option<Result<(Option<Scope>, &'a [u8; SECTOR_BYTES])>>,
}

pub(super) fn write_cow_offered(
    owner: &NativeBlockShard,
    scope: Result<Scope>,
    first: BufferedSectorWrite,
    take: impl FnOnce() -> Option<BufferedSectorWrite>,
) -> (Result<()>, Option<Result<()>>) {
    let scope = match scope {
        Ok(scope) => scope,
        Err(error) => {
            let second = take().map(|_| Err(shared_approval_error(&error)));
            return (Err(error), second);
        }
    };

    let first_guard = owner.volume_locks.read(first.access.volume);
    let initially_pinned = match owner.store_generation_pinned() {
        Ok(pinned) => pinned,
        Err(error) => {
            let second = take().map(|_| Err(shared_approval_error(&error)));
            return (Err(error), second);
        }
    };

    if initially_pinned {
        let tx = owner.store.begin_write_wait(WRITE_WAIT);
        let peer = take();
        return finish_paired(peer.is_some(), || {
            let tx = tx?;
            let (_guards, tx) = ensure_locks(
                owner,
                first_guard,
                first.access.volume,
                peer.as_ref(),
                tx,
                || owner.store.begin_write_wait(WRITE_WAIT),
            )?;
            commit_pinned_pair(owner, &scope, &first, peer.as_ref(), tx)
        });
    }

    let overlay_guard = owner.store.begin_overlay_write_wait(WRITE_WAIT);
    let peer = take();
    finish_paired(peer.is_some(), || {
        let overlay_guard = overlay_guard?;
        let (guards, overlay_guard) = ensure_locks(
            owner,
            first_guard,
            first.access.volume,
            peer.as_ref(),
            overlay_guard,
            || owner.store.begin_overlay_write_wait(WRITE_WAIT),
        )?;
        let snap = owner.store.snapshot()?;
        if owner.has_any_pins(&snap)? {
            drop(snap);
            drop(overlay_guard);
            let _guards = guards;
            let tx = owner.store.begin_write_wait(WRITE_WAIT)?;
            return commit_pinned_pair(owner, &scope, &first, peer.as_ref(), tx);
        }
        commit_wal_pair(owner, &scope, &first, peer.as_ref(), snap, overlay_guard)
    })
}

fn finish_paired(
    paired: bool,
    run: impl FnOnce() -> Result<(Result<()>, Option<Result<()>>)>,
) -> (Result<()>, Option<Result<()>>) {
    match run() {
        Ok(result) => result,
        Err(error) => {
            let second = paired.then(|| Err(shared_approval_error(&error)));
            (Err(error), second)
        }
    }
}

fn ensure_locks<'a, G>(
    owner: &'a NativeBlockShard,
    first_guard: RwLockReadGuard<'a, ()>,
    first_vol: VolumeId,
    peer: Option<&BufferedSectorWrite>,
    writer: G,
    reacquire: impl FnOnce() -> Result<G>,
) -> Result<(LockPair<'a>, G)> {
    let Some(peer) = peer else {
        return Ok(((first_guard, None), writer));
    };
    if let Some(peer_guard) = owner
        .volume_locks
        .try_read_if_distinct(peer.access.volume, first_vol)
    {
        return Ok(((first_guard, peer_guard), writer));
    }
    // Release Store admission before blocking on canonical shard-ordered volume locks
    // so concurrent `detach` (`volume_locks.write -> Store`) can never AB-BA deadlock.
    drop(writer);
    drop(first_guard);
    let guards = owner.volume_locks.read_pair(first_vol, peer.access.volume);
    let writer = reacquire()?;
    Ok((guards, writer))
}

fn validate_pair<'a>(
    owner: &NativeBlockShard,
    scope: &Scope,
    first: &'a BufferedSectorWrite,
    peer: Option<&'a BufferedSectorWrite>,
    mut load_capacity: impl FnMut(&Scope, Access) -> Result<u64>,
) -> ValidatedPair<'a> {
    let cross_volume = peer.is_some_and(|p| p.access.volume != first.access.volume);
    let capacity = load_capacity(scope, first.access);
    let second = peer.map(|peer| {
        let peer_scope = if peer.access == first.access {
            if peer.offset == first.offset {
                return Err(Error::InvalidArgument(
                    "paired Block sectors overlap".into(),
                ));
            }
            None
        } else {
            Some(owner.access_scope(peer.access)?)
        };
        // Each volume has its own durable epoch, attachment and bound.
        let cap = if let Some(peer_scope) = &peer_scope {
            load_capacity(peer_scope, peer.access)?
        } else {
            *capacity.as_ref().map_err(shared_approval_error)?
        };
        let sector = check_sector(cap, peer)?;
        Ok((peer_scope, sector))
    });
    let first_result = capacity.and_then(|cap| check_sector(cap, first));
    ValidatedPair {
        cross_volume,
        first: first_result,
        second,
    }
}

fn commit_wal_pair(
    owner: &NativeBlockShard,
    scope: &Scope,
    first: &BufferedSectorWrite,
    peer: Option<&BufferedSectorWrite>,
    snap: volume::Snapshot,
    overlay_guard: volume::transaction::OverlayWriteGuard<'_>,
) -> Result<(Result<()>, Option<Result<()>>)> {
    let validated = validate_pair(owner, scope, first, peer, |s, access| {
        let state = load_state_from_snapshot(&snap, s)?;
        state.check_access(access)?;
        Ok(state.bytes)
    });
    drop(snap);

    let first_key = validated.first.as_ref().ok().map(|_| {
        owner.record_access(first.access, first.offset, SECTOR_BYTES);
        scope.sector(first.offset / SECTOR_BYTES as u64)
    });
    let peer_key = match (peer, &validated.second) {
        (Some(p), Some(Ok((peer_scope, _)))) => {
            owner.record_access(p.access, p.offset, SECTOR_BYTES);
            Some(
                peer_scope
                    .as_ref()
                    .unwrap_or(scope)
                    .sector(p.offset / SECTOR_BYTES as u64),
            )
        }
        _ => None,
    };

    let first_op = first_key
        .as_ref()
        .zip(validated.first.as_ref().ok())
        .map(|(key, sector)| sector_kv_op(key, sector));
    let peer_op = peer_key
        .as_ref()
        .zip(
            validated
                .second
                .as_ref()
                .and_then(|res| res.as_ref().ok().map(|(_, sector)| *sector)),
        )
        .map(|(key, sector)| sector_kv_op(key, sector));

    match (first_op, peer_op) {
        (Some(a), Some(b)) => overlay_guard
            .commit_kv_ops(&[a, b], WRITE_WAIT)
            .map_err(volume::KvCommitFailure::into_error)?,
        (Some(a), None) => {
            overlay_guard
                .commit_kv_ops(std::slice::from_ref(&a), WRITE_WAIT)
                .map_err(volume::KvCommitFailure::into_error)?;
        }
        (None, Some(b)) => {
            overlay_guard
                .commit_kv_ops(std::slice::from_ref(&b), WRITE_WAIT)
                .map_err(volume::KvCommitFailure::into_error)?;
        }
        (None, None) => {}
    }

    let first_result = validated.first.map(|_| ());
    let second_result = validated.second.map(|res| res.map(|_| ()));
    log_joint_commit(validated.cross_volume, &first_result, &second_result);
    Ok((first_result, second_result))
}

fn commit_pinned_pair(
    owner: &NativeBlockShard,
    scope: &Scope,
    first: &BufferedSectorWrite,
    peer: Option<&BufferedSectorWrite>,
    mut tx: Transaction<'_>,
) -> Result<(Result<()>, Option<Result<()>>)> {
    let preimage_gen = crate::branch::allocate_main_generation(&mut tx)?;
    let validated = validate_pair(owner, scope, first, peer, |s, access| {
        let state = owner.load_state(tx.get(s.key())?)?;
        state.check_access(access)?;
        Ok(state.bytes)
    });
    if let Ok(sector) = validated.first {
        stage_sector(owner, &mut tx, scope, first, sector, preimage_gen)?;
    }
    if let (Some(p), Some(Ok((peer_scope, sector)))) = (peer, &validated.second) {
        stage_sector(
            owner,
            &mut tx,
            peer_scope.as_ref().unwrap_or(scope),
            p,
            sector,
            preimage_gen,
        )?;
    }
    tx.commit()?;
    let first_result = validated.first.map(|_| ());
    let second_result = validated.second.map(|res| res.map(|_| ()));
    log_joint_commit(validated.cross_volume, &first_result, &second_result);
    Ok((first_result, second_result))
}

fn log_joint_commit(
    cross_volume: bool,
    first_result: &Result<()>,
    second_result: &Option<Result<()>>,
) {
    if first_result.is_ok()
        && matches!(second_result, Some(Ok(())))
        && model::io::trace::joint_cow_probe_enabled()
    {
        let request = model::io::trace::current().map_or(0, |trace| trace.id());
        model::log::info(
            "block_cow_pair",
            "committed",
            &[
                model::log::Field::u64("request", request),
                model::log::Field::u64("cross_volume", u64::from(cross_volume)),
            ],
        );
    }
}

fn check_sector(capacity: u64, write: &BufferedSectorWrite) -> Result<&[u8; SECTOR_BYTES]> {
    let sector: &[u8; SECTOR_BYTES] = write
        .body
        .as_ref()
        .try_into()
        .map_err(|_| Error::InvalidArgument("paired Block write must be one sector".into()))?;
    checked_end(capacity, write.offset, SECTOR_BYTES)?;
    Ok(sector)
}

fn stage_sector(
    owner: &NativeBlockShard,
    tx: &mut Transaction<'_>,
    scope: &Scope,
    write: &BufferedSectorWrite,
    sector: &[u8; SECTOR_BYTES],
    preimage_gen: u64,
) -> Result<()> {
    owner.record_access(write.access, write.offset, SECTOR_BYTES);
    let key = scope.sector(write.offset / SECTOR_BYTES as u64);
    let change = if is_zero_sector(sector) {
        branch::keys::HistoryChangeKind::Delete
    } else {
        branch::keys::HistoryChangeKind::Put
    };
    crate::branch::record_main_preimage(tx, &key, preimage_gen, change)?;
    write_sector(tx, &key, sector)
}
