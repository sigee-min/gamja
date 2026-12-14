#![forbid(unsafe_code)]
//! WORM keyspace codecs, branch-lock inspection, and offline/online GC root marking.

use crate::{
    roots::{PinBounds, RootReason, RootReference, visit_pinned_stage_receipts},
    scan_prefix_paged,
};
use contracts::security_shield::{WORM_LOCK_PREFIX, WormLockRecord};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use volume::Snapshot;

/// Active WORM generation pin prefix: `\x82worm_pin/<gen_u64_be>/<lock_id>`.
pub const WORM_PIN_PREFIX: &[u8] = b"\x82worm_pin/";
/// WORM-pinned `PreparedReceipt` prefix: `\x82worm_rcpt/<lock_id>\0<dataset_be><op_be>`.
pub const WORM_RCPT_PREFIX: &[u8] = b"\x82worm_rcpt/";
pub(super) const WORM_SNAP_PREFIX: &[u8] = b"\x82worm_snap/";
pub(super) const WORM_OBJ_PREFIX: &[u8] = b"\x82worm_obj/";

/// Return the highest `base_generation` pinned by any active WORM lock (`\x82worm_pin/`).
///
/// Uses `may_contain_prefix` for an `O(1)` 0-page-read fast path when no WORM locks exist.
pub fn max_worm_pin_generation(source: &Snapshot) -> Result<Option<u64>> {
    let mut max_gen: Option<u64> = None;
    scan_prefix_paged(source, WORM_PIN_PREFIX).visit(|key, _| {
        let gen_num = decode_worm_pin_gen(key)?;
        max_gen = Some(max_gen.map_or(gen_num, |cur| cur.max(gen_num)));
        Ok(())
    })?;
    Ok(max_gen)
}

/// Count active WORM generation pins (`\x82worm_pin/`).
pub fn worm_pin_count(source: &Snapshot) -> Result<u64> {
    let mut count = 0u64;
    scan_prefix_paged(source, WORM_PIN_PREFIX).visit(|key, _| {
        decode_worm_pin_gen(key)?;
        count = count.saturating_add(1);
        Ok(())
    })?;
    Ok(count)
}

/// Emit all `PreparedReceipt`s pinned by active WORM locks (`\x82worm_rcpt/` and `\x82worm_pin/`).
pub fn visit_worm_live_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    visit_worm_lock_receipts(source, emit)?;
    visit_pinned_stage_receipts(source, PinBounds::worm(source)?, emit)
}

/// Emit receipts recorded under active WORM locks (`\x82worm_rcpt/`) only.
///
/// Pinned committed base stages are classified by [`crate::roots::visit_pinned_committed_stages`].
pub(crate) fn visit_worm_lock_receipts(
    source: &Snapshot,
    emit: &mut dyn FnMut(RootReference) -> Result<()>,
) -> Result<()> {
    let active_locks: std::collections::BTreeSet<String> =
        if source.may_contain_prefix(WORM_RCPT_PREFIX) {
            list_worm_locks_from_snapshot(source)?
                .into_iter()
                .map(|record| record.lock_id)
                .collect()
        } else {
            std::collections::BTreeSet::new()
        };
    if !active_locks.is_empty() {
        scan_prefix_paged(source, WORM_RCPT_PREFIX).visit(|key, value| {
            let lock_id = decode_worm_rcpt_lock_id(key)?;
            if !active_locks.contains(lock_id) {
                return Ok(());
            }
            let receipt = decode_receipt(value)?;
            emit(RootReference {
                receipt,
                reason: RootReason::Live,
            })
        })?;
    }
    Ok(())
}

pub(super) const READY: &[u8] = b"\x82worm_branch_ready";

fn branch_prefix(id: &str) -> Vec<u8> {
    [b"\x82worm_branch/".as_slice(), id.as_bytes(), b"\0"].concat()
}

pub(super) fn branch_edge(record: &WormLockRecord) -> Option<Vec<u8>> {
    let mut key = branch_prefix(record.target.branch_id.as_deref()?);
    key.extend_from_slice(record.lock_id.as_bytes());
    Some(key)
}

pub(super) fn pending(snap: &Snapshot) -> Result<bool> {
    if !snap.may_contain_prefix(WORM_LOCK_PREFIX) {
        return Ok(false);
    }
    match snap.get_with(READY, |v| Ok(v == [1]))? {
        Some(true) => Ok(false),
        Some(false) => Err(Error::Corruption("invalid WORM branch index marker".into())),
        None => Ok(!snap
            .scan_prefix(WORM_LOCK_PREFIX, None, 1)?
            .entries
            .is_empty()),
    }
}

/// The caller holds the catalog lock, excluding new branch seals. Guard each
/// legacy edge against concurrent expiry. Crashes before READY leave an
/// idempotently replayable prefix and cannot authorize an unlocked read.
pub(crate) fn unlocked_snapshot(
    store: &volume::Store,
    port: &dyn contracts::storage::KvDurabilityPort,
    id: &str,
) -> Result<Snapshot> {
    use volume::{KvGuard, KvOp};
    let mut snap = store.snapshot()?;
    if pending(&snap)? {
        scan_prefix_paged(&snap, WORM_LOCK_PREFIX).visit(|key, raw| {
            let record = super::codec::decode_worm_lock(raw)?;
            if key != worm_lock_key(&record.lock_id) {
                return Err(Error::Corruption("WORM lock identity mismatch".into()));
            }
            if let Some(edge) = branch_edge(&record)
                && !super::commit::commit_conditional_kv_ops_replicated(
                    store,
                    port,
                    &[KvGuard::Equal(key, raw)],
                    &[KvOp::Put(&edge, &[])],
                )?
            {
                return Err(Error::conflict("WORM lock changed during indexing"));
            }
            Ok(())
        })?;
        drop(snap);
        super::commit::commit_kv_ops_replicated(store, port, &[KvOp::Put(READY, &[1])])?;
        snap = store.snapshot()?;
    }
    if has_edge(&snap, id)? {
        return Err(Error::Unauthorized);
    }
    Ok(snap)
}

fn has_edge(snap: &Snapshot, id: &str) -> Result<bool> {
    Ok(snap.may_contain_prefix(WORM_LOCK_PREFIX)
        && !snap
            .scan_prefix(&branch_prefix(id), None, 1)?
            .entries
            .is_empty())
}

/// A snapshot taken before index publication cannot prove absence.
pub fn is_branch_worm_locked(source: &Snapshot, branch_id: &str) -> Result<bool> {
    if pending(source)? {
        return Err(Error::conflict("WORM branch index pending"));
    }
    has_edge(source, branch_id)
}

pub(super) fn list_worm_locks_from_snapshot(snap: &Snapshot) -> Result<Vec<WormLockRecord>> {
    let mut out = Vec::new();
    scan_prefix_paged(snap, WORM_LOCK_PREFIX).visit(|_, value| {
        out.push(super::codec::decode_worm_lock(value)?);
        Ok(())
    })?;
    Ok(out)
}

pub(super) fn worm_lock_key(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_LOCK_PREFIX.len() + lock_id.len());
    key.extend_from_slice(WORM_LOCK_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key
}

pub(super) fn worm_pin_key(generation: u64, lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_PIN_PREFIX.len() + 8 + 1 + lock_id.len());
    key.extend_from_slice(WORM_PIN_PREFIX);
    key.extend_from_slice(&generation.to_be_bytes());
    key.push(b'/');
    key.extend_from_slice(lock_id.as_bytes());
    key
}

fn decode_worm_pin_gen(key: &[u8]) -> Result<u64> {
    let rest = key
        .strip_prefix(WORM_PIN_PREFIX)
        .filter(|r| r.len() >= 10 && r[8] == b'/')
        .ok_or_else(|| Error::Corruption("invalid WORM pin key".into()))?;
    model::binary::read_u64_be(&rest[..8])
}

pub(super) fn worm_rcpt_prefix(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_RCPT_PREFIX.len() + lock_id.len() + 1);
    key.extend_from_slice(WORM_RCPT_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key.push(0);
    key
}

pub(super) fn worm_rcpt_key(lock_id: &str, receipt: &PreparedReceipt) -> Vec<u8> {
    let mut key = worm_rcpt_prefix(lock_id);
    key.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
    key.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
    key
}

fn decode_worm_rcpt_lock_id(key: &[u8]) -> Result<&str> {
    let rest = key
        .strip_prefix(WORM_RCPT_PREFIX)
        .ok_or_else(|| Error::Corruption("invalid WORM receipt key prefix".into()))?;
    let sep = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| Error::Corruption("missing delimiter in WORM receipt key".into()))?;
    std::str::from_utf8(&rest[..sep])
        .map_err(|_| Error::Corruption("non-UTF8 lock_id in WORM receipt key".into()))
}

pub(super) fn worm_snap_key(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_SNAP_PREFIX.len() + lock_id.len());
    key.extend_from_slice(WORM_SNAP_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key
}

pub(super) fn worm_obj_prefix(lock_id: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(WORM_OBJ_PREFIX.len() + lock_id.len() + 1);
    key.extend_from_slice(WORM_OBJ_PREFIX);
    key.extend_from_slice(lock_id.as_bytes());
    key.push(0);
    key
}

pub(super) fn worm_obj_key(lock_id: &str, idx: u64) -> Vec<u8> {
    let mut key = worm_obj_prefix(lock_id);
    key.extend_from_slice(&idx.to_be_bytes());
    key
}

pub(super) fn encode_receipt(receipt: &PreparedReceipt) -> [u8; 64] {
    let mut buf = [0u8; 64];
    buf[..8].copy_from_slice(&receipt.dataset_id.0.to_be_bytes());
    buf[8..24].copy_from_slice(&receipt.operation_id.0.to_be_bytes());
    buf[24..56].copy_from_slice(&receipt.content_hash.0);
    buf[56..64].copy_from_slice(&receipt.logical_bytes.to_be_bytes());
    buf
}

pub(super) fn decode_receipt(bytes: &[u8]) -> Result<PreparedReceipt> {
    if bytes.len() != 64 {
        return Err(Error::Corruption("invalid WORM receipt payload".into()));
    }
    Ok(PreparedReceipt {
        dataset_id: DatasetId(model::binary::read_u64_be(&bytes[..8])?),
        operation_id: OperationId(model::binary::read_u128_be(&bytes[8..24])?),
        content_hash: ChunkId(model::binary::read_bytes::<32>(&bytes[24..56])?),
        logical_bytes: model::binary::read_u64_be(&bytes[56..64])?,
    })
}
