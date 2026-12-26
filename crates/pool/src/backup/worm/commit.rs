#![forbid(unsafe_code)]
//! Cross-handle striped locking and atomic conditional `TKV1` / `Store` commits for WORM locks.

use crate::{Pool, SCAN_PAGE};
use contracts::storage::KvDurabilityPort;
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard};
use volume::{CommitGuards, KvCommitFailure, KvGuard, KvOp, KvWrite, Store};

const WORM_LOCK_SHARDS: usize = 64;
static WORM_MUTATION_LOCKS: [CachePadded<Mutex<()>>; WORM_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; WORM_LOCK_SHARDS];

/// Bounded optimistic CAS retry budget for concurrent WORM lock state transitions.
pub(super) const MAX_WORM_CAS_RETRIES: usize = 8;

/// Acquire the process-wide striped mutex for `lock_id` so separate `WormLockStore` handles
/// serialize multi-step staging and prefix cleanup for the same lock without false contention
/// across unrelated lock IDs.
///
/// Lock ordering: always acquired AFTER the exclusive side of [`super::fence`] and BEFORE
/// `crate::branch::lock_catalog()` / `lock_overlay()`.
pub(super) fn lock_worm_id(lock_id: &str) -> MutexGuard<'static, ()> {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in lock_id.as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    WORM_MUTATION_LOCKS[(hash as usize) & (WORM_LOCK_SHARDS - 1)].lock()
}

pub(super) fn commit_kv_ops_replicated<'a>(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    write: impl Into<KvWrite<'a>>,
) -> Result<()> {
    Pool::commit_pure_kv_ops(store, durability, write).map_err(KvCommitFailure::into_error)
}

/// Atomically evaluate `guards` and apply `ops` through the shared conditional KV commit path.
///
/// Returns `Ok(true)` when committed, `Ok(false)` when a guard precondition failed.
pub(super) fn commit_conditional_kv_ops_replicated<'a>(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    guards: &[KvGuard<'_>],
    write: impl Into<KvWrite<'a>>,
) -> Result<bool> {
    Pool::commit_conditional_kv_ops(store, durability, guards, write, false)
        .map_err(KvCommitFailure::into_error)
}

pub(super) fn fits_single_batch(
    store: &Store,
    staging: &[(Vec<u8>, Vec<u8>)],
    seal: &[(Vec<u8>, Vec<u8>)],
) -> bool {
    let limits = store.limits();
    let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
    let max_bytes = (limits.max_write_bytes / 2).max(64 * 1024);
    let total_ops = staging.len().saturating_add(seal.len());
    if total_ops > max_ops {
        return false;
    }
    let total_bytes: usize = staging
        .iter()
        .chain(seal.iter())
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .sum();
    total_bytes <= max_bytes
}

pub(super) fn write_kv_batches(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    entries: &[(Vec<u8>, Vec<u8>)],
    held: &mut CommitGuards,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let limits = store.limits();
    let max_ops = limits.max_write_operations.saturating_sub(2).max(1);
    let max_bytes = (limits.max_write_bytes / 2).max(64 * 1024);

    let mut start = 0usize;
    while start < entries.len() {
        let mut end = start;
        let mut batch_bytes = 0usize;
        while end < entries.len() && (end - start) < max_ops {
            let row_bytes = entries[end].0.len().saturating_add(entries[end].1.len());
            if end > start && batch_bytes.saturating_add(row_bytes) > max_bytes {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(row_bytes);
            end += 1;
        }
        let ops: Vec<KvOp<'_>> = entries[start..end]
            .iter()
            .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
            .collect();
        // The first batch can already leave rows that name the staged extents.
        let held = std::mem::take(held);
        let write = KvWrite { ops: &ops, held };
        commit_kv_ops_replicated(store, durability, write)?;
        start = end;
    }
    Ok(())
}

pub(super) fn delete_prefix_batches(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    prefix: &[u8],
) -> Result<()> {
    let batch_limit = store
        .limits()
        .max_write_operations
        .saturating_sub(2)
        .clamp(1, SCAN_PAGE);
    if !store.snapshot()?.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut pages = crate::PageCursorIter::from_fetcher(
        prefix,
        batch_limit,
        |after: Option<&[u8]>, limit: usize| store.snapshot()?.scan_prefix(prefix, after, limit),
    );
    while let Some(page) = pages.next_page()? {
        let keys_to_del: Vec<Vec<u8>> = page.entries.iter().map(|(k, _)| k.clone()).collect();
        drop(page);
        let ops: Vec<KvOp<'_>> = keys_to_del
            .iter()
            .map(|k| KvOp::Delete(k.as_slice()))
            .collect();
        commit_kv_ops_replicated(store, durability, &ops)?;
    }
    Ok(())
}
