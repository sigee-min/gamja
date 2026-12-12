#![forbid(unsafe_code)]
//! Atomic `TKV1` / `Store` commit SSOT for branch and projection metadata over
//! [`contracts::storage::KvDurabilityPort`], and branch lifecycle locks.

use crate::{Pool, WRITE_WAIT, approval::is_allowed_tkv1_kv_key};
use contracts::{
    branch::BranchId,
    storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, encode_tkv1_ops},
};
use model::{CachePadded, Result};
use parking_lot::{Mutex, MutexGuard};
use std::borrow::Cow;
use volume::{KvCommitFailure, KvGuard, KvOp, Store};

const OVERLAY_LOCK_SHARDS: usize = 64;
static BRANCH_CATALOG_LOCK: Mutex<()> = Mutex::new(());
static BRANCH_OVERLAY_LOCKS: [CachePadded<Mutex<()>>; OVERLAY_LOCK_SHARDS] =
    [const { CachePadded::new(Mutex::new(())) }; OVERLAY_LOCK_SHARDS];

pub(crate) enum OwnedKvOp {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

impl OwnedKvOp {
    fn key(&self) -> &[u8] {
        match self {
            Self::Put(k, _) | Self::Delete(k) => k.as_slice(),
        }
    }

    pub(super) fn as_kv_op(&self) -> KvOp<'_> {
        match self {
            Self::Put(k, v) => KvOp::Put(k.as_slice(), v.as_slice()),
            Self::Delete(k) => KvOp::Delete(k.as_slice()),
        }
    }
}

pub(crate) fn lock_catalog() -> MutexGuard<'static, ()> {
    BRANCH_CATALOG_LOCK.lock()
}

pub(super) fn branch_lock_shard(branch_id: &BranchId) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in branch_id.as_str().as_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (OVERLAY_LOCK_SHARDS - 1)
}

pub(crate) fn lock_overlay(branch_id: &BranchId) -> MutexGuard<'static, ()> {
    BRANCH_OVERLAY_LOCKS[branch_lock_shard(branch_id)].lock()
}

pub(super) fn lock_two_overlays(
    a: &BranchId,
    b: &BranchId,
) -> (MutexGuard<'static, ()>, Option<MutexGuard<'static, ()>>) {
    let sa = branch_lock_shard(a);
    let sb = branch_lock_shard(b);
    if sa == sb {
        (BRANCH_OVERLAY_LOCKS[sa].lock(), None)
    } else if sa < sb {
        (
            BRANCH_OVERLAY_LOCKS[sa].lock(),
            Some(BRANCH_OVERLAY_LOCKS[sb].lock()),
        )
    } else {
        (
            BRANCH_OVERLAY_LOCKS[sb].lock(),
            Some(BRANCH_OVERLAY_LOCKS[sa].lock()),
        )
    }
}

fn encode_kv_ops_batch(guards: &[KvGuard<'_>], ops: &[KvOp<'_>]) -> Result<Vec<u8>> {
    let mutations = ops.iter().map(|op| match *op {
        KvOp::Put(k, v) => KvBatchOp::Put(k, v),
        KvOp::Delete(k) => KvBatchOp::Delete(k),
    });
    if guards.is_empty() {
        return encode_tkv1_ops(mutations, ops.len() * 64);
    }
    let assertions = guards.iter().map(|guard| match *guard {
        KvGuard::Absent(k) => KvBatchOp::AssertAbsent(k),
        KvGuard::Equal(k, v) => KvBatchOp::AssertEq(k, v),
    });
    let mut batch = Vec::with_capacity(guards.len() + ops.len());
    batch.extend(assertions);
    batch.extend(mutations);
    let capacity_hint = batch.len() * 64;
    encode_tkv1_ops(batch, capacity_hint)
}

fn apply_local_kv_ops(
    store: &Store,
    ops: &[KvOp<'_>],
    needs_cow: bool,
) -> std::result::Result<(), KvCommitFailure> {
    if !needs_cow {
        let overlay_guard = store
            .begin_overlay_write_wait(WRITE_WAIT)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        return overlay_guard.commit_kv_ops(ops, WRITE_WAIT);
    }
    store
        .transaction_wait(WRITE_WAIT, |tx| {
            for op in ops {
                match op {
                    KvOp::Put(k, v) => tx.put(k, v)?,
                    KvOp::Delete(k) => tx.delete(k)?,
                }
            }
            Ok(())
        })
        .map_err(KvCommitFailure::MayBeDurable)
}

/// Order admission, optional TKV1 approval, local durability, and post-commit notification.
/// Only an explicit unbridged result (or caller-selected local-only policy) permits a
/// local write; errors from the approval commit or notification may already be durable.
fn commit_routed_kv_ops<'a>(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    guards: &[KvGuard<'_>],
    op_count: usize,
    needs_cow: bool,
    prepare: impl FnOnce() -> (Cow<'a, [KvOp<'a>]>, bool),
) -> std::result::Result<bool, KvCommitFailure> {
    if op_count == 0 {
        return Ok(true);
    }
    durability
        .before_write(0)
        .map_err(KvCommitFailure::RejectedBeforeDurability)?;
    // Prepare borrowed descriptors and evaluate the caller's namespace policy only after
    // admission, without allocating a second batch for callers that already borrow their ops.
    let (ops, tkv1_eligible) = prepare();
    let mut status = KvCommitStatus::Unbridged;
    if tkv1_eligible {
        let encoded =
            encode_kv_ops_batch(guards, &ops).map_err(KvCommitFailure::RejectedBeforeDurability)?;
        status = if guards.is_empty() {
            if durability
                .commit_kv_ops(0, &encoded)
                .map_err(KvCommitFailure::MayBeDurable)?
            {
                KvCommitStatus::Committed
            } else {
                KvCommitStatus::Unbridged
            }
        } else {
            durability
                .commit_conditional_kv_ops(0, &encoded)
                .map_err(KvCommitFailure::MayBeDurable)?
        };
    }
    match status {
        KvCommitStatus::Committed => {}
        KvCommitStatus::ConditionFailed => return Ok(false),
        KvCommitStatus::Unbridged if guards.is_empty() => {
            apply_local_kv_ops(store, &ops, needs_cow)?;
        }
        KvCommitStatus::Unbridged => {
            let overlay_guard = store
                .begin_overlay_write_wait(WRITE_WAIT)
                .map_err(KvCommitFailure::RejectedBeforeDurability)?;
            if !overlay_guard.commit_kv_ops_checked(guards, &ops, WRITE_WAIT)? {
                return Ok(false);
            }
        }
    }
    store
        .generation()
        .and_then(|generation| durability.after_commit(0, generation))
        .map_err(KvCommitFailure::MayBeDurable)?;
    Ok(true)
}

impl Pool {
    /// Shared shard-local pure-KV route for branch overlays and projection catalog batches.
    pub(crate) fn commit_pure_kv_ops(
        store: &Store,
        durability: &dyn KvDurabilityPort,
        ops: &[KvOp<'_>],
    ) -> std::result::Result<(), KvCommitFailure> {
        commit_routed_kv_ops(store, durability, &[], ops.len(), false, || {
            (Cow::Borrowed(ops), true)
        })
        .map(|_| ())
    }
}

/// Commit pure-KV branch overlay operations through `durability`, falling back to `Store` WAL when unbridged.
pub(super) fn commit_kv_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    ops: &[KvOp<'_>],
) -> Result<()> {
    Pool::commit_pure_kv_ops(store, durability, ops).map_err(KvCommitFailure::into_error)
}

/// Commit owned branch catalog/pre-image/merge operations through `durability` (with `TKV1` quorum replication
/// whenever all keys belong to `TKV1`-replicated namespaces, or gated local CoW transaction otherwise).
pub(super) fn commit_branch_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    ops: &[OwnedKvOp],
    needs_cow: bool,
) -> Result<()> {
    commit_routed_kv_ops(store, durability, &[], ops.len(), needs_cow, || {
        let kv_ops = ops.iter().map(OwnedKvOp::as_kv_op).collect();
        let tkv1_eligible = ops.iter().all(|op| is_allowed_tkv1_kv_key(op.key()));
        (Cow::Owned(kv_ops), tkv1_eligible)
    })
    .map(|_| ())
    .map_err(KvCommitFailure::into_error)
}

/// Commit guarded branch index puts and their backfill progress in the same KV batch.
pub(super) fn commit_conditional_branch_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
) -> Result<bool> {
    commit_routed_kv_ops(store, durability, guards, ops.len(), false, || {
        (Cow::Borrowed(ops), true)
    })
    .map_err(KvCommitFailure::into_error)
}
