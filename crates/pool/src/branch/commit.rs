#![forbid(unsafe_code)]
//! Atomic `TKV1` / `Store` commit SSOT for branch and projection metadata over
//! [`contracts::storage::KvDurabilityPort`], and branch lifecycle locks.

use crate::{Pool, WRITE_WAIT, approval::is_allowed_tkv1_kv_key};
use contracts::storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, encode_tkv1_ops};
use model::Result;
use std::borrow::Cow;
use volume::{CommitGuards, KvCommitFailure, KvGuard, KvOp, KvWrite, Store};

pub(crate) use branch::keys::{lock_catalog, lock_overlay};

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

fn encode_kv_ops_batch(guards: &[KvGuard<'_>], ops: &[KvOp<'_>]) -> Result<Vec<u8>> {
    let mutations = ops.iter().map(|op| match *op {
        KvOp::Put(k, v) => KvBatchOp::Put(k, v),
        KvOp::Delete(k) => KvBatchOp::Delete(k),
    });
    if guards.is_empty() {
        return encode_tkv1_ops(mutations, ops.len().saturating_mul(64));
    }
    let assertions = guards.iter().map(|guard| match *guard {
        KvGuard::Absent(k) => KvBatchOp::AssertAbsent(k),
        KvGuard::Equal(k, v) => KvBatchOp::AssertEq(k, v),
    });
    let len = guards.len().saturating_add(ops.len());
    let mut batch = Vec::with_capacity(len);
    batch.extend(assertions);
    batch.extend(mutations);
    encode_tkv1_ops(batch, len.saturating_mul(64))
}

fn apply_local_kv_ops(
    store: &Store,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
    needs_cow: bool,
    held: &mut CommitGuards,
) -> std::result::Result<bool, KvCommitFailure> {
    if !needs_cow {
        let overlay_guard = store
            .begin_overlay_write_wait(WRITE_WAIT)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let held = std::mem::take(held);
        return overlay_guard.commit_kv_ops_checked(guards, KvWrite { ops, held }, WRITE_WAIT);
    }
    store
        .transaction_wait(WRITE_WAIT, |tx| {
            // Writer admission has flushed the WAL. Check the committed root before
            // staging edits, without charging guard reads to the write budget.
            for guard in guards {
                let matches = match *guard {
                    KvGuard::Absent(key) => tx.get_committed(key)?.is_none(),
                    KvGuard::Equal(key, expected) => {
                        tx.get_committed(key)?.as_deref() == Some(expected)
                    }
                };
                if !matches {
                    return Ok(false);
                }
            }
            tx.attach_commit_guards(held);
            for op in ops {
                match op {
                    KvOp::Put(k, v) => tx.put(k, v)?,
                    KvOp::Delete(k) => tx.delete(k)?,
                }
            }
            Ok(true)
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
    conditional: bool,
    needs_cow: bool,
    prepare: impl FnOnce() -> (Cow<'a, [KvOp<'a>]>, bool, CommitGuards),
) -> std::result::Result<bool, KvCommitFailure> {
    if op_count == 0 {
        return Ok(true);
    }
    durability
        .before_write(0)
        .map_err(KvCommitFailure::RejectedBeforeDurability)?;
    // Prepare borrowed descriptors and evaluate the caller's namespace policy only after
    // admission, without allocating a second batch for callers that already borrow their ops.
    let (ops, tkv1_eligible, mut held) = prepare();
    let mut status = KvCommitStatus::Unbridged;
    if tkv1_eligible {
        let encoded =
            encode_kv_ops_batch(guards, &ops).map_err(KvCommitFailure::RejectedBeforeDurability)?;
        status = if conditional || !guards.is_empty() {
            durability
                .commit_conditional_kv_ops(0, &encoded, &mut held)
                .map_err(KvCommitFailure::MayBeDurable)?
        } else if durability
            .commit_kv_ops(0, &encoded, &mut held)
            .map_err(KvCommitFailure::MayBeDurable)?
        {
            KvCommitStatus::Committed
        } else {
            KvCommitStatus::Unbridged
        };
    }
    match status {
        KvCommitStatus::Committed => {}
        KvCommitStatus::ConditionFailed => return Ok(false),
        KvCommitStatus::Unbridged => {
            if !apply_local_kv_ops(store, guards, &ops, needs_cow, &mut held)? {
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
    /// Shared shard-local pure-KV route for branch overlays, projection catalog, and WORM batches.
    pub(crate) fn commit_pure_kv_ops<'a>(
        store: &Store,
        durability: &dyn KvDurabilityPort,
        write: impl Into<KvWrite<'a>>,
    ) -> std::result::Result<(), KvCommitFailure> {
        let KvWrite { ops, held } = write.into();
        commit_routed_kv_ops(store, durability, &[], ops.len(), false, false, || {
            (Cow::Borrowed(ops), true, held)
        })
        .map(|_| ())
    }

    /// Shared shard-local conditional KV route for branch and WORM metadata commits.
    /// Always dispatches through `KvDurabilityPort::commit_conditional_kv_ops`, even
    /// when `guards` is empty.
    pub(crate) fn commit_conditional_kv_ops<'a>(
        store: &Store,
        durability: &dyn KvDurabilityPort,
        guards: &[KvGuard<'_>],
        write: impl Into<KvWrite<'a>>,
        needs_cow: bool,
    ) -> std::result::Result<bool, KvCommitFailure> {
        let KvWrite { ops, held } = write.into();
        commit_routed_kv_ops(
            store,
            durability,
            guards,
            ops.len(),
            true,
            needs_cow,
            || (Cow::Borrowed(ops), true, held),
        )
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
    commit_routed_kv_ops(store, durability, &[], ops.len(), false, needs_cow, || {
        let kv_ops = ops.iter().map(OwnedKvOp::as_kv_op).collect();
        let tkv1_eligible = ops.iter().all(|op| is_allowed_tkv1_kv_key(op.key()));
        (Cow::Owned(kv_ops), tkv1_eligible, CommitGuards::new())
    })
    .map(|_| ())
    .map_err(KvCommitFailure::into_error)
}

/// Commit guarded branch mutations in the same KV batch.
pub(super) fn commit_conditional_branch_ops(
    store: &Store,
    durability: &dyn KvDurabilityPort,
    guards: &[KvGuard<'_>],
    ops: &[KvOp<'_>],
) -> Result<bool> {
    // Guarded catalog changes still need a CoW generation for history pins.
    let needs_cow = ops.iter().any(|op| match op {
        KvOp::Put(key, _) | KvOp::Delete(key) => {
            key.starts_with(contracts::branch_cow::pins::PREFIX)
        }
    });
    Pool::commit_conditional_kv_ops(store, durability, guards, ops, needs_cow)
        .map_err(KvCommitFailure::into_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    #[derive(Default)]
    struct DispatchCount(Mutex<(usize, usize)>);

    impl KvDurabilityPort for DispatchCount {
        fn commit_kv_ops(&self, _: u64, _: &[u8], _: &mut CommitGuards) -> Result<bool> {
            self.0.lock().0 += 1;
            Ok(true)
        }
        fn commit_conditional_kv_ops(
            &self,
            _: u64,
            _: &[u8],
            _: &mut CommitGuards,
        ) -> Result<KvCommitStatus> {
            self.0.lock().1 += 1;
            Ok(KvCommitStatus::Committed)
        }
    }

    #[test]
    fn zero_guard_conditional_dispatches_to_conditional_port() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("p.img");
        let pool = Pool::create_image(img, 16 << 20, volume::Limits::default()).unwrap();
        let (store, port, ops) = (
            pool.raw_store(),
            DispatchCount::default(),
            [KvOp::Put(b"k", b"v")],
        );
        assert!(Pool::commit_conditional_kv_ops(&store, &port, &[], &ops, false).unwrap());
        assert_eq!(*port.0.lock(), (0, 1));
    }
}
