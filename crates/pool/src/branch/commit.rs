#![forbid(unsafe_code)]
//! Atomic `TKV1` / `Store` commit SSOT for branch and projection metadata over
//! [`contracts::storage::KvDurabilityPort`], and branch lifecycle locks.

use crate::{Pool, WRITE_WAIT, approval::is_allowed_tkv1_kv_key};
use contracts::storage::{KvBatchOp, KvCommitStatus, KvDurabilityPort, encode_tkv1_ops};
use model::Result;
use std::borrow::Cow;
use volume::{KvCommitFailure, KvGuard, KvOp, Store};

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
) -> std::result::Result<bool, KvCommitFailure> {
    if !needs_cow {
        let overlay_guard = store
            .begin_overlay_write_wait(WRITE_WAIT)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        return overlay_guard.commit_kv_ops_checked(guards, ops, WRITE_WAIT);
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
        status = if conditional || !guards.is_empty() {
            durability
                .commit_conditional_kv_ops(0, &encoded)
                .map_err(KvCommitFailure::MayBeDurable)?
        } else if durability
            .commit_kv_ops(0, &encoded)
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
            if !apply_local_kv_ops(store, guards, &ops, needs_cow)? {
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
    pub(crate) fn commit_pure_kv_ops(
        store: &Store,
        durability: &dyn KvDurabilityPort,
        ops: &[KvOp<'_>],
    ) -> std::result::Result<(), KvCommitFailure> {
        commit_routed_kv_ops(store, durability, &[], ops.len(), false, false, || {
            (Cow::Borrowed(ops), true)
        })
        .map(|_| ())
    }

    /// Shared shard-local conditional KV route for branch and WORM metadata commits.
    /// Always dispatches through `KvDurabilityPort::commit_conditional_kv_ops`, even
    /// when `guards` is empty.
    pub(crate) fn commit_conditional_kv_ops(
        store: &Store,
        durability: &dyn KvDurabilityPort,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
        needs_cow: bool,
    ) -> std::result::Result<bool, KvCommitFailure> {
        commit_routed_kv_ops(
            store,
            durability,
            guards,
            ops.len(),
            true,
            needs_cow,
            || (Cow::Borrowed(ops), true),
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
        (Cow::Owned(kv_ops), tkv1_eligible)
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
    use contracts::storage::{Tkv1Limits, decode_tkv1_ops};
    use model::Error;
    use parking_lot::Mutex;

    #[derive(Clone, Copy)]
    enum Reply {
        Unbridged,
        Committed,
        ConditionFailed,
        Unknown,
    }

    #[derive(Default)]
    struct Recorded {
        before: usize,
        unconditional: Vec<Vec<u8>>,
        conditional: Vec<Vec<u8>>,
        after: Vec<u64>,
    }

    struct StubPort {
        before_err: bool,
        reply: Reply,
        after_err: bool,
        recorded: Mutex<Recorded>,
    }

    impl StubPort {
        fn new(before_err: bool, reply: Reply, after_err: bool) -> Self {
            Self {
                before_err,
                reply,
                after_err,
                recorded: Mutex::new(Recorded::default()),
            }
        }
    }

    impl KvDurabilityPort for StubPort {
        fn before_write(&self, _scope_id: u64) -> Result<()> {
            self.recorded.lock().before += 1;
            if self.before_err {
                return Err(Error::Conflict("admission denied".into()));
            }
            Ok(())
        }
        fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
            self.recorded
                .lock()
                .unconditional
                .push(encoded_ops.to_vec());
            match self.reply {
                Reply::Committed => Ok(true),
                Reply::Unbridged | Reply::ConditionFailed => Ok(false),
                Reply::Unknown => Err(Error::OutcomeUnknown("lost ack".into())),
            }
        }
        fn commit_conditional_kv_ops(
            &self,
            _scope_id: u64,
            encoded_ops: &[u8],
        ) -> Result<KvCommitStatus> {
            self.recorded.lock().conditional.push(encoded_ops.to_vec());
            match self.reply {
                Reply::Committed => Ok(KvCommitStatus::Committed),
                Reply::ConditionFailed => Ok(KvCommitStatus::ConditionFailed),
                Reply::Unbridged => Ok(KvCommitStatus::Unbridged),
                Reply::Unknown => Err(Error::OutcomeUnknown("lost ack".into())),
            }
        }
        fn after_commit(&self, _scope_id: u64, generation: u64) -> Result<()> {
            self.recorded.lock().after.push(generation);
            if self.after_err {
                return Err(Error::OutcomeUnknown("notify failed".into()));
            }
            Ok(())
        }
    }

    fn test_pool() -> (tempfile::TempDir, Pool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = Pool::create_image(
            dir.path().join("p.img"),
            16 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        (dir, pool)
    }

    #[test]
    fn shared_commit_preserves_encoding_dispatch_and_error_contracts() {
        let (_dir, pool) = test_pool();
        let store = pool.raw_store();
        let guards = [KvGuard::Absent(b"g1"), KvGuard::Equal(b"g2", b"v2")];
        let ops = [KvOp::Put(b"k1", b"v1"), KvOp::Delete(b"k2")];

        // Empty batch short-circuits without touching the port or store.
        let p = StubPort::new(false, Reply::Committed, false);
        assert!(Pool::commit_conditional_kv_ops(&store, &p, &guards, &[], false).unwrap());
        Pool::commit_pure_kv_ops(&store, &p, &[]).unwrap();
        let r = p.recorded.lock();
        assert_eq!(
            (
                r.before,
                r.unconditional.len(),
                r.conditional.len(),
                r.after.len()
            ),
            (0, 0, 0, 0)
        );
        drop(r);

        // Unconditional: hits commit_kv_ops and matches conditional-with-zero-guards bytes.
        let pu = StubPort::new(false, Reply::Committed, false);
        let pz = StubPort::new(false, Reply::Committed, false);
        Pool::commit_pure_kv_ops(&store, &pu, &ops).unwrap();
        assert!(Pool::commit_conditional_kv_ops(&store, &pz, &[], &ops, false).unwrap());
        let ru = pu.recorded.lock();
        let rz = pz.recorded.lock();
        assert_eq!(
            (
                ru.before,
                ru.unconditional.len(),
                ru.conditional.len(),
                ru.after.len()
            ),
            (1, 1, 0, 1)
        );
        assert_eq!(
            (
                rz.before,
                rz.unconditional.len(),
                rz.conditional.len(),
                rz.after.len()
            ),
            (1, 0, 1, 1)
        );
        assert_eq!(ru.unconditional[0], rz.conditional[0]);
        drop((ru, rz));

        // Conditional with nonzero guards: identical TKV1 bytes across branch and shared path, guards before ops.
        let cb = StubPort::new(false, Reply::Committed, false);
        let cw = StubPort::new(false, Reply::Committed, false);
        assert!(commit_conditional_branch_ops(&store, &cb, &guards, &ops).unwrap());
        assert!(Pool::commit_conditional_kv_ops(&store, &cw, &guards, &ops, false).unwrap());
        assert_eq!(
            cb.recorded.lock().conditional,
            cw.recorded.lock().conditional
        );
        let recorded = cw.recorded.lock();
        let decoded =
            decode_tkv1_ops(&recorded.conditional[0], &Tkv1Limits::default(), |_| true).unwrap();
        assert_eq!(
            decoded,
            vec![
                KvBatchOp::AssertAbsent(b"g1"),
                KvBatchOp::AssertEq(b"g2", b"v2"),
                KvBatchOp::Put(b"k1", b"v1"),
                KvBatchOp::Delete(b"k2"),
            ]
        );

        // ConditionFailed: no local write, no after_commit.
        let pf = StubPort::new(false, Reply::ConditionFailed, false);
        assert!(!Pool::commit_conditional_kv_ops(&store, &pf, &guards, &ops, false).unwrap());
        assert!(store.get(b"k1").unwrap().is_none());
        assert_eq!(pf.recorded.lock().after.len(), 0);

        // Admission rejection: RejectedBeforeDurability, no commit or after_commit.
        let pa = StubPort::new(true, Reply::Unbridged, false);
        assert!(matches!(
            Pool::commit_conditional_kv_ops(&store, &pa, &guards, &ops, false),
            Err(KvCommitFailure::RejectedBeforeDurability(_))
        ));
        let ra = pa.recorded.lock();
        assert_eq!((ra.before, ra.conditional.len(), ra.after.len()), (1, 0, 0));
        drop(ra);
        assert!(store.get(b"k1").unwrap().is_none());

        // Uncertain commit error: MayBeDurable, no local fallback, no after_commit.
        let px = StubPort::new(false, Reply::Unknown, false);
        assert!(matches!(
            Pool::commit_conditional_kv_ops(&store, &px, &guards, &ops, false),
            Err(KvCommitFailure::MayBeDurable(_))
        ));
        assert!(matches!(
            Pool::commit_pure_kv_ops(&store, &px, &ops),
            Err(KvCommitFailure::MayBeDurable(_))
        ));
        assert!(store.get(b"k1").unwrap().is_none());
        assert_eq!(px.recorded.lock().after.len(), 0);

        // Post-commit error: MayBeDurable, single commit, single after_commit, no local write.
        let pn = StubPort::new(false, Reply::Committed, true);
        assert!(matches!(
            Pool::commit_conditional_kv_ops(&store, &pn, &guards, &ops, false),
            Err(KvCommitFailure::MayBeDurable(_))
        ));
        let rn = pn.recorded.lock();
        assert_eq!((rn.before, rn.conditional.len(), rn.after.len()), (1, 1, 1));
        drop(rn);
        assert!(store.get(b"k1").unwrap().is_none());

        // Explicit Unbridged: commits locally once, notifies once; failing guard skips notify.
        store
            .commit_kv_ops(&[KvOp::Put(b"g2", b"v2")], WRITE_WAIT)
            .unwrap();
        let pl = StubPort::new(false, Reply::Unbridged, false);
        assert!(Pool::commit_conditional_kv_ops(&store, &pl, &guards, &ops, false).unwrap());
        assert_eq!(store.get(b"k1").unwrap().as_deref(), Some(b"v1".as_slice()));
        assert_eq!(pl.recorded.lock().after.len(), 1);
        assert!(
            !Pool::commit_conditional_kv_ops(&store, &pl, &[KvGuard::Absent(b"k1")], &ops, false,)
                .unwrap()
        );
        assert_eq!(pl.recorded.lock().after.len(), 1);
    }
}
