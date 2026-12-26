//! A guarded batch, including one with no key predicates, uses the checked
//! writer. It serializes with ordinary group epochs at the same overlay lock.
use super::{
    KvCommitFailure, KvGuard, KvOp, KvWrite,
    guard::{apply_kv_ops_to_transaction, validate_and_measure_ops},
    writer::{EpochBatch, deadline_after, evaluate_guards_snapshot, evaluate_guards_tx},
};
use crate::{CommitGuards, Error, Result, Store, budget::WriteCost};
use model::KvCommitDeadline;
#[cfg(feature = "test-fast-sync")]
use model::time::Clock;
use std::time::Duration;

const PREFIX: &[u8] = b"\x80volume/kv-decision/v1/";
const KEY: usize = PREFIX.len() + 16;
const BINDING: usize = 32;
const VALUE: usize = BINDING + 9;
const PENDING: u8 = 0;
const ACCEPT: u8 = 1;
const REJECT: u8 = 2;

/// One immutable request per operation ID per Store. A quorum intent has
/// a pending value. Only a terminal receipt can authorize application.
#[derive(Clone)]
pub struct DeadlineReceipt {
    key: [u8; KEY],
    value: [u8; VALUE],
    before_ms: u64,
}

impl DeadlineReceipt {
    pub const WRITE_COST: WriteCost = WriteCost {
        operations: 2,
        bytes: 2 * KEY + VALUE,
    };

    pub fn add_growth(growth: &mut crate::tree::Growth) {
        growth.add(KEY, Some(VALUE), 1);
    }

    pub fn max_pages() -> usize {
        crate::tree::max_appended_pages([(KEY, Some(VALUE))])
    }

    pub fn new(
        scope: u64,
        deadline: KvCommitDeadline,
        guards: &[KvGuard<'_>],
        ops: &[KvOp<'_>],
    ) -> Self {
        let mut key = [0; KEY];
        key[..PREFIX.len()].copy_from_slice(PREFIX);
        key[PREFIX.len()..].copy_from_slice(&deadline.operation.0.to_be_bytes());
        let mut hash = blake3::Hasher::new();
        hash.update(&scope.to_be_bytes());
        hash.update(&deadline.before_ms.to_be_bytes());
        // Guards precede edits in the canonical checked writer. Lengths
        // distinguish arbitrary binary keys and empty values.
        let mut add = |tag: u8, k: &[u8], v: &[u8]| {
            hash.update(&[tag])
                .update(&(k.len() as u64).to_be_bytes())
                .update(k)
                .update(&(v.len() as u64).to_be_bytes())
                .update(v);
        };
        for guard in guards {
            match guard {
                KvGuard::Absent(k) => add(0, k, &[]),
                KvGuard::Equal(k, v) => add(1, k, v),
            }
        }
        for op in ops {
            match op {
                KvOp::Delete(k) => add(2, k, &[]),
                KvOp::Put(k, v) => add(3, k, v),
            }
        }
        let mut value = [0; VALUE];
        value[..BINDING].copy_from_slice(hash.finalize().as_bytes());
        Self {
            key,
            value,
            before_ms: deadline.before_ms,
        }
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }
    pub fn value(&self) -> &[u8] {
        &self.value
    }
    pub fn stamp(&self) -> &[u8] {
        &self.value[BINDING..]
    }

    pub fn retained(&self, bytes: &[u8]) -> Result<Option<bool>> {
        if bytes.len() != VALUE {
            return Err(Error::corruption("invalid deadline receipt length"));
        }
        if bytes[..BINDING] != self.value[..BINDING] {
            return Err(Error::Conflict(
                "KV operation identity reused with another request".into(),
            ));
        }
        match bytes[BINDING] {
            PENDING if bytes[BINDING + 1..] == [0; 8] => Ok(None),
            ACCEPT => Ok(Some(true)),
            REJECT => Ok(Some(false)),
            _ => Err(Error::corruption("invalid KV decision")),
        }
    }

    /// Called under batch order after intent quorum, or under the local writer.
    /// Zero is the canonical clock's unavailable/pre-epoch sentinel.
    pub fn decide(&mut self, store: &Store, predicates: bool) -> bool {
        let now = decision_time(store);
        let applied = predicates && now != 0 && now < self.before_ms;
        self.value[BINDING] = if applied { ACCEPT } else { REJECT };
        self.value[BINDING + 1..].copy_from_slice(&now.to_be_bytes());
        applied
    }

    pub fn restore(&mut self, stamp: &[u8]) -> Result<bool> {
        if stamp.len() != self.stamp().len() || !matches!(stamp[0], ACCEPT | REJECT) {
            return Err(Error::corruption("invalid replicated KV decision"));
        }
        self.value[BINDING..].copy_from_slice(stamp);
        Ok(stamp[0] == ACCEPT)
    }
}

#[cfg(feature = "test-fast-sync")]
thread_local! {
    static TEST_TIME:std::cell::RefCell<Option<std::sync::Arc<dyn Clock>>>=const{std::cell::RefCell::new(None)};
}
#[cfg(feature = "test-fast-sync")]
impl DeadlineReceipt {
    pub fn set_test_clock(clock: std::sync::Arc<dyn Clock>) {
        TEST_TIME.replace(Some(clock));
    }
}
fn decision_time(store: &Store) -> u64 {
    #[cfg(feature = "test-fast-sync")]
    if let Some(time) = TEST_TIME.with_borrow(|clock| clock.as_ref().map(|c| c.now_ms())) {
        return time;
    }
    store.inner.decision_clock.now_ms()
}

impl Store {
    #[cfg(feature = "test-fast-sync")]
    pub fn test_overlay_waiters(&self) -> Result<usize> {
        Ok(self.inner.lock_admission()?.overlay_waiters)
    }

    /// Unbridged conditional commit. Retain both success and failure atomically
    /// with the edits, even when only the receipt fits the rejection path.
    pub fn commit_kv_ops_before<'a>(
        &self,
        scope: u64,
        deadline: KvCommitDeadline,
        guards: &[KvGuard<'_>],
        write: impl Into<KvWrite<'a>>,
        timeout: Duration,
    ) -> Result<bool> {
        let KvWrite { ops, mut held } = write.into();
        self.check_kv_write_preflight(guards)?;
        let mut receipt = DeadlineReceipt::new(scope, deadline, guards, ops);
        let _memory = self.reserve_memory((ops.len() + 1) * size_of::<KvOp<'_>>())?;
        let mut edits = Vec::with_capacity(ops.len() + 1);
        edits.extend_from_slice(ops);
        // Measure the worst case before taking the writer. The receipt's
        // encoded length is independent of its outcome.
        let key = receipt.key;
        edits.push(KvOp::Put(&key, &[0; VALUE]));
        let (bytes, Some(_)) = validate_and_measure_ops(&edits, self.overlay_wal_body_limit())?
        else {
            return self.transaction_wait(timeout, |tx| {
                if let Some(old) = tx.get(&receipt.key)? {
                    return receipt
                        .retained(&old)?
                        .ok_or_else(|| Error::outcome_unknown("unfinished replicated intent"));
                }
                let applied = receipt.decide(self, evaluate_guards_tx(tx, guards)?);
                if applied {
                    tx.attach_commit_guards(&mut held);
                    apply_kv_ops_to_transaction(tx, ops)?;
                }
                tx.put(&receipt.key, &receipt.value)?;
                Ok(applied)
            });
        };
        let until = deadline_after(timeout)?;
        let _writer = self.begin_overlay_write_wait(timeout)?;
        let state = self.inner.delta_overlay.lock_state(&self.inner)?;
        let batch = EpochBatch::Borrowed(&edits);
        let (mut state, room) = self.ensure_epoch_lease(state, &batch, bytes, until)?;
        enum Checked {
            Retained(bool),
            Fresh(bool),
        }
        let check = (|| {
            let snap = self.snapshot()?;
            if let Some(old) = snap.get(&key)? {
                return receipt
                    .retained(&old)?
                    .map(Checked::Retained)
                    .ok_or_else(|| Error::outcome_unknown("unfinished replicated intent"));
            }
            evaluate_guards_snapshot(&snap, guards).map(Checked::Fresh)
        })();
        let predicates = match check {
            Ok(Checked::Fresh(matched)) => matched,
            Ok(Checked::Retained(result)) => {
                state.resize_staging_lease(0)?;
                return Ok(result);
            }
            Err(error) => {
                let _ = state.resize_staging_lease(0);
                return Err(error);
            }
        };
        edits.pop();
        let applied = receipt.decide(self, predicates);
        if !applied {
            edits.clear();
        }
        edits.push(KvOp::Put(&receipt.key, &receipt.value));
        let batch = EpochBatch::Borrowed(&edits);
        // A rejection names nothing: only its receipt is written.
        let mut none = CommitGuards::new();
        let owner = if applied { &mut held } else { &mut none };
        self.commit_locked_overlay_epoch(state, batch, owner, room)
            .map_err(|failure| match failure {
                KvCommitFailure::MayBeDurable(err) => {
                    Error::outcome_unknown(format!("deadline commit: {err}"))
                }
                KvCommitFailure::RejectedBeforeDurability(err) => err,
            })?;
        Ok(applied)
    }
}
