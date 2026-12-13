#![forbid(unsafe_code)]
//! Isolated branch overlay mutations (`put`, `put_receipt`, `delete`, `write_batch`).
//!
//! [`OverlayMutation`] is the single serialization authority for a branch overlay: it holds the
//! process-wide per-branch overlay lock, so every handle of the same branch (and every projection
//! mounted on it) serializes its read-modify-write from lookup through publication.

use super::BranchOverlayView;
use crate::branch::{
    catalog::read_internal_state_snap,
    commit::{commit_kv_ops, lock_overlay},
    keys as pool_keys,
};
use branch::{
    codec::{State, encode_branch_rewrite},
    keys,
    view::{OverlaySnapshot, has_live_child, stored_branch_from_snapshot},
};
use contracts::{
    branch::BranchStatus,
    storage::{check_tkv1_transfer, tkv1_put_batch_bytes},
};
use model::{Error, PreparedReceipt, Result};
use parking_lot::MutexGuard;
use std::{collections::HashSet, hash::Hash};
use volume::{KvOp, Snapshot, budget::WriteCost};

impl BranchOverlayView {
    /// Stage/commit a live key write isolated strictly inside this branch's `\x82br/<id>\0` overlay.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_batch(&[(key, Some(value))])
    }

    /// Publish a receipt with object metadata for test fixtures.
    #[cfg(test)]
    pub(crate) fn put_receipt(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
    ) -> Result<()> {
        let suffix = contracts::branch_cow::encode_receipt_entry_meta(None, app_meta)?;
        self.put_receipt_with(key, receipt, &suffix, |_| Ok(()))
    }

    /// Commit a receipt-tracked value, returning the caller's interpretation of the previous
    /// resolved value only after successful publication. The inspection runs under the overlay
    /// lock on the same snapshot used to build the write; the value's domain owns its meaning.
    pub fn put_receipt_with<T>(
        &self,
        key: &[u8],
        receipt: &PreparedReceipt,
        app_meta: &[u8],
        inspect: impl FnOnce(Option<&[u8]>) -> Result<T>,
    ) -> Result<T> {
        if pool_keys::receipt_domain(key)? != pool_keys::ReceiptDomain::Object(receipt.dataset_id) {
            return Err(Error::InvalidArgument(
                "receipt requires a matching branch object key".into(),
            ));
        }
        let payload = pool_keys::encode_receipt_payload(receipt, app_meta)?;
        self.begin_mutation()
            .write_batch_inner(
                [(key, Some(payload.as_slice()))].into_iter(),
                BatchMode::Atomic,
                |view| inspect(view.get_bytes(key)?.as_deref()),
            )?
            .inspected
            .ok_or_else(|| Error::Corruption("empty receipt publication".into()))
    }

    /// Stage/commit a tombstone (`0x00`) inside this branch's overlay without affecting `main`.
    pub fn delete(&self, key: &[u8]) -> Result<()> {
        self.write_batch(&[(key, None)])
    }

    /// Atomically apply a batch of puts (`Some(bytes)`) and deletes (`None`) into this branch's overlay.
    pub fn write_batch(&self, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        self.begin_mutation()
            .write_batch_inner(ops.iter().copied(), BatchMode::Atomic, |_| Ok(()))
            .map(|_| ())
    }

    /// Preflight a replayable batch of distinct user keys before materializing any entries.
    /// Each key appears once per pass. Both passes use the same snapshot.
    pub(crate) fn write_distinct_batch<'a, const N: usize>(
        &self,
        ops: impl ExactSizeIterator<Item = ([u8; N], Option<&'a [u8]>)> + Clone,
    ) -> Result<()> {
        self.begin_mutation()
            .write_batch_inner(ops, BatchMode::Distinct, |_| Ok(()))
            .map(|_| ())
    }

    /// Enter the exclusive mutation section of this branch overlay.
    ///
    /// Callers that derive a write from overlay reads (ID counters, span lists, dentries) must
    /// perform those reads after entering the section and publish through
    /// [`OverlayMutation::write_batch`] before dropping it. Overlay reads on `self` always take a
    /// fresh store snapshot, so they observe every batch published before the section began.
    /// The section is not re-entrant: never call [`Self::write_batch`] while holding it.
    pub(crate) fn begin_mutation(&self) -> OverlayMutation<'_> {
        OverlayMutation {
            view: self,
            _guard: lock_overlay(self.inner.branch_id()),
        }
    }
}

/// Exclusive per-branch overlay mutation section; see [`BranchOverlayView::begin_mutation`].
pub(crate) struct OverlayMutation<'v> {
    view: &'v BranchOverlayView,
    _guard: MutexGuard<'static, ()>,
}

impl OverlayMutation<'_> {
    /// Atomically publish a batch of [`KvOp`] puts and deletes under this section.
    pub(crate) fn write_batch(&self, ops: &[KvOp<'_>]) -> Result<()> {
        self.write_batch_inner(
            ops.iter().copied().map(kv_op_parts),
            BatchMode::Atomic,
            |_| Ok(()),
        )
        .map(|_| ())
    }

    /// Commit the largest nonempty prefix of distinct keys that fits the encoded write budget.
    /// A single key that cannot fit fails before publication.
    pub(crate) fn write_batch_prefix(&self, ops: &[KvOp<'_>]) -> Result<usize> {
        self.write_batch_inner(
            ops.iter().copied().map(kv_op_parts),
            BatchMode::Prefix { required: 1 },
            |_| Ok(()),
        )
        .map(|outcome| outcome.accepted)
    }

    /// Commit fixed namespace operations and as much cleanup as fits. If cleanup must continue,
    /// the deferred operation is included in the same atomic batch when it fits alongside the
    /// required operations; otherwise it is committed first in its own batch before the required
    /// operations so restart-safe discoverability never requires spare capacity in a full batch.
    /// Every key, including the deferred key, must be distinct.
    pub(crate) fn write_batch_with_deferred<'a>(
        &self,
        ops: &[KvOp<'a>],
        required: usize,
        deferred: KvOp<'a>,
        more: bool,
    ) -> Result<bool> {
        let outcome = self.write_batch_inner(
            ops.iter().copied().map(kv_op_parts),
            BatchMode::Deferred {
                required,
                deferred: kv_op_parts(deferred),
                more,
            },
            |_| Ok(()),
        )?;
        if outcome.needs_precommit {
            self.write_batch_inner(
                std::iter::once(kv_op_parts(deferred)),
                BatchMode::Distinct,
                |_| Ok(()),
            )?;
            self.write_batch_inner(
                ops.iter().copied().map(kv_op_parts),
                BatchMode::Prefix { required },
                |_| Ok(()),
            )?;
            return Ok(true);
        }
        Ok(outcome.deferred)
    }

    /// `inspect` reads the merged pre-write view under the overlay lock, from the same snapshot
    /// the batch is built on.
    fn write_batch_inner<'a, K: AsRef<[u8]> + Copy + Eq + Hash, T>(
        &self,
        ops: impl ExactSizeIterator<Item = (K, Option<&'a [u8]>)> + Clone,
        mode: BatchMode<'a, K>,
        inspect: impl FnOnce(&OverlaySnapshot<'_>) -> Result<T>,
    ) -> Result<BatchOutcome<T>> {
        let view = self.view;
        let branch_id = view.inner.branch_id();
        if branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot write branch overlay on reserved 'main' branch".into(),
            ));
        }
        if ops.len() == 0 {
            return Ok(BatchOutcome {
                accepted: 0,
                deferred: false,
                needs_precommit: false,
                inspected: None,
            });
        }
        if matches!(mode, BatchMode::Atomic) {
            for (key, _) in ops.clone() {
                validate_user_key(key.as_ref())?;
            }
        }
        let branch_id = branch_id.clone();
        let store = view.inner.store();
        let overlay_snap = view.inner.snapshot()?;
        let snap = overlay_snap.store_snapshot();
        let (mut meta, stored) = stored_branch_from_snapshot(snap, &branch_id)?;
        if meta.status != BranchStatus::Active {
            return Err(Error::Conflict(
                format!("branch '{branch_id}' is not active").into(),
            ));
        }
        let inspected = inspect(&overlay_snap)?;
        let state_key = keys::branch_state_key(&branch_id);
        let mut state = read_internal_state_snap(snap, &branch_id, meta.base_generation)?;
        let write_gen = contracts::branch_cow::next_history_generation(
            branch::view::effective_latest_gen(snap)?,
            state.last_overlay_gen,
        )?;

        let has_children = has_live_child(snap, &branch_id)?;
        let meta_key = keys::branch_meta_key(&branch_id);
        let tombstone = keys::encode_tombstone();
        // Read the frame format once per batch and use it for both sizing and commit.
        let frame_format = view.frame_format.current();
        // The overlay count is a fixed-width field in the encoded catalog entry.
        let catalog_bytes = meta_key.len()
            + encode_branch_rewrite(&meta, stored, frame_format)?.len()
            + state_key.len()
            + State::ENCODED_BYTES;
        let budget = BatchBudget {
            snap,
            branch_id: &branch_id,
            has_children,
            catalog_bytes,
            limit: store.limits().write_limit(),
            tkv1_limit: view.bridge.tkv1_transfer_limit(),
        };
        let (accepted, deferred) = match mode {
            BatchMode::Atomic => (ops.len(), None),
            BatchMode::Distinct => (budget.fit(ops.clone(), ops.len(), None)?, None),
            BatchMode::Prefix { required } => (budget.fit(ops.clone(), required, None)?, None),
            BatchMode::Deferred {
                required,
                deferred,
                more,
            } => {
                let all_fit = !more && budget.fit(ops.clone(), required, None)? == ops.len();
                if all_fit {
                    (ops.len(), None)
                } else if let Ok(accepted) =
                    budget.fit_budget(ops.clone(), required, Some(deferred))?
                {
                    (accepted, Some(deferred))
                } else {
                    budget.fit(std::iter::once(deferred), 1, None)?;
                    return Ok(BatchOutcome {
                        accepted: 0,
                        deferred: false,
                        needs_precommit: true,
                        inspected: None,
                    });
                }
            }
        };
        let mut added_keys = 0u64;
        let mut seen_new_keys = HashSet::new();
        let mut recorded_hist = HashSet::new();
        let mut encoded_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(accepted);
        for (key, value_opt) in ops.take(accepted).chain(deferred) {
            let user_key = key.as_ref();
            let okey = keys::branch_overlay_key(&branch_id, user_key)?;
            let existing = if has_children && recorded_hist.insert(key) {
                let prev = snap.get_with(&okey, |raw| {
                    let _ = keys::decode_overlay_value(raw)?;
                    Ok(raw.to_vec())
                })?;
                if prev.is_none() && seen_new_keys.insert(okey.clone()) {
                    added_keys = added_keys.saturating_add(1);
                }
                let hist_val = prev.unwrap_or_else(|| keys::encode_absent().to_vec());
                encoded_entries.push((
                    keys::branch_ohist_key(&branch_id, user_key, write_gen)?,
                    hist_val,
                ));
                true
            } else {
                false
            };
            if !existing
                && !seen_new_keys.contains(&okey)
                && snap.get_with(&okey, |_| Ok(()))?.is_none()
            {
                seen_new_keys.insert(okey.clone());
                added_keys = added_keys.saturating_add(1);
            }
            let encoded_val = match value_opt {
                Some(val) => keys::encode_live_value(val)?,
                None => tombstone.to_vec(),
            };
            encoded_entries.push((okey, encoded_val));
        }
        drop(overlay_snap);

        meta.overlay_key_count = meta.overlay_key_count.saturating_add(added_keys);
        let encoded_meta = encode_branch_rewrite(&meta, stored, frame_format)?;
        state.last_overlay_gen = write_gen;
        let encoded_state = state.encode();

        let mut kv_ops = Vec::with_capacity(encoded_entries.len() + 2);
        for (okey, val) in &encoded_entries {
            kv_ops.push(KvOp::Put(okey.as_slice(), val.as_slice()));
        }
        kv_ops.push(KvOp::Put(meta_key.as_slice(), encoded_meta.as_slice()));
        kv_ops.push(KvOp::Put(state_key.as_slice(), encoded_state.as_slice()));

        commit_kv_ops(store, view.bridge.as_ref(), &kv_ops)?;
        Ok(BatchOutcome {
            accepted,
            deferred: deferred.is_some(),
            needs_precommit: false,
            inspected: Some(inspected),
        })
    }
}

fn kv_op_parts(op: KvOp<'_>) -> (&[u8], Option<&[u8]>) {
    match op {
        KvOp::Put(key, value) => (key, Some(value)),
        KvOp::Delete(key) => (key, None),
    }
}

fn validate_user_key(key: &[u8]) -> Result<()> {
    if keys::is_internal_branch_key(key) {
        return Err(Error::InvalidArgument(
            "cannot store internal branch key inside overlay".into(),
        ));
    }
    Ok(())
}

enum BatchMode<'a, K> {
    Atomic,
    Distinct,
    Prefix {
        required: usize,
    },
    Deferred {
        required: usize,
        deferred: (K, Option<&'a [u8]>),
        more: bool,
    },
}

struct BatchOutcome<T> {
    accepted: usize,
    deferred: bool,
    needs_precommit: bool,
    inspected: Option<T>,
}

struct BatchBudget<'a> {
    snap: &'a Snapshot,
    branch_id: &'a contracts::branch::BranchId,
    has_children: bool,
    catalog_bytes: usize,
    limit: WriteCost,
    tkv1_limit: Option<usize>,
}

impl BatchBudget<'_> {
    /// Preflight distinct puts against the same snapshot used for history and publication.
    /// Required operations and an optional durable continuation must fit; only the trailing
    /// optional operations may be omitted. Cost includes the exact previous overlay values.
    fn fit<'a, K: AsRef<[u8]>>(
        &self,
        ops: impl Iterator<Item = (K, Option<&'a [u8]>)>,
        required: usize,
        deferred: Option<(K, Option<&'a [u8]>)>,
    ) -> Result<usize> {
        self.fit_budget(ops, required, deferred)?
    }

    /// Distinguish write/transfer budget exhaustion (`Ok(Err(limit_err))`) from key validation
    /// or snapshot read errors (`Err(e)`).
    fn fit_budget<'a, K: AsRef<[u8]>>(
        &self,
        ops: impl Iterator<Item = (K, Option<&'a [u8]>)>,
        required: usize,
        deferred: Option<(K, Option<&'a [u8]>)>,
    ) -> Result<Result<usize>> {
        let mut cost = WriteCost {
            operations: 2,
            bytes: self.catalog_bytes,
        };
        let mut overlay_key = keys::branch_overlay_prefix(self.branch_id);
        let overlay_prefix_len = overlay_key.len();
        let history_key_overhead = if self.has_children {
            keys::branch_ohist_key(self.branch_id, &[], 0)?.len()
        } else {
            0
        };
        let mut key_cost = |user_key: &[u8], value: Option<&[u8]>| -> Result<WriteCost> {
            validate_user_key(user_key)?;
            let mut bytes = overlay_prefix_len
                + user_key.len()
                + keys::encode_tombstone().len()
                + value.map_or(0, <[u8]>::len);
            if self.has_children {
                overlay_key.truncate(overlay_prefix_len);
                overlay_key.extend_from_slice(user_key);
                let previous_bytes = self
                    .snap
                    .get_with(&overlay_key, |raw| {
                        keys::decode_overlay_value(raw)?;
                        Ok(raw.len())
                    })?
                    .unwrap_or(keys::encode_absent().len());
                bytes =
                    bytes.saturating_add(history_key_overhead + user_key.len() + previous_bytes);
            }
            Ok(WriteCost {
                operations: 1 + usize::from(self.has_children),
                bytes,
            })
        };
        if let Some((key, value)) = deferred {
            cost = cost + key_cost(key.as_ref(), value)?;
        }
        if let Err(e) = check_cost(cost, self.limit, self.tkv1_limit) {
            return Ok(Err(e));
        }
        let mut accepted = 0;
        for (key, value) in ops {
            let next = cost + key_cost(key.as_ref(), value)?;
            if let Err(e) = check_cost(next, self.limit, self.tkv1_limit) {
                if accepted < required {
                    return Ok(Err(e));
                }
                break;
            }
            cost = next;
            accepted += 1;
        }
        Ok(Ok(accepted))
    }
}

fn check_cost(cost: WriteCost, limit: WriteCost, tkv1_limit: Option<usize>) -> Result<()> {
    if !cost.fits(limit) {
        return Err(Error::ResourceExhausted(
            "branch overlay exceeds store write budget".into(),
        ));
    }
    if let Some(limit) = tkv1_limit {
        check_tkv1_transfer(tkv1_put_batch_bytes(cost.operations, cost.bytes), limit)?;
    }
    Ok(())
}
