#![forbid(unsafe_code)]
//! Isolated branch overlay mutations (`put`, `put_receipt`, `delete`, `write_batch`).
//!
//! [`OverlayMutation`] is the single serialization authority for a branch overlay: it holds the
//! process-wide per-branch overlay lock, so every handle of the same branch (and every projection
//! mounted on it) serializes its read-modify-write from lookup through publication.

use super::BranchOverlayView;
use crate::branch::commit::{commit_conditional_branch_ops, commit_kv_ops, lock_overlay};
use branch::{
    keys,
    view::{OverlaySnapshot, OverlayWrite},
};
use contracts::storage::{check_tkv1_transfer, tkv1_put_batch_bytes};
use model::{Error, Result};
use parking_lot::MutexGuard;
use std::hash::Hash;
use volume::{KvOp, Snapshot, budget::WriteCost};

impl BranchOverlayView {
    pub fn publish_object(
        &self,
        runtime: &crate::approval::Runtime,
        key: &[u8],
        input: &mut dyn std::io::Read,
        encode: &dyn Fn(&model::PreparedReceipt) -> model::Result<Vec<u8>>,
        check: &dyn Fn(Option<&[u8]>) -> model::Result<model::ObjectMutation>,
    ) -> model::Result<(contracts::PreparedBlob, model::ObjectMutation)> {
        let (dataset, _) =
            filesystem::objects::parse_dataset_obj_key(key).ok_or(Error::Unauthorized)?;
        if runtime.pool().id() != self.inner.store().id()
            || self.inner.store().publication_policy().is_none()
        {
            return Err(Error::Unauthorized);
        }
        let submit = |bytes| runtime.stage_pages(dataset, bytes);
        let mut stream = crate::blob::journal::Stream::new(dataset)?;
        let result = (|| {
            stream.prepare(&runtime.pool().blob(), input, submit)?;
            let receipt = stream.stage.receipt(dataset, stream.attempt)?;
            let value = encode(&receipt)?;
            if filesystem::objects::decode_branch_receipt(&value)?.as_ref() != Some(&receipt) {
                return Err(Error::Unauthorized);
            }
            let mutation = self
                .begin_mutation()
                .write_batch_inner(
                    std::iter::once((key, Some(value.as_slice()))),
                    BatchMode::Publish(runtime, &stream),
                    |snap| check(snap.get_bytes(key)?.as_deref()),
                )?
                .inspected
                .ok_or_else(|| Error::corruption("missing branch mutation"))?;
            Ok((
                contracts::PreparedBlob {
                    receipt,
                    stored_bytes: stream.stored,
                },
                mutation,
            ))
        })();
        if let Err(error) = &result
            && !matches!(error, Error::OutcomeUnknown(_))
            && runtime.require_healthy().is_ok()
        {
            stream.cancel(submit)?;
        }
        result
    }

    /// Stage/commit a live key write isolated strictly inside this branch's `\x82br/<id>\0` overlay.
    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_batch(&[(key, Some(value))])
    }

    /// Inspect the source and apply all reference changes at the same branch cut.
    pub fn edit_objects<T>(
        &self,
        runtime: &crate::approval::Runtime,
        edits: &[(&[u8], &[u8])],
        check: impl FnOnce(Option<&[u8]>) -> Result<T>,
    ) -> Result<T> {
        let (source, _) = edits
            .first()
            .ok_or_else(|| Error::conflict("empty object change"))?;
        self.begin_mutation()
            .write_batch_inner(
                edits.iter().map(|&(k, v)| (k, Some(v))),
                BatchMode::Edit(runtime),
                |view| check(view.get_bytes(source)?.as_deref()),
            )?
            .inspected
            .ok_or_else(|| Error::corruption("empty reference publication"))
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
    pub(crate) fn publish_projection(
        &self,
        runtime: &crate::approval::Runtime,
        stream: &crate::blob::journal::Stream,
        fixed: &[KvOp<'_>],
        retire: Option<&[u8]>,
    ) -> Result<()> {
        let mut ops = fixed.to_vec();
        if let Some(key) = retire {
            ops.push(KvOp::Put(key, &[]));
        }
        self.write_batch_inner(
            ops.iter().copied().map(kv_op_parts),
            BatchMode::Publish(runtime, stream),
            |_| Ok(()),
        )
        .map(drop)
    }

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
        if matches!(
            mode,
            BatchMode::Atomic | BatchMode::Edit(_) | BatchMode::Publish(..)
        ) {
            for (key, _) in ops.clone() {
                validate_user_key(key.as_ref())?;
            }
        }
        let store = view.inner.store();
        let overlay_snap = view.inner.snapshot()?;
        let snap = overlay_snap.store_snapshot();
        let mut write = OverlayWrite::open(snap, branch_id, || {
            Error::Conflict(format!("branch '{branch_id}' is not active").into())
        })?;
        let inspected = inspect(&overlay_snap)?;
        let budget = BatchBudget {
            snap,
            branch_id,
            has_children: write.retains_history(),
            catalog_bytes: write.catalog_bytes()?,
            limit: store.limits().write_limit(),
            tkv1_limit: view.bridge.tkv1_transfer_limit(),
        };
        let (accepted, deferred) = match mode {
            BatchMode::Atomic | BatchMode::Edit(_) | BatchMode::Publish(..) => (ops.len(), None),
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
        let mut proofs = std::collections::BTreeMap::new();
        let mut change: Option<contracts::storage::Replacement> = None;
        let mut seen = std::collections::BTreeSet::new();
        for (key, value) in ops.take(accepted).chain(deferred) {
            if store.publication_policy().is_some()
                && key
                    .as_ref()
                    .starts_with(contracts::branch_cow::BRANCH_OBJ_PREFIX)
            {
                let (dataset, name) = filesystem::objects::parse_dataset_obj_key(key.as_ref())
                    .ok_or(Error::Unauthorized)?;
                let size = |raw: &[u8]| match filesystem::objects::decode_branch_receipt(raw)? {
                    Some(receipt) if receipt.dataset_id == dataset => Ok(receipt.logical_bytes),
                    Some(_) => Err(Error::Unauthorized),
                    None => Ok(0),
                };
                let previous = match overlay_snap.get_bytes(key.as_ref())? {
                    Some(raw) => size(&raw)?,
                    None => {
                        filesystem::metadata::MetadataStore::object_size_at(snap, dataset, name)?
                    }
                };
                let next = value.map(size).transpose()?.unwrap_or_default();
                if let Some(raw) = value
                    && let Some(receipt) = filesystem::objects::decode_branch_receipt(raw)?
                    && !matches!(mode, BatchMode::Publish(..))
                {
                    if !matches!(mode, BatchMode::Edit(_)) {
                        return Err(Error::Unauthorized);
                    }
                    proofs.insert(
                        receipt.operation_id,
                        crate::blob::journal::RootProof::capture(snap, &receipt)?,
                    );
                }
                if !seen.insert(key.as_ref().to_vec()) {
                    return Err(Error::conflict("duplicate branch reference"));
                }
                let (before, after) = if let Some(other) = change {
                    if other.dataset != dataset {
                        return Err(Error::Unauthorized);
                    }
                    (other.previous, other.next)
                } else {
                    (0, 0)
                };
                let overflow = || Error::corruption("branch reference size overflow");
                change = Some(contracts::storage::Replacement::new(
                    dataset,
                    snap.generation(),
                    before.checked_add(previous).ok_or_else(overflow)?,
                    after.checked_add(next).ok_or_else(overflow)?,
                )?);
            }
            write.stage(key, value)?;
        }
        let entries = write.finish()?;
        let mut kv_ops: Vec<_> = entries.iter().map(|(k, v)| KvOp::Put(k, v)).collect();
        if let Some(image) = change {
            let key = [
                crate::quota_ilm::publication::BRANCH_OWNER,
                branch_id.as_bytes(),
            ]
            .concat();
            let before = snap.get(&key)?.ok_or(Error::Unauthorized)?;
            let retained =
                crate::quota_ilm::publication::edit_branch(store, before.as_slice(), image)?;
            kv_ops.push(KvOp::Put(&key, &retained.record));
            drop(overlay_snap);
            let owner_guard = volume::KvGuard::Equal(&key, before.as_slice());
            let commit = if let BatchMode::Publish(runtime, stream) = mode {
                stream.publish(runtime, image.dataset, Some(owner_guard), &kv_ops)
            } else if let BatchMode::Edit(runtime) = mode {
                if runtime.pool().id() != store.id() {
                    return Err(Error::Unauthorized);
                }
                let mut guards = vec![owner_guard];
                for proof in proofs.values() {
                    proof.stage(&mut guards, &mut kv_ops);
                }
                runtime.publish_roots(&guards, &kv_ops)
            } else {
                commit_conditional_branch_ops(store, view.bridge.as_ref(), &[owner_guard], &kv_ops)
            };
            if !retained.decided(commit)? {
                return Err(Error::conflict("branch owner changed"));
            }
        } else {
            drop(overlay_snap);
            if let BatchMode::Publish(runtime, stream) = mode {
                if runtime.pool().id() != store.id()
                    || !stream.publish(runtime, model::DatasetId::SYSTEM, None, &kv_ops)?
                {
                    return Err(Error::conflict("projection manifest changed"));
                }
            } else {
                commit_kv_ops(store, view.bridge.as_ref(), &kv_ops)?;
            }
        }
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
    Edit(&'a crate::approval::Runtime),
    Publish(
        &'a crate::approval::Runtime,
        &'a crate::blob::journal::Stream,
    ),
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
                bytes = bytes.saturating_add(
                    keys::branch_ohist_key(self.branch_id, user_key, 0)?.len() + previous_bytes,
                );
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
