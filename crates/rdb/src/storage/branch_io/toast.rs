//! TOAST ownership decisions for a single serialized row commit.
use super::{BranchCommitRequest, CommitMode, LogicalMutation, RDB_COMMIT_SEQ_KEY};
use crate::storage::{
    keys::is_rdb_row_key,
    tuple::toast::{References, references},
};
use contracts::{
    slab::{
        ExtentPtr,
        acquisition::{self, AcquiredExtent, AcquisitionRelease, AcquisitionState, Receipt},
        release_intent::{
            build_acquisition_intent, build_release_intent_entry, decode_acquisition_intent,
            new_release_intent_op_id, release_intent_item_token,
        },
    },
    storage::{KvBatchOp as Op, KvDurabilityPort},
};
use model::{ChunkId, Error, Result};
use volume::{KvOp, Snapshot, Store};

#[derive(Default)]
pub(super) struct ToastBatch {
    publish: Vec<AcquiredExtent>,
    pub(super) retire: Retirement,
    epoch: Option<u64>,
}

impl ToastBatch {
    pub fn stage(
        &mut self,
        key: &[u8],
        mutation: &LogicalMutation,
        old: Option<&[u8]>,
        keep_history: bool,
    ) -> Result<()> {
        if !is_rdb_row_key(mutation.key()) {
            return Ok(());
        }
        if let LogicalMutation::Put(_, bytes) = mutation {
            let refs = references(bytes)?;
            if let Some(inc) = refs.incarnation {
                if inc.owner != ChunkId::from_bytes(key)
                    || self
                        .epoch
                        .replace(inc.epoch)
                        .is_some_and(|epoch| epoch != inc.epoch)
                {
                    return Err(Error::conflict(
                        "TOAST owner or authority changed during publication",
                    ));
                }
                self.publish.extend(refs.bound());
            }
        }
        if let Some(bytes) = old {
            let refs = checked(key, bytes)?;
            if !keep_history {
                self.retire.add(refs);
            }
        }
        Ok(())
    }

    pub fn commit(
        self,
        req: &BranchCommitRequest<'_>,
        snap: &Snapshot,
        ops: &[KvOp<'_>],
        mode: CommitMode<'_>,
    ) -> Result<super::CommitOutcome> {
        // Only a transaction brings local allocations, and never with an acquisition ledger.
        let (held, deadline) = match mode {
            CommitMode::Transaction(held) => (Some(held), None),
            CommitMode::Ddl => (None, None),
            CommitMode::Reclaim(page) => (None, page.checkpoint.as_ref().map(|x| x.1)),
        };
        if held.is_none() && self.publish.is_empty() {
            self.retire
                .commit(req.store, req.durability, req.scope_id, snap, ops, deadline)?;
            return Ok(super::CommitOutcome::default());
        }
        if self.publish.is_empty() && self.retire.bound.is_empty() {
            crate::storage::commit_rdb_kv_ops_durable(
                req.store,
                req.durability,
                req.scope_id,
                volume::KvWrite {
                    ops,
                    held: held.unwrap_or_default(),
                },
            )?;
        } else {
            let port = req
                .durability
                .acquisitions()
                .ok_or_else(|| Error::conflict("missing TOAST acquisition authority"))?;
            let (_, epoch) = port.authority()?;
            if self.epoch.is_some_and(|p| p != epoch) || !self.retire.embedded.is_empty() {
                return Err(Error::conflict("stale or mixed TOAST authority"));
            }
            let previous = snap.get(RDB_COMMIT_SEQ_KEY)?;
            let guarded = guarded_ops(&previous, ops);
            let mut retire = Vec::new();
            if !self.retire.bound.is_empty() {
                let op = new_release_intent_op_id()?;
                retire.extend(
                    self.retire
                        .bound
                        .into_iter()
                        .map(|extent| AcquisitionRelease {
                            item: release_intent_item_token(
                                &extent.id.operation,
                                &op,
                                extent.id.ordinal,
                                &extent.ptr,
                            ),
                            extent,
                        }),
                );
            }
            req.durability.before_write(req.scope_id)?;
            port.commit_references(epoch, &self.publish, &retire, &guarded)?;
            req.durability
                .after_commit(req.scope_id, req.store.generation()?)?;
        }
        Ok(super::CommitOutcome {
            retired_toast_to_release: self.retire.embedded,
            published: self.publish.iter().map(|e| e.id.token()).collect(),
        })
    }
}

fn checked(owner: &[u8], bytes: &[u8]) -> Result<References> {
    let refs = references(bytes)?;
    if refs
        .incarnation
        .is_some_and(|inc| inc.owner != ChunkId::from_bytes(owner))
    {
        return Err(Error::conflict(
            "TOAST owner mismatch; preserve row for recovery",
        ));
    }
    Ok(refs)
}

/// Track the last complete row so a rejected candidate cannot release
/// acquisitions belonging to the next page.
#[derive(Default)]
pub(crate) struct ReclaimPage {
    pub(crate) rows: usize,
    pub(crate) checkpoint: Option<(Vec<u8>, model::KvCommitDeadline)>,
    bound: usize,
    embedded: usize,
}

impl ReclaimPage {
    pub(crate) fn admit(
        &mut self,
        store: &Store,
        edits: usize,
        retired: &mut Retirement,
    ) -> Result<bool> {
        // A bound retirement adds the sequence assertion and intent put.
        // Each ledger transition asserts, replaces and removes its pending key.
        let bound = retired.bound.len();
        let assertion = usize::from(bound != 0 || self.checkpoint.is_some());
        let base = edits
            + usize::from(self.checkpoint.is_some())
            + usize::from(bound != 0 || !retired.embedded.is_empty())
            + assertion;
        // Approval also bounds worst-case CoW projection pages independently
        // of operation count. Assertions are reads, each receipt changes two keys.
        use volume::{
            journal::approval::ProjectionOrigin,
            tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, max_appended_pages},
        };
        let writes = base - assertion + 2 * bound;
        let pages = ProjectionOrigin::max_pages()
            + writes * max_appended_pages([(MAX_KEY_BYTES, Some(MAX_VALUE_BYTES))]);
        if base <= 256
            && base + 3 * bound <= store.limits().max_write_operations.min(512)
            // A single row cannot be split. Let approval check its exact key
            // and value sizes if the conservative page estimate is too high.
            && (self.rows == 0 || pages <= volume::budget::MAX_WRITE_BYTES / volume::PAGE_BYTES)
        {
            self.rows += 1;
            self.bound = bound;
            self.embedded = retired.embedded.len();
            return Ok(true);
        }
        retired.bound.truncate(self.bound);
        retired.embedded.truncate(self.embedded);
        if self.rows == 0 {
            return Err(Error::InvalidArgument(
                "single RDB reclaim row exceeds transaction budget".into(),
            ));
        }
        Ok(false)
    }
}

#[derive(Default)]
pub(crate) struct Retirement {
    bound: Vec<AcquiredExtent>,
    embedded: Vec<ExtentPtr>,
}

impl Retirement {
    fn add(&mut self, refs: References) {
        if refs.incarnation.is_some() {
            self.bound.extend(refs.bound());
        } else {
            self.embedded.extend(refs.ptrs);
        }
    }

    pub(crate) fn collect(&mut self, snap: &Snapshot, owner: &[u8], bytes: &[u8]) -> Result<()> {
        let refs = checked(owner, bytes)?;
        for extent in refs.bound() {
            let key = acquisition::key(extent.id);
            let receipt = snap.get_with(&key, |v| Receipt::decode(&key, v))?;
            if !matches!(receipt,
                Some(Receipt(id, AcquisitionState::Committed(ptr, _)))
                    if id == extent.id && ptr == extent.ptr
            ) {
                return Err(Error::conflict(
                    "TOAST binding unavailable; restore the acquisition ledger before reclaim",
                ));
            }
        }
        self.add(refs);
        Ok(())
    }

    pub(crate) fn commit(
        self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
        scope: u64,
        snap: &Snapshot,
        ops: &[KvOp<'_>],
        deadline: Option<model::KvCommitDeadline>,
    ) -> Result<bool> {
        let source = match ops.first() {
            Some(KvOp::Delete(key) | KvOp::Put(key, _)) => *key,
            None => return Ok(false),
        };
        if !self.embedded.is_empty()
            && (durability.acquisitions().is_some() || !self.bound.is_empty())
        {
            return Err(Error::conflict(
                "embedded TOAST cannot authorize replicated reclaim",
            ));
        }
        if self.bound.is_empty()
            && let Some(deadline) = deadline
        {
            use contracts::storage::{KvCommitStatus, encode_tkv1_ops};
            if !self.embedded.is_empty() {
                return Err(Error::conflict("missing acquisition authority"));
            }
            let previous = snap.get(RDB_COMMIT_SEQ_KEY)?;
            let encoded = encode_tkv1_ops(guarded_ops(&previous, ops), 512)?;
            durability.before_write(scope)?;
            if !matches!(
                durability.commit_conditional_before(
                    scope,
                    &encoded,
                    deadline,
                    &mut contracts::slab::CommitGuards::new()
                )?,
                KvCommitStatus::Committed
            ) {
                return Err(Error::conflict("reclaim page expired or changed"));
            }
            durability.after_commit(scope, store.generation()?)?;
            return Ok(false);
        }
        if self.bound.is_empty() {
            // Only a standalone, single-owner adapter can produce embedded tuples.
            if let Some((k, v)) =
                build_release_intent_entry(b"rdb-reclaim", source, &self.embedded)?
            {
                let mut batch = ops.to_vec();
                batch.push(KvOp::Put(&k, &v));
                crate::storage::commit_rdb_kv_ops_durable(store, durability, scope, &batch)?;
                return Ok(true);
            }
            crate::storage::commit_rdb_kv_ops_durable(store, durability, scope, ops)?;
            return Ok(false);
        }
        let port = durability
            .acquisitions()
            .ok_or_else(|| Error::conflict("missing TOAST acquisition authority"))?;
        let (_, epoch) = port.authority()?;
        let (k, v) = build_acquisition_intent(
            b"rdb-reclaim",
            source,
            new_release_intent_op_id()?,
            &self.bound,
        )?;
        let releases = decode_acquisition_intent(&k, &v)?;
        let previous = snap.get(RDB_COMMIT_SEQ_KEY)?;
        let mut batch = guarded_ops(&previous, ops);
        batch.push(Op::Put(&k, &v));
        durability.before_write(scope)?;
        port.commit_references_before(epoch, &[], &releases, &batch, deadline)?;
        durability.after_commit(scope, store.generation()?)?;
        Ok(true)
    }
}

pub(super) fn push_kv_ops<'a>(out: &mut Vec<Op<'a>>, ops: &[KvOp<'a>]) {
    out.extend(ops.iter().map(|op| match *op {
        KvOp::Put(k, v) => Op::Put(k, v),
        KvOp::Delete(k) => Op::Delete(k),
    }));
}

fn guarded_ops<'a>(previous: &'a Option<volume::Value>, ops: &[KvOp<'a>]) -> Vec<Op<'a>> {
    let mut guarded = Vec::with_capacity(ops.len() + 1);
    guarded.push(match previous {
        Some(v) => Op::AssertEq(RDB_COMMIT_SEQ_KEY, v),
        None => Op::AssertAbsent(RDB_COMMIT_SEQ_KEY),
    });
    push_kv_ops(&mut guarded, ops);
    guarded
}
