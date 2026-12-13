//! TOAST ownership decisions for a single serialized row commit.
use super::{BranchCommitRequest, LogicalMutation, RDB_COMMIT_SEQ_KEY};
use crate::storage::{keys::is_rdb_row_key, tuple::toast::references};
use contracts::{
    slab::{
        ExtentPtr,
        acquisition::{AcquiredExtent, AcquisitionRelease},
        release_intent::{new_release_intent_op_id, release_intent_item_token},
    },
    storage::KvBatchOp as Op,
};
use model::{ChunkId, Error, Result};
use volume::{KvOp, Snapshot};

#[derive(Default)]
pub(super) struct ToastBatch {
    publish: Vec<AcquiredExtent>,
    retire: Vec<AcquisitionRelease>,
    epoch: Option<u64>,
    embedded: Vec<ExtentPtr>,
}

impl ToastBatch {
    pub fn stage(
        &mut self,
        key: &[u8],
        mutation: &LogicalMutation,
        old: Option<&[u8]>,
        keep_history: bool,
    ) -> Result<()> {
        let logical = match mutation {
            LogicalMutation::Put(k, _) | LogicalMutation::Delete(k) => k,
        };
        if !is_rdb_row_key(logical) {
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
            let refs = references(bytes)?;
            if let Some(inc) = refs.incarnation {
                if inc.owner != ChunkId::from_bytes(key) {
                    return Err(Error::conflict(
                        "TOAST owner mismatch; preserve row for recovery",
                    ));
                }
                if !keep_history {
                    let op = new_release_intent_op_id()?;
                    self.retire
                        .extend(refs.bound().map(|extent| AcquisitionRelease {
                            item: release_intent_item_token(
                                &inc.operation,
                                &op,
                                extent.id.ordinal,
                                &extent.ptr,
                            ),
                            extent,
                        }));
                }
            } else if !keep_history {
                self.embedded.extend(refs.ptrs);
            }
        }
        Ok(())
    }

    pub fn commit(
        self,
        req: &BranchCommitRequest<'_>,
        snap: &Snapshot,
        ops: &[KvOp<'_>],
    ) -> Result<super::CommitOutcome> {
        if self.publish.is_empty() && self.retire.is_empty() {
            crate::storage::commit_rdb_kv_ops_durable(
                req.store,
                req.durability,
                req.scope_id,
                ops,
            )?;
        } else {
            let port = req
                .durability
                .acquisitions()
                .ok_or_else(|| Error::conflict("missing TOAST acquisition authority"))?;
            let (_, epoch) = port.authority()?;
            if self.epoch.is_some_and(|prepared| prepared != epoch) || !self.embedded.is_empty() {
                return Err(Error::conflict("stale or mixed TOAST authority"));
            }
            req.durability.before_write(req.scope_id)?;
            let previous = snap.get(RDB_COMMIT_SEQ_KEY)?;
            let mut guarded = Vec::with_capacity(ops.len() + 1);
            guarded.push(match &previous {
                Some(v) => Op::AssertEq(RDB_COMMIT_SEQ_KEY, v),
                None => Op::AssertAbsent(RDB_COMMIT_SEQ_KEY),
            });
            guarded.extend(ops.iter().map(|op| match *op {
                KvOp::Put(k, v) => Op::Put(k, v),
                KvOp::Delete(k) => Op::Delete(k),
            }));
            port.commit_references(epoch, &self.publish, &self.retire, &guarded)?;
            req.durability
                .after_commit(req.scope_id, req.store.generation()?)?;
        }
        Ok(super::CommitOutcome {
            retired_toast_to_release: self.embedded,
            published: self.publish.iter().map(|e| e.id.token()).collect(),
        })
    }
}
