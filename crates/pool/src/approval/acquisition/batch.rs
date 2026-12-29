//! Atomically transfer staged occurrences and retire their pre-images.
use super::*;
use contracts::slab::acquisition::Operation;
use std::{collections::HashSet, sync::Arc};

impl AcquisitionPort for Runtime {
    fn authority(&self) -> Result<(u32, u64)> {
        self.require_writable()?;
        self.reconcile_table_acquisitions()?;
        Ok((self.shard_id(), self.quorum().map_or(0, |q| q.term().0)))
    }
    fn issue(&self, epoch: u64) -> Result<Operation> {
        self.reserve_operation(epoch)
    }
    fn resume(&self, epoch: u64, operation: [u8; 32]) -> Result<Option<Operation>> {
        self.resume_operation(epoch, operation)
    }
    fn finish(&self, operation: [u8; 32]) {
        self.finish_operation(operation)
    }
    fn admission(&self, epoch: u64, operation: [u8; 32]) -> Result<Arc<[u8]>> {
        self.issued_window(epoch, operation)
    }
    fn acquire(&self, epoch: u64, id: Acquisition, raw: &[u8]) -> Result<ExtentPtr> {
        if ContentId::from_bytes(raw) != id.content {
            return Err(conflict());
        }
        self.stage(epoch, id, |fabric, approve| {
            fabric.put_idempotent(id, raw, approve)
        })
    }
    fn pin(&self, epoch: u64, id: Acquisition, source: ExtentPtr) -> Result<ExtentPtr> {
        source.validate()?;
        if source.content_id != id.content {
            return Err(conflict());
        }
        self.stage(epoch, id, |fabric, approve| {
            fabric.stage_pin_acquisition(source, |_| approve(source))
        })
    }
    fn commit_references_before(
        &self,
        epoch: u64,
        publish: &[AcquiredExtent],
        retire: &[AcquisitionRelease],
        ops: &[Op<'_>],
        deadline: Option<model::KvCommitDeadline>,
    ) -> Result<()> {
        let term = AuthorityTerm(epoch);
        // The window, receipt predicates and term at dispatch guard every transition.
        let first = publish
            .first()
            .or_else(|| retire.first().map(|r| &r.extent))
            .ok_or_else(conflict)?;
        self.fence_acquisition(term, first.id)?;
        let snapshot = self.pool().store.snapshot()?;
        let mut window = None;
        let mut owners = HashSet::new();
        for op in ops {
            let k = match op {
                Op::Put(k, _) => {
                    owners.insert(ChunkId::from_bytes(k));
                    k
                }
                Op::Delete(k) | Op::AssertAbsent(k) | Op::AssertEq(k, _) => k,
            };
            if !table_kv::is_allowed_tkv1_kv_key(k) {
                return Err(conflict());
            }
        }
        let digest = ChunkId::from_bytes(&encode_tkv1_ops(ops.iter().copied(), 256)?);
        let mut seen = HashSet::new();
        let mut changes = Vec::new();
        let mut settled = 0;
        let mut swept = false;
        let mut items = HashSet::new();
        for (extent, item) in publish
            .iter()
            .map(|e| (*e, None))
            .chain(retire.iter().map(|r| (r.extent, Some(r.item))))
        {
            let AcquiredExtent { id, ptr } = extent;
            if !seen.insert(id.token()) || id.content != ptr.content_id {
                return Err(conflict());
            }
            let next = if let Some(item) = item {
                if !(AcquisitionRelease { extent, item }).valid() || !items.insert(item) {
                    return Err(conflict());
                }
                State::Retired(ptr, item, digest)
            } else {
                if !owners.contains(&id.owner) {
                    return Err(conflict());
                }
                State::Committed(ptr, digest)
            };
            ptr.validate()?;
            if id.owner_shard() != self.shard_id() {
                return Err(conflict());
            }
            let k = key(id);
            let current = snapshot.get_with(&k, |v| Receipt::decode(&k, v))?;
            let before = match current {
                Some(Receipt(bound, state)) if bound == id && state == next => {
                    settled += 1;
                    continue;
                }
                Some(receipt @ Receipt(bound, State::Committed(p, _)))
                    if item.is_some() && bound == id && p == ptr =>
                {
                    Some(receipt.encode()?)
                }
                None if item.is_none() => {
                    self.check_stage(term, id, ptr, &mut window)?;
                    None
                }
                None if Self::sealed(&snapshot, id)? => {
                    swept = true;
                    settled += 1;
                    continue;
                }
                _ => return Err(conflict()),
            };
            changes.push((k, before, Receipt(id, next).encode()?));
        }
        if settled == seen.len() {
            self.read_fence()?;
            if swept {
                let current = self.pool().store.snapshot()?;
                for op in ops {
                    match op {
                        Op::Delete(k) if current.get(k)?.is_some() => return Err(conflict()),
                        Op::Put(k, v) if current.get(k)?.as_deref() != Some(*v) => {
                            return Err(conflict());
                        }
                        _ => (),
                    }
                }
            }
            return Ok(());
        }
        // Never acknowledge a partially replayed operation as a completed batch.
        if settled != 0 {
            return Err(conflict());
        }
        let mut batch = Vec::with_capacity(ops.len() + 3 * changes.len());
        if let Some(ref guard) = window {
            batch.push(Op::AssertEq(FLOOR, guard));
        }
        for (k, old, new) in &changes {
            batch.extend([
                old.as_ref()
                    .map_or(Op::AssertAbsent(k), |v| Op::AssertEq(k, v)),
                Op::Put(k, new),
            ]);
        }
        let result = (|| {
            if let Some(deadline) = deadline {
                // Keep owner edits first for the logical deadline receipt.
                batch.extend_from_slice(ops);
                batch.rotate_right(ops.len());
                let payload = encode_tkv1_ops(batch, 512)?;
                if !table_kv::commit_before(
                    self,
                    0,
                    payload.into(),
                    deadline,
                    epoch == 0,
                    Some(term),
                )? {
                    return Err(conflict());
                }
                return Ok(());
            }
            batch.extend_from_slice(ops);
            let encoded = encode_tkv1_ops(batch, 512)?;
            let batch = table_kv::ValidatedTableKvBatch::acquisition(
                &self.pool().store,
                encoded.into(),
                term,
            )?;
            self.submit_kv_batch(0, batch)?.ok_or_else(conflict)?;
            Ok(())
        })();
        for extent in publish {
            self.finish(extent.id.operation);
        }
        result
    }
}
