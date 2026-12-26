//! Atomically transfer staged occurrences and retire their pre-images.
use super::*;
use std::collections::HashSet;

// Only transaction-scoped preparations are cancellable after an epoch
// change. Generic acquisitions can outlive the process and are never swept.
const PENDING: &[u8] = b"\x80repl/slab/pending-row/v1/";

pub(super) fn pending_key(k: &[u8]) -> bool {
    k.starts_with(PENDING) && k.len() == PENDING.len() + 32
}
pub(super) fn pending(id: Acquisition) -> Vec<u8> {
    [PENDING, &id.token()].concat()
}

impl Runtime {
    fn prepare_row(&self, epoch: u64, id: Acquisition) -> Result<State> {
        if self.authority()? != (id.owner_shard(), epoch) {
            return Err(conflict());
        }
        let term = AuthorityTerm(epoch);
        if let Some(state) = self.acquisition_state(term, id)? {
            return Ok(state);
        }
        self.transition(
            term,
            id,
            None,
            State::Prepared,
            &[Op::Put(&pending(id), &[1])],
        )
    }

    fn recover_rows(&self, term: AuthorityTerm) -> Result<()> {
        let mut recovered = self.recovered_acquisitions.lock();
        if *recovered == Some(term.0) {
            return Ok(());
        }
        self.read_fence()?;
        let store = &self.pool().store;
        loop {
            let page = store.snapshot()?.scan_prefix(PENDING, None, 64)?;
            if page.entries.is_empty() {
                break;
            }
            for (k, _) in &page.entries {
                if !pending_key(k) {
                    return Err(Error::corruption("malformed pending row acquisition"));
                }
                let receipt = [PREFIX, &k[PENDING.len()..]].concat();
                let Receipt(id, state) = store
                    .snapshot()?
                    .get_with(&receipt, |raw| Receipt::decode(&receipt, raw))?
                    .ok_or_else(|| Error::corruption("missing pending row receipt"))?;
                if !matches!(state, State::Prepared | State::Acquired(_)) {
                    return Err(Error::corruption("pending row has a terminal receipt"));
                }
                self.abandon_acquisition(term, id)?;
            }
        }
        *recovered = Some(term.0);
        Ok(())
    }
}

impl AcquisitionPort for Runtime {
    fn authority(&self) -> Result<(u32, u64)> {
        self.require_writable()?;
        let epoch = self.quorum().map_or(0, |q| q.term().0);
        self.recover_rows(AuthorityTerm(epoch))?;
        Ok((self.shard_id(), epoch))
    }

    fn acquire(&self, epoch: u64, id: Acquisition, raw: &[u8]) -> Result<ExtentPtr> {
        if ContentId::from_bytes(raw) != id.content {
            return Err(conflict());
        }
        let state = self.prepare_row(epoch, id)?;
        let term = AuthorityTerm(epoch);
        self.acquire_prepared(self.fence_acquisition(term, id)?, term, id, state, raw)
    }

    fn pin(&self, epoch: u64, id: Acquisition, source: ExtentPtr) -> Result<ExtentPtr> {
        source.validate()?;
        if source.content_id != id.content {
            return Err(conflict());
        }
        let term = AuthorityTerm(epoch);
        let mut state = self.prepare_row(epoch, id)?;
        if state == State::Prepared {
            state = self
                .fence_acquisition(term, id)?
                .stage_pin_acquisition(source, |ptr| {
                    self.transition(term, id, Some(state), State::Acquired(ptr), &[])
                })?;
        }
        match state {
            State::Acquired(ptr) | State::Committed(ptr, _) if ptr.raw_len == source.raw_len => {
                Ok(ptr)
            }
            _ => Err(conflict()),
        }
    }

    fn cancel(&self, epoch: u64, id: Acquisition) -> Result<()> {
        self.abandon_acquisition(AuthorityTerm(epoch), id)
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
        // One quorum fence for the batch. Per-receipt conditional writes
        // and the term check at dispatch still guard every transition.
        let first = publish
            .first()
            .or_else(|| retire.first().map(|r| &r.extent))
            .ok_or_else(conflict)?;
        let fabric = self.fence_acquisition(term, first.id)?;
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
                if !items.insert(item) {
                    return Err(conflict());
                }
                State::Retired(ptr, item, digest)
            } else {
                if !owners.contains(&id.owner) {
                    return Err(conflict());
                }
                State::Committed(ptr, digest)
            };
            let current = self.projected_state(fabric, id)?.ok_or_else(|| {
                Error::corruption(
                    "missing acquisition receipt, restore the owning ledger before reclaim",
                )
            })?;
            if current == next {
                settled += 1;
                continue;
            }
            match (item, current) {
                (None, State::Acquired(p)) | (Some(_), State::Committed(p, _)) if p == ptr => {}
                _ => return Err(conflict()),
            }
            changes.push((
                key(id),
                pending(id),
                Receipt(id, current).encode()?,
                Receipt(id, next).encode()?,
            ));
        }
        if settled == seen.len() {
            return Ok(());
        }
        // Never acknowledge a partially replayed operation as a completed batch.
        if settled != 0 {
            return Err(conflict());
        }
        let mut batch = Vec::with_capacity(ops.len() + 3 * changes.len());
        for (k, pending, old, new) in &changes {
            batch.extend([Op::AssertEq(k, old), Op::Put(k, new), Op::Delete(pending)]);
        }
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
                &mut volume::CommitGuards::new(),
            )? {
                return Err(conflict());
            }
            return Ok(());
        }
        batch.extend_from_slice(ops);
        let encoded = encode_tkv1_ops(batch, 512)?;
        let batch =
            table_kv::ValidatedTableKvBatch::acquisition(&self.pool().store, encoded.into(), term)?;
        self.submit_kv_batch(0, batch)?.ok_or_else(conflict)?;
        Ok(())
    }
}
