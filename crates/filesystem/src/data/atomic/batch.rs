use super::*;
use contracts::files::FileKind;
pub(super) const MAX_BATCH_BLOCKS: usize = 4;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Existing native transaction capacity; no setting or admission limit is increased.
    pub fn max_atomic_write_blocks(&self) -> Option<usize> {
        if self.adapters.approval.is_some() {
            return None;
        }
        let writer = self.adapters.atomic_writer.as_ref()?;
        let store = self.database.raw_store();
        let limits = store.limits();
        if limits.memory_bytes < 32 * 1024 * 1024
            || limits.max_write_operations < 512
            || limits.max_write_bytes < 4 * 1024 * 1024
            || limits.max_transfer_bytes < 1024 * 1024
        {
            return None;
        }
        let count = writer.max_batch_blocks().min(MAX_BATCH_BLOCKS);
        (count >= 2).then_some(count)
    }

    /// Receive capacity for a native COW write group.
    /// The write paths still check shape and permissions before publication.
    pub fn max_write_group_blocks(&self) -> Option<usize> {
        self.max_atomic_write_blocks()
    }

    /// Charge caller-owned raw capacity plus allocation/lease bookkeeping until its buffer drops.
    /// Half the global budget must remain free at this observation; other protocols can race it.
    /// This cannot retroactively charge an already-read first RPC before its original allocation.
    pub fn reserve_write_buffer(&self, bytes: usize) -> Result<Option<Box<dyn Send>>> {
        if bytes == 0 || self.max_write_group_blocks().is_none() {
            return Ok(None);
        }
        let store = self.database.raw_store();
        let budget = store.limits().memory_bytes;
        let half = budget.div_ceil(2);
        if bytes
            > budget
                .saturating_sub(store.budget_stats().used_bytes)
                .saturating_sub(half)
        {
            return Ok(None);
        }
        let lease = match store.reserve_memory(bytes) {
            Ok(lease) => lease,
            Err(::model::Error::ResourceExhausted(_)) => return Ok(None),
            Err(error) => return Err(Error::Storage(error)),
        };
        if budget.saturating_sub(store.budget_stats().used_bytes) < half {
            drop(lease);
            return Ok(None);
        }
        Ok(Some(Box::new(lease)))
    }

    /// None is only an upfront capability/shape refusal. Errors after attempting publication
    /// must never trigger a split or replay through the single-write path.
    pub fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Result<Option<Vec<usize>>> {
        let Some(end) = self.atomic_batch_end(writes) else {
            return Ok(None);
        };
        let mut counts = Vec::new();
        counts
            .try_reserve_exact(writes.len())
            .map_err(|_| Error::Resource)?;
        counts.resize(writes.len(), BLOCK_BYTES);
        self.publish_atomic_batch(inode, writes, end)?;
        Ok(Some(counts))
    }

    pub(super) fn atomic_batch_end(&self, writes: &[(u64, &[u8])]) -> Option<u64> {
        if writes.len() < 2 || writes.len() > self.max_atomic_write_blocks()? {
            return None;
        }
        let mut end = 0;
        for (index, &(offset, bytes)) in writes.iter().enumerate() {
            if bytes.len() != BLOCK_BYTES || !offset.is_multiple_of(BLOCK_BYTES as u64) {
                return None;
            }
            let current_end = offset.checked_add(BLOCK_BYTES as u64)?;
            if writes[..index]
                .iter()
                .any(|&(old, _)| old < current_end && offset < old + BLOCK_BYTES as u64)
            {
                return None;
            }
            end = end.max(current_end);
        }
        Some(end)
    }

    pub(super) fn publish_atomic_batch(
        &self,
        inode: u64,
        writes: &[(u64, &[u8])],
        end: u64,
    ) -> Result<()> {
        self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
            let writer = self.adapters.atomic_writer.as_ref().ok_or(Error::Invalid)?;
            let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
            let _inode = self.locks.inodes[inode as usize % 64]
                .write()
                .map_err(|_| Error::Resource)?;
            self.finish_truncate(inode)?;
            let node = self.node(inode)?;
            if node.attrs.kind != FileKind::File {
                return Err(if node.attrs.kind == FileKind::Directory {
                    Error::IsDirectory
                } else {
                    Error::Invalid
                });
            }
            let mut hashes = [model::ChunkId([0; 32]); MAX_BATCH_BLOCKS];
            let mut views = [&[][..]; MAX_BATCH_BLOCKS];
            for (index, &(_, bytes)) in writes.iter().enumerate() {
                hashes[index] = model::ChunkId::from_bytes(bytes);
                views[index] = bytes;
            }
            let plan = writer.encode(self.dataset, &views[..writes.len()])?;
            let mut offsets = [0; MAX_BATCH_BLOCKS];
            for (index, (offset, _)) in writes.iter().enumerate() {
                offsets[index] = *offset;
            }
            self.commit_atomic_plan(
                inode,
                end,
                &offsets[..writes.len()],
                &hashes[..writes.len()],
                plan.as_ref(),
            )
        })
    }
    pub(super) fn commit_atomic_plan(
        &self,
        inode: u64,
        end: u64,
        offsets: &[u64],
        hashes: &[model::ChunkId],
        plan: &dyn AtomicBlockPlan,
    ) -> Result<()> {
        let transaction = self.begin_native_write()?;
        self.install_atomic_blocks(
            &transaction,
            plan,
            offsets.iter().map(|offset| (inode, *offset)),
            hashes,
        )?;
        // Reload in the authoritative writer: namespace operations need not hold this inode stripe.
        let mut node = node_in(&transaction, inode)?;
        let old_size = node.attrs.size;
        node.attrs.size = node.attrs.size.max(end);
        for _ in offsets {
            node.touch(true)?;
        }
        save_node(&transaction, &node)?;
        if node.attrs.size != old_size && crate::trees::visible_file_in(&transaction, &node)? {
            self.stage_dataset_bytes_delta(
                &transaction,
                contracts::ops::signed_usage_delta(node.attrs.size, old_size),
            )?;
        }
        transaction.commit().map_err(uncertain)?;
        Ok(())
    }

    pub(super) fn install_atomic_blocks(
        &self,
        transaction: &volume::kv::WriteTransaction<'_>,
        plan: &dyn AtomicBlockPlan,
        targets: impl ExactSizeIterator<Item = (u64, u64)>,
        hashes: &[model::ChunkId],
    ) -> Result<()> {
        if targets.len() != hashes.len() {
            return Err(corrupt("atomic write targets and hashes do not match"));
        }
        let receipts = plan.publish(transaction)?;
        if receipts.len() != hashes.len() {
            return Err(corrupt("atomic writer returned an incomplete block plan"));
        }
        for (index, (receipt, hash)) in receipts.iter().zip(hashes).enumerate() {
            if receipt.dataset_id != self.dataset
                || receipt.logical_bytes != BLOCK_BYTES as u64
                || receipt.content_hash != *hash
                || receipts[..index]
                    .iter()
                    .any(|old| old.operation_id == receipt.operation_id)
            {
                return Err(corrupt("atomic writer returned mismatched blocks"));
            }
        }
        let mut table = transaction.open_table(BLOCKS).map_err(backend)?;
        for ((inode, offset), receipt) in targets.zip(&receipts) {
            table
                .insert(
                    block_key(inode, offset / BLOCK_BYTES as u64).as_slice(),
                    encode_receipt(receipt).as_slice(),
                )
                .map_err(backend)?;
        }
        Ok(())
    }
}
