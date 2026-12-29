use super::*;
pub(super) const MAX_BATCH_BLOCKS: usize = 4;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Existing native transaction capacity; no setting or admission limit is increased.
    pub(crate) fn max_atomic_write_blocks(&self) -> Option<usize> {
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
        verify_atomic_receipts(self.dataset, hashes.len(), hashes, &receipts)?;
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
