use super::*;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Optionally publish two disjoint full blocks in one durable native transaction.
    /// None means unsupported before effects: callers may use the original single-write path.
    pub fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Result<Option<[usize; 2]>> {
        if self.adapters.approval.is_some() {
            return Ok(None);
        }
        let writes = [(first_offset, first), (second_offset, second)];
        let Some(end) = self.atomic_batch_end(&writes) else {
            return Ok(None);
        };
        self.publish_atomic_batch(inode, &writes, end)?;
        Ok(Some([BLOCK_BYTES; 2]))
    }
}
