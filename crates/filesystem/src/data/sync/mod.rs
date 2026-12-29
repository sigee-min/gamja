use crate::{FileSystem, model::*};
use contracts::files::FileKind;
use contracts::{BlobPort, NamespacePort};

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// All writes already persist data and metadata with FILE_SYNC semantics.
    pub fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        offset.checked_add(count as u64).ok_or(Error::Invalid)?;
        if let Some(approval) = &self.adapters.approval {
            approval.require_healthy()?;
            return approval.commit_approved(inode, offset, count);
        }
        self.validate_commit(inode, offset, count)
    }

    /// Validate a COMMIT request directly against the committed inode state without
    /// re-entering `FilesApproval::commit_approved`.
    pub fn validate_commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        offset.checked_add(count as u64).ok_or(Error::Invalid)?;
        if self.getattr(inode)?.kind != FileKind::File {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
