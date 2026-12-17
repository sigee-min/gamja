//! Authorize bounded Files writes against an admitted approval view.
use super::*;
use contracts::files::{FileAttributes, FileKind, FileTime};
use std::ops::Range;

fn eligible_inode(tx: &volume::kv::ReadTransaction, node: &Node) -> Result<bool> {
    if !crate::trees::visible_file_at(tx, node)? {
        return Ok(false);
    }
    Ok(tx
        .open_table(TRUNCATES)
        .map_err(backend)?
        .get(node.attrs.inode)
        .map_err(backend)?
        .is_none())
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Authorize an exact byte range for journal approval, returning `Ok(None)` specifically
    /// when a regular file inode is ineligible due to open-unlinked (`nlink == 0`) or a
    /// pending `TRUNCATES` cleanup and should fall back to barriered COW.
    pub fn describe_approved_write(
        &self,
        snapshot: volume::kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        range: Range<u64>,
        timestamp: FileTime,
        check: impl FnOnce(&FileAttributes) -> Result<()>,
    ) -> Result<Option<ApprovedWrite>> {
        Ok(self
            .describe_approved_write_with_size(snapshot, pending, inode, range, timestamp, check)?
            .map(|(edit, _)| edit))
    }

    /// Like [`Self::describe_approved_write`], also returning the projected pre-write file size.
    pub fn describe_approved_write_with_size(
        &self,
        snapshot: volume::kv::Snapshot,
        pending: Option<ApprovedView>,
        inode: u64,
        range: Range<u64>,
        timestamp: FileTime,
        check: impl FnOnce(&FileAttributes) -> Result<()>,
    ) -> Result<Option<(ApprovedWrite, u64)>> {
        let bytes = range
            .end
            .checked_sub(range.start)
            .filter(|&len| len > 0 && len <= ApprovedWrite::MAX_BYTES as u64)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .ok_or(Error::Invalid)?;
        if range.end > i64::MAX as u64 || timestamp.nanos >= 1_000_000_000 {
            return Err(Error::Invalid);
        }
        let tx = self.database.begin_read_at(snapshot).map_err(backend)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        check(&node.attrs)?;
        if node.attrs.kind != FileKind::File {
            return Err(if node.attrs.kind == FileKind::Directory {
                Error::IsDirectory
            } else {
                Error::Invalid
            });
        }
        if !eligible_inode(&tx, &node)? {
            return Ok(None);
        }
        let edit = ApprovedWrite {
            inode,
            generation: node.attrs.generation,
            offset: range.start,
            bytes,
            predecessor_change: node.attrs.change,
            timestamp,
        };
        edit.validate(&node)?;
        Ok(Some((edit, node.attrs.size)))
    }

    /// Return the committed size of `inode` at `snapshot` if it is a live regular file
    /// (reachable from the live namespace), or `None` otherwise.
    pub fn live_file_size_at(
        &self,
        snapshot: &volume::kv::Snapshot,
        inode: u64,
    ) -> Result<Option<u64>> {
        let tx = self
            .database
            .begin_read_at(snapshot.try_clone().map_err(backend)?)
            .map_err(backend)?;
        let node = match self.projected_node_at(&tx, inode, None) {
            Ok((node, _)) => node,
            Err(Error::NotFound) => return Ok(None),
            Err(err) => return Err(err),
        };
        Ok(crate::trees::visible_file_at(&tx, &node)?.then_some(node.attrs.size))
    }
}
