use crate::{FileSystem, format::validate_base_receipt, model::*};
use ::model::DatasetId;
use contracts::files::FileKind;
use contracts::{BlobPort, NamespacePort};

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize> {
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        let (tx, pending) = self.read_transaction_for_inode(inode)?;
        let (node, pending) = self.projected_node_at(&tx, inode, pending)?;
        node.check_version(generation, change)?;
        self.read_projected(tx, node, pending, offset, output)
    }

    /// Read a verified immutable blob receipt range through this filesystem's backing `BlobPort`.
    pub fn read_blob_range(
        &self,
        receipt: &::model::PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> Result<()> {
        self.require_approval_healthy()?;
        self.blob
            .read_range(receipt, offset, length, output)
            .map_err(Error::Storage)
    }
}

pub struct VersionBaseFramesRequest {
    pub inode: u64,
    pub generation: u64,
    pub change: u64,
    pub size: u64,
    pub offset: u64,
    pub length: u64,
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Capability probe only; no inode/table IO on the HTTP runtime thread.
    pub fn has_verified_frames(&self) -> bool {
        self.blob.verified_frames().is_some()
    }

    /// Immutable whole-base reads only. Unsupported overlays/holes return false before output.
    /// Capturing the version under its stripe linearizes this read before later inode writes;
    /// the Blob source pins its own immutable snapshot for the lifetime of emitted bytes.
    pub fn read_version_base_frames(
        &self,
        req: VersionBaseFramesRequest,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<bool> {
        let VersionBaseFramesRequest {
            inode,
            generation,
            change,
            size,
            offset,
            length,
        } = req;
        self.require_approval_healthy()?;
        let Some(source) = self.blob.verified_frames() else {
            return Ok(false);
        };
        let receipt = {
            let _inode = self.locks.inodes[inode as usize % 64]
                .write()
                .map_err(|_| Error::Resource)?;
            let (transaction, pending) = self.read_transaction_for_inode(inode)?;
            let (node, pending) = self.projected_node_at(&transaction, inode, pending)?;
            node.check_version(generation, change)?;
            if node.attrs.kind != FileKind::File
                || node.attrs.size != size
                || offset.checked_add(length).is_none_or(|end| end > size)
            {
                return Err(Error::Invalid);
            }
            if pending.is_some() {
                return Ok(false);
            }
            whole_base(&transaction, &node, self.dataset)?
        };
        let Some(receipt) = receipt else {
            return Ok(false);
        };
        source.read_range_frames(&receipt, offset, length, sink)?;
        Ok(true)
    }
}

pub(super) fn whole_base(
    tx: &volume::kv::ReadTransaction,
    node: &Node,
    dataset: DatasetId,
) -> Result<Option<::model::PreparedReceipt>> {
    let Some(receipt) = &node.base else {
        return Ok(None);
    };
    validate_base_receipt(receipt, dataset)?;
    if node.base_visible != node.attrs.size
        || receipt.logical_bytes != node.attrs.size
        || has_overlays(tx, node.attrs.inode)?
    {
        return Ok(None);
    }
    Ok(Some(receipt.clone()))
}

fn has_overlays(tx: &volume::kv::ReadTransaction, inode: u64) -> Result<bool> {
    use crate::format::{BLOCKS, backend, block_key};
    let table = tx.open_table(BLOCKS).map_err(backend)?;
    let from = block_key(inode, 0);
    let mut rows = table.range::<&[u8]>(from.as_slice()..).map_err(backend)?;
    let Some(row) = rows.next() else {
        return Ok(false);
    };
    let (key, _) = row.map_err(backend)?;
    Ok(key.value().starts_with(&inode.to_be_bytes()))
}
