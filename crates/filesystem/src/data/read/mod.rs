use crate::{FileSystem, format::*, model::*};
use ::model::PreparedReceipt;
use contracts::files::FileKind;
use contracts::{BlobPort, NamespacePort};
use std::io::Cursor;

const MAX_READ_BLOCKS: usize = MAX_IO.div_ceil(BLOCK_BYTES) + 1;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Account a local read-plan owner against the native Store, without another cache/budget.
    pub(crate) fn reserve_read_plan(&self, bytes: usize) -> Result<Option<Box<dyn Send>>> {
        let store = self.database.raw_store();
        let mut lease = store.reserve_memory(bytes)?;
        let retained = bytes
            .checked_add(std::mem::size_of_val(&lease))
            .and_then(|n| n.checked_add(std::mem::size_of::<Box<dyn Send>>()))
            .ok_or(Error::Resource)?;
        lease.resize(retained)?;
        Ok(Some(Box::new(lease)))
    }
    pub(crate) fn load_block(
        &self,
        inode: u64,
        block: u64,
        output: &mut [u8; BLOCK_BYTES],
    ) -> Result<()> {
        let receipt = {
            let tx = self.database.begin_read().map_err(backend)?;
            block_receipt(&tx.open_table(BLOCKS).map_err(backend)?, inode, block)?
        };
        if let Some(receipt) = receipt.as_ref() {
            self.read_overlay_block(receipt, output)
        } else {
            let node = self.raw_node(inode)?;
            let offset = block
                .checked_mul(BLOCK_BYTES as u64)
                .ok_or(Error::Invalid)?;
            self.read_base(&node, offset, output)
        }
    }

    fn read_overlay_block(
        &self,
        receipt: &PreparedReceipt,
        output: &mut [u8; BLOCK_BYTES],
    ) -> Result<()> {
        let (target, tail) = output.split_at_mut(overlay_length(receipt, self.dataset)?);
        self.blob
            .read_range(receipt, 0, receipt.logical_bytes, &mut Cursor::new(target))?;
        tail.fill(0);
        Ok(())
    }

    fn read_base(&self, node: &Node, offset: u64, output: &mut [u8]) -> Result<()> {
        let visible = node
            .base_visible
            .saturating_sub(offset)
            .min(output.len() as u64);
        if let Some(base) = &node.base
            && visible != 0
        {
            validate_base_receipt(base, self.dataset)?;
            let (target, tail) = output.split_at_mut(visible as usize);
            self.blob
                .read_range(base, offset, visible, &mut Cursor::new(target))?;
            tail.fill(0);
        } else {
            output.fill(0);
        }
        Ok(())
    }

    pub fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        self.read_checked(inode, offset, output, |_| Ok(()))
    }
    pub fn read_checked(
        &self,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&contracts::files::FileAttributes) -> Result<()>,
    ) -> Result<usize> {
        if output.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let _inode = self.locks.inodes[inode as usize % 64]
            .read()
            .map_err(|_| Error::Resource)?;
        let tx = self.read_transaction()?;
        let node = self.node_at(&tx, inode)?;
        check(&node.attrs)?;
        self.read_from_snapshot(tx, node, offset, output)
    }
    pub(crate) fn read_from_snapshot(
        &self,
        tx: volume::kv::ReadTransaction,
        node: Node,
        offset: u64,
        output: &mut [u8],
    ) -> Result<usize> {
        if output.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        if node.attrs.kind != FileKind::File {
            return Err(if node.attrs.kind == FileKind::Directory {
                Error::IsDirectory
            } else {
                Error::Invalid
            });
        }
        let length = (node.attrs.size.saturating_sub(offset)).min(output.len() as u64) as usize;
        if length == 0 {
            return Ok(0);
        }
        let first_block = offset / BLOCK_BYTES as u64;
        let mut within = (offset % BLOCK_BYTES as u64) as usize;
        let blocks = (within + length).div_ceil(BLOCK_BYTES);
        let mut receipts = [const { None }; MAX_READ_BLOCKS];
        let receipts = &mut receipts[..blocks];
        {
            let table = tx.open_table(BLOCKS).map_err(backend)?;
            for (index, receipt) in receipts.iter_mut().enumerate() {
                *receipt = block_receipt(&table, node.attrs.inode, first_block + index as u64)?;
            }
        }
        // BlobPort readers admit their own root. Release the metadata view first to use one permit.
        drop(tx);
        let coalesce = self.blob.supports_coalesced_reads();
        let mut remaining = &receipts[..];
        let mut consumed = 0;
        while let Some((receipt, following)) = remaining.split_first() {
            let blocks = if receipt.is_none() && coalesce {
                1 + following.iter().take_while(|value| value.is_none()).count()
            } else {
                1
            };
            let count = (blocks * BLOCK_BYTES - within).min(length - consumed);
            let target = &mut output[consumed..consumed + count];
            if let Some(receipt) = receipt {
                self.read_overlay(receipt, within, target)?;
            } else {
                self.read_base(&node, offset + consumed as u64, target)?;
            }
            consumed += count;
            within = 0;
            remaining = &remaining[blocks..];
        }
        Ok(length)
    }

    fn read_overlay(
        &self,
        receipt: &PreparedReceipt,
        within: usize,
        output: &mut [u8],
    ) -> Result<()> {
        if let Ok(full) = output.try_into() {
            return self.read_overlay_block(receipt, full);
        }
        let mut buffer = [0; BLOCK_BYTES];
        self.read_overlay_block(receipt, &mut buffer)?;
        output.copy_from_slice(&buffer[within..within + output.len()]);
        Ok(())
    }
}

pub(crate) fn block_receipt(
    table: &volume::kv::ReadOnlyTable<&[u8], &[u8]>,
    inode: u64,
    block: u64,
) -> Result<Option<PreparedReceipt>> {
    table
        .get(block_key(inode, block).as_slice())
        .map_err(backend)?
        .map(|v| decode_receipt(v.value()))
        .transpose()
}
