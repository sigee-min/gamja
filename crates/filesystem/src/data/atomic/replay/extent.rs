use super::*;
use contracts::files::{FileKind, FileTime};
use std::ops::Range;

/// One WRITE updates one inode version, even when its payload crosses blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApprovedWrite {
    pub inode: u64,
    pub generation: u64,
    pub predecessor_change: u64,
    pub timestamp: FileTime,
    pub offset: u64,
    pub bytes: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteFragment {
    pub block: u64,
    pub within: usize,
    pub payload: Range<usize>,
}

impl WriteFragment {
    pub fn is_full(&self) -> bool {
        self.payload.len() == BLOCK_BYTES
    }
}

/// Required old bytes for a partial block. Whole blocks need no source read.
pub enum WriteSource {
    Block(PreparedReceipt),
    Base {
        receipt: PreparedReceipt,
        offset: u64,
        visible: usize,
    },
}

impl ApprovedWrite {
    pub const MAX_BYTES: usize = MAX_IO;

    pub fn end(self) -> Result<u64> {
        if self.bytes == 0 || self.bytes as usize > Self::MAX_BYTES {
            return Err(Error::Invalid);
        }
        self.offset
            .checked_add(u64::from(self.bytes))
            .filter(|&end| end <= i64::MAX as u64)
            .ok_or(Error::Invalid)
    }

    pub fn fragments(self) -> Result<impl Iterator<Item = WriteFragment>> {
        self.end()?;
        let mut consumed = 0;
        Ok(std::iter::from_fn(move || {
            if consumed == self.bytes as usize {
                return None;
            }
            let offset = self.offset + consumed as u64;
            let within = (offset % BLOCK_BYTES as u64) as usize;
            let length = (BLOCK_BYTES - within).min(self.bytes as usize - consumed);
            let payload = consumed..consumed + length;
            consumed += length;
            Some(WriteFragment {
                block: offset / BLOCK_BYTES as u64,
                within,
                payload,
            })
        }))
    }

    pub(super) fn project(self, node: &mut Node) -> Result<()> {
        let end = self.validate(node)?;
        self.apply(node, end);
        Ok(())
    }

    pub(super) fn validate(self, node: &Node) -> Result<u64> {
        if self.inode != node.attrs.inode
            || self.generation != node.attrs.generation
            || self.predecessor_change != node.attrs.change
        {
            return Err(Error::Stale);
        }
        let end = self.end()?;
        if node.attrs.kind != FileKind::File
            || node.attrs.nlink == 0
            || node.attrs.change == u64::MAX
            || self.timestamp.nanos >= 1_000_000_000
        {
            return Err(Error::Invalid);
        }
        Ok(end)
    }

    pub(super) fn apply(self, node: &mut Node, end: u64) {
        node.attrs.size = node.attrs.size.max(end);
        node.attrs.change += 1;
        node.data_change = node.attrs.change;
        node.attrs.mtime = self.timestamp;
        node.attrs.ctime = self.timestamp;
    }
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Materialize one approved write into the checkpoint transaction. Each
    /// partial block reads the value selected by this writer's current overlay.
    pub fn stage_approved_write(
        &self,
        tx: &volume::kv::WriteTransaction<'_>,
        write: ApprovedWrite,
        mut materialize: impl FnMut(WriteFragment, Option<WriteSource>) -> Result<PreparedReceipt>,
    ) -> Result<()> {
        let mut node = replay_node(tx, write.inode)?;
        let end = write.validate(&node)?;
        for fragment in write.fragments()? {
            let key = block_key(write.inode, fragment.block);
            let source = if fragment.is_full() {
                None
            } else {
                write_source(tx, &node, &fragment, self.dataset)?
            };
            let receipt = materialize(fragment, source)?;
            if receipt.dataset_id != self.dataset || receipt.logical_bytes != BLOCK_BYTES as u64 {
                return Err(corrupt("Files range checkpoint receipt differs"));
            }
            tx.open_table(BLOCKS)
                .map_err(backend)?
                .insert(key.as_slice(), encode_receipt(&receipt).as_slice())
                .map_err(backend)?;
        }
        let old_size = node.attrs.size;
        write.apply(&mut node, end);
        put_node(tx, &node)?;
        if node.attrs.size != old_size && crate::trees::visible_file_in(tx, &node)? {
            self.stage_dataset_bytes_delta(
                tx,
                contracts::ops::signed_usage_delta(node.attrs.size, old_size),
            )?;
        }
        advance_live_epoch(tx, 1)
    }
}

fn write_source(
    tx: &volume::kv::WriteTransaction<'_>,
    node: &Node,
    fragment: &WriteFragment,
    dataset: ::model::DatasetId,
) -> Result<Option<WriteSource>> {
    let blocks = tx.open_table(BLOCKS).map_err(backend)?;
    let key = block_key(node.attrs.inode, fragment.block);
    if let Some(receipt) = blocks.get(key.as_slice()).map_err(backend)? {
        let receipt = decode_receipt(receipt.value())?;
        overlay_length(&receipt, dataset)?;
        return Ok(Some(WriteSource::Block(receipt)));
    }
    let offset = fragment.block * BLOCK_BYTES as u64;
    let visible = node
        .base_visible
        .saturating_sub(offset)
        .min(BLOCK_BYTES as u64) as usize;
    let Some(receipt) = node.base.as_ref().filter(|_| visible > 0) else {
        return Ok(None);
    };
    validate_base_receipt(receipt, dataset)?;
    Ok(Some(WriteSource::Base {
        receipt: receipt.clone(),
        offset,
        visible,
    }))
}

/// An approved write and its pinned immutable payload.
#[derive(Clone)]
pub struct ApprovedEdit {
    write: ApprovedWrite,
    pub(crate) payload: Arc<dyn ApprovedPayload>,
}

impl ApprovedEdit {
    pub fn write(edit: ApprovedWrite, payload: Arc<dyn ApprovedPayload>) -> Result<Self> {
        edit.end()?;
        Ok(Self {
            write: edit,
            payload,
        })
    }

    pub(crate) fn inode(&self) -> u64 {
        self.write.inode
    }

    pub(crate) fn range(&self) -> Range<u64> {
        self.write.offset..self.write.offset + u64::from(self.write.bytes)
    }

    pub(crate) fn project(&self, node: &mut Node) -> Result<()> {
        self.write.project(node)
    }
}
