//! Stream the selected file version from one admitted native root.
use super::{metadata::metadata_at, read::whole_base};
use crate::{FileSystem, format::*, model::*};
use ::model::{ChunkId, DatasetId, PreparedReceipt};
use contracts::files::{FileAttributes, FileKind};
use contracts::{BlobPort, NamespacePort, frames::FrameSink, shard::ReadBody};
use std::{
    io::{Cursor, Write},
    sync::Arc,
};

type CopyRange<B> = fn(
    &B,
    &volume::kv::Snapshot,
    &PreparedReceipt,
    u64,
    u64,
    &mut dyn Write,
) -> ::model::Result<()>;
type WholeBody<B> =
    fn(&Arc<B>, volume::kv::Snapshot, PreparedReceipt) -> ::model::Result<Box<dyn ReadBody>>;
type FrameRange<B> = fn(
    &B,
    &volume::kv::Snapshot,
    &PreparedReceipt,
    u64,
    u64,
    &mut dyn FrameSink,
) -> ::model::Result<()>;

pub(crate) struct NativeReads<B> {
    copy: CopyRange<B>,
    frames: FrameRange<B>,
}

pub struct PinnedObject {
    pub attributes: FileAttributes,
    pub hash: Option<ChunkId>,
    pub metadata: Vec<u8>,
    pub body: Box<dyn ReadBody>,
}

pub type NativeObjectHead = (FileAttributes, Option<ChunkId>, Vec<u8>);

struct Body<B> {
    transaction: volume::kv::ReadTransaction,
    blob: Arc<B>,
    copy: CopyRange<B>,
    frames: Option<FrameRange<B>>,
    dataset: DatasetId,
    inode: u64,
    size: u64,
    base: Option<PreparedReceipt>,
    base_visible: u64,
    whole_base: bool,
    _memory: Option<Box<dyn Send>>,
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Pool assembly supplies same-root Blob reads only for its local raw owner.
    pub fn with_native_reads(
        mut self,
        copy: CopyRange<B>,
        _whole: WholeBody<B>,
        frames: FrameRange<B>,
    ) -> Self {
        self.adapters.native_reads = Some(NativeReads { copy, frames });
        self
    }
}

impl<M: NamespacePort, B: BlobPort + Send + Sync + 'static> FileSystem<M, B> {
    pub fn pin_object(&self, validated_key: &str) -> Result<Option<PinnedObject>> {
        self.require_approval_healthy()?;
        let Some(native) = &self.adapters.native_reads else {
            return Ok(None);
        };
        let transaction = self.read_transaction()?;
        let node = self.object_node_at(&transaction, validated_key)?;
        let (hash, metadata) = metadata_at(&transaction, &node)?;
        let body = self.pin_body(transaction, &node, native)?;
        Ok(Some(PinnedObject {
            attributes: node.attrs,
            hash,
            metadata,
            body,
        }))
    }

    /// Select the same native version as a pinned object read, without preparing its body.
    pub fn head_native_object(&self, validated_key: &str) -> Result<Option<NativeObjectHead>> {
        self.require_approval_healthy()?;
        if self.adapters.native_reads.is_none() {
            return Ok(None);
        }
        let transaction = self.read_transaction()?;
        let node = self.object_node_at(&transaction, validated_key)?;
        let (hash, metadata) = metadata_at(&transaction, &node)?;
        Ok(Some((node.attrs, hash, metadata)))
    }

    fn object_node_at(
        &self,
        transaction: &volume::kv::ReadTransaction,
        validated_key: &str,
    ) -> Result<Node> {
        let mut inode = self.root();
        for component in validated_key.split('/') {
            // S3 has already validated the key. Keep the Files API confined to leaf names.
            if matches!(component, "." | "..") {
                return Err(Error::Invalid);
            }
            inode = self.lookup_at(transaction, inode, component)?;
        }
        let node = self.node_at(transaction, inode)?;
        if node.attrs.kind != FileKind::File {
            return Err(Error::NotFound);
        }
        Ok(node)
    }

    fn pin_body(
        &self,
        transaction: volume::kv::ReadTransaction,
        node: &Node,
        native: &NativeReads<B>,
    ) -> Result<Box<dyn ReadBody>> {
        let whole_base = whole_base(&transaction, node, self.dataset)?.is_some();
        let frames = (whole_base && self.has_verified_frames()).then_some(native.frames);
        let memory = self.reserve_read_plan(size_of::<Body<B>>())?;
        Ok(Box::new(Body {
            transaction,
            blob: self.blob.clone(),
            copy: native.copy,
            frames,
            dataset: self.dataset,
            inode: node.attrs.inode,
            size: node.attrs.size,
            base: node.base.clone(),
            base_visible: node.base_visible,
            whole_base,
            _memory: memory,
        }))
    }
}

impl<B> Body<B> {
    fn end(&self, offset: u64, length: u64) -> ::model::Result<u64> {
        offset
            .checked_add(length)
            .filter(|end| *end <= self.size)
            .ok_or(::model::Error::InvalidArgument(
                "read exceeds selected file version".into(),
            ))
    }

    fn snapshot(&self) -> &volume::kv::Snapshot {
        self.transaction.native_snapshot()
    }

    fn base_gap(&self, start: u64, end: u64, output: &mut dyn Write) -> ::model::Result<()> {
        let mut position = start;
        let visible = end.min(self.base_visible);
        if let Some(base) = &self.base
            && visible > start
        {
            (self.copy)(
                &self.blob,
                self.snapshot(),
                base,
                start,
                visible - start,
                output,
            )?;
            position = visible;
        }
        let mut zeroes = end - position;
        const ZERO: &[u8] = &[0; BLOCK_BYTES];
        while zeroes != 0 {
            let count = zeroes.min(ZERO.len() as u64) as usize;
            output.write_all(&ZERO[..count])?;
            zeroes -= count as u64;
        }
        Ok(())
    }

    fn overlay(
        &self,
        receipt: &PreparedReceipt,
        start: usize,
        end: usize,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        let written = overlay_length(receipt, self.dataset)?;
        let mut buffer = [0; BLOCK_BYTES];
        (self.copy)(
            &self.blob,
            self.snapshot(),
            receipt,
            0,
            written as u64,
            &mut Cursor::new(&mut buffer[..written]),
        )?;
        output.write_all(&buffer[start..end])?;
        Ok(())
    }

    fn copy_cow(&self, offset: u64, end: u64, output: &mut dyn Write) -> ::model::Result<()> {
        if offset == end {
            return Ok(());
        }
        if self.whole_base {
            return self.base_gap(offset, end, output);
        }
        let first = block_key(self.inode, offset / BLOCK_BYTES as u64);
        let last = block_key(self.inode, (end - 1) / BLOCK_BYTES as u64);
        let table = self.transaction.open_table(BLOCKS)?;
        if first == last {
            let Some(value) = table.get(first.as_slice())? else {
                return self.base_gap(offset, end, output);
            };
            let receipt = decode_receipt(value.value())?;
            drop(value);
            let within = (offset % BLOCK_BYTES as u64) as usize;
            return self.overlay(&receipt, within, within + (end - offset) as usize, output);
        }
        let mut position = offset;
        for row in table.range(first.as_slice()..=last.as_slice())? {
            let (block, receipt) = {
                let (key, value) = row?;
                let key = key.value();
                if key.len() != 16 || key < first.as_slice() || key > last.as_slice() {
                    return Err(::model::Error::Corruption("invalid file block key".into()));
                }
                (
                    ::model::binary::read_u64_be(&key[8..])?,
                    decode_receipt(value.value())?,
                )
            };
            let start = block * BLOCK_BYTES as u64;
            let through = end.min(start.saturating_add(BLOCK_BYTES as u64));
            if position < start {
                self.base_gap(position, start, output)?;
            }
            self.overlay(
                &receipt,
                (position.max(start) - start) as usize,
                (through - start) as usize,
                output,
            )?;
            position = through;
        }
        self.base_gap(position, end, output)
    }
    fn copy_range(&self, offset: u64, length: u64, output: &mut dyn Write) -> ::model::Result<()> {
        let end = self.end(offset, length)?;
        self.copy_cow(offset, end, output)
    }
}

impl<B: Send + Sync> ReadBody for Body<B> {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> ::model::Result<()> {
        self.copy_range(offset, length, output)
    }

    fn supports_frames(&self) -> bool {
        self.frames.is_some()
    }

    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn FrameSink,
    ) -> ::model::Result<()> {
        self.end(offset, length)?;
        let (Some(frames), Some(base)) = (self.frames, &self.base) else {
            return Err(::model::Error::InvalidArgument(
                "owned file frames unavailable".into(),
            ));
        };
        frames(&self.blob, self.snapshot(), base, offset, length, sink)
    }
}
