use crate::{FileSystem, directory::save_node, format::*, model::*};
use ::model::PreparedReceipt;
use contracts::files::{FileAttributes, FileKind, FileSetAttributes, FileTime};
use contracts::storage::Transaction as _;
use contracts::{BlobPort, NamespacePort};

pub(super) struct TailBlock {
    pub number: u64,
    pub hash: ::model::ChunkId,
    pub plan: Box<dyn crate::AtomicBlockPlan>,
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub(super) fn publish_blocks(
        &self,
        inode: u64,
        prepared: &[(u64, PreparedReceipt)],
        tail: Option<TailBlock>,
        size: Option<u64>,
        attributes: Option<&FileSetAttributes>,
        truncate: Option<u64>,
    ) -> Result<()> {
        let mut committed = false;
        for _ in 0..16 {
            let tx = self.begin_write()?;
            let mut node = match super::mutation_node(&tx, inode) {
                Err(Error::Stale) => {
                    drop(tx);
                    for (_, receipt) in prepared {
                        self.abort_intent(&operation_key(self.dataset, receipt.operation_id))?;
                    }
                    return Err(Error::Stale);
                }
                result => result?,
            };
            let old_size = node.attrs.size;
            if let Some(size) = size {
                if size < node.attrs.size {
                    node.base_visible = node.base_visible.min(size);
                }
                node.attrs.size = size;
            }
            if let Some(a) = attributes {
                if let Some(v) = a.mode {
                    node.attrs.mode = v & 0o7777;
                }
                if let Some(v) = a.uid {
                    node.attrs.uid = v;
                }
                if let Some(v) = a.gid {
                    node.attrs.gid = v;
                }
            }
            node.touch(size.is_some_and(|size| size != old_size) || !prepared.is_empty())?;
            if let Some(a) = attributes {
                if a.atime_now {
                    node.attrs.atime = FileTime::now();
                } else if let Some(v) = a.atime {
                    node.attrs.atime = v;
                }
                if a.mtime_now {
                    node.attrs.mtime = FileTime::now();
                } else if let Some(v) = a.mtime {
                    node.attrs.mtime = v;
                }
            }
            {
                let mut blocks = tx.open_table(BLOCKS).map_err(backend)?;
                if let Some(tail) = &tail {
                    let receipts = tail.plan.publish(&tx)?;
                    super::atomic::verify_atomic_receipts(
                        self.dataset,
                        1,
                        &[tail.hash],
                        &receipts,
                    )?;
                    blocks
                        .insert(
                            block_key(inode, tail.number).as_slice(),
                            encode_receipt(&receipts[0]).as_slice(),
                        )
                        .map_err(backend)?;
                }
                let mut pending = tx.open_table(PREPARING).map_err(backend)?;
                for (block, receipt) in prepared {
                    let bytes = encode_receipt(receipt);
                    blocks
                        .insert(block_key(inode, *block).as_slice(), bytes.as_slice())
                        .map_err(backend)?;
                    let key = operation_key(receipt.dataset_id, receipt.operation_id);
                    if pending.remove(key.as_slice()).map_err(backend)?.is_none() {
                        return Err(corrupt("missing pending block intent"));
                    }
                    self.blob.publish(&tx, receipt)?;
                }
            }
            if let Some(boundary) = truncate {
                tx.open_table(TRUNCATES)
                    .map_err(backend)?
                    .insert(inode, boundary)
                    .map_err(backend)?;
            }
            save_node(&tx, &node)?;
            if node.attrs.size != old_size && crate::trees::visible_file_in(&tx, &node)? {
                tx.replace_usage(self.dataset, old_size, node.attrs.size)?;
            }
            if tx.commit_checked().map_err(uncertain)? {
                committed = true;
                break;
            }
        }
        if !committed {
            return Err(Error::Conflict);
        }

        Ok(())
    }

    pub fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.write_with_generation(inode, None, offset, input, false)
    }

    /// Write bytes to `inode`, verifying `attrs.kind == FileKind::File` and `attrs.generation == generation`.
    pub fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.write_with_generation(inode, Some(generation), offset, input, false)
    }

    pub(crate) fn write_stage_block(&self, inode: u64, offset: u64, input: &[u8]) -> Result<u64> {
        self.write_cow(inode, None, offset, input, true)
            .map(|(_, stored_bytes)| stored_bytes)
    }

    fn write_with_generation(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<usize> {
        if input.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        if !stage && self.adapters.approval.is_some() {
            return self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
                self.write_cow_or_atomic(inode, generation, offset, input, false)
            });
        }
        self.write_cow_or_atomic(inode, generation, offset, input, stage)
    }

    fn write_cow_or_atomic(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<usize> {
        if self.adapters.atomic_writer.is_some() {
            return self.write_atomic(inode, generation, offset, input, stage);
        }
        self.write_cow(inode, generation, offset, input, stage)
            .map(|(written, _)| written)
    }

    fn write_cow(
        &self,
        inode: u64,
        generation: Option<u64>,
        offset: u64,
        input: &[u8],
        stage: bool,
    ) -> Result<(usize, u64)> {
        if input.len() > MAX_IO {
            return Err(Error::Invalid);
        }
        let end = offset
            .checked_add(input.len() as u64)
            .ok_or(Error::Invalid)?;
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        self.finish_truncate(inode)?;
        let node = if stage {
            self.raw_node(inode)?
        } else {
            self.node(inode)?
        };
        check_write_target(&node.attrs, generation)?;
        if input.is_empty() {
            return Ok((0, 0));
        }
        let mut stored_bytes = 0u64;
        let mut prepared = Vec::with_capacity(input.len() / BLOCK_BYTES + 2);
        let mut buffer = [0; BLOCK_BYTES];
        let mut consumed = 0;
        while consumed < input.len() {
            let position = offset + consumed as u64;
            let block = position / BLOCK_BYTES as u64;
            let within = (position % BLOCK_BYTES as u64) as usize;
            let count = (BLOCK_BYTES - within).min(input.len() - consumed);
            self.load_block(inode, block, &mut buffer)?;
            buffer[within..within + count].copy_from_slice(&input[consumed..consumed + count]);
            match self.prepare_block(inode, block, &buffer) {
                Ok(blob) => {
                    stored_bytes += blob.stored_bytes;
                    prepared.push((block, blob.receipt));
                }
                Err(e) => {
                    for (_, r) in prepared {
                        let _ = self.abort_intent(&operation_key(r.dataset_id, r.operation_id));
                    }
                    return Err(e);
                }
            }
            consumed += count;
        }
        // An ambiguous DB commit must retain intents/decisions for restart recovery.
        self.publish_blocks(
            inode,
            &prepared,
            None,
            Some(node.attrs.size.max(end)),
            None,
            None,
        )?;
        Ok((input.len(), stored_bytes))
    }
}

pub(crate) fn check_write_target(
    attrs: &FileAttributes,
    expected_generation: Option<u64>,
) -> Result<()> {
    if let Some(generation) = expected_generation
        && attrs.generation != generation
    {
        return Err(Error::Stale);
    }
    match attrs.kind {
        FileKind::File => Ok(()),
        FileKind::Directory => Err(Error::IsDirectory),
        FileKind::Symlink => Err(Error::Invalid),
    }
}
