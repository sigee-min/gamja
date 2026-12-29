use crate::{
    FileSystem,
    format::*,
    lifecycle::{BLOCK_DELETE_BATCH, collect_inode_block_keys},
    model::*,
};
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{BlobPort, NamespacePort};

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()> {
        if attributes.symlink_target.is_some()
            || attributes.atime.is_some_and(|t| t.nanos >= 1_000_000_000)
            || attributes.mtime.is_some_and(|t| t.nanos >= 1_000_000_000)
        {
            return Err(Error::Invalid);
        }
        self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
            let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
            let _inode = self.locks.inodes[inode as usize % 64]
                .write()
                .map_err(|_| Error::Resource)?;
            self.finish_truncate(inode)?;
            let node = self.node(inode)?;
            if attributes.size.is_some() && node.attrs.kind != FileKind::File {
                return Err(Error::Invalid);
            }
            let mut prepared = Vec::new();
            let mut tail = None;
            let mut truncate = None;
            if let Some(size) = attributes.size
                && size < node.attrs.size
            {
                truncate = Some(size.div_ceil(BLOCK_BYTES as u64));
                if size % BLOCK_BYTES as u64 != 0 {
                    let block = size / BLOCK_BYTES as u64;
                    let mut buffer = [0; BLOCK_BYTES];
                    self.load_block(inode, block, &mut buffer)?;
                    buffer[(size % BLOCK_BYTES as u64) as usize..].fill(0);
                    if let Some(writer) = &self.adapters.atomic_writer {
                        tail = Some(super::write::TailBlock {
                            number: block,
                            hash: ::model::ChunkId::from_bytes(&buffer),
                            plan: writer.encode(self.dataset, &[&buffer])?,
                        });
                    } else {
                        prepared.push((block, self.prepare_block(inode, block, &buffer)?.receipt));
                    }
                }
            }
            self.publish_blocks(
                inode,
                &prepared,
                tail,
                attributes.size,
                Some(attributes),
                truncate,
            )?;
            self.finish_truncate(inode)
        })
    }

    pub(crate) fn finish_truncate(&self, inode: u64) -> Result<()> {
        // Callers hold recovery-read + inode stripe, or reconcile's exclusive recovery lock.
        {
            let tx = self.database.begin_read().map_err(backend)?;
            if tx
                .open_table(TRUNCATES)
                .map_err(backend)?
                .get(inode)
                .map_err(backend)?
                .is_none()
            {
                return Ok(());
            }
        }
        loop {
            let tx = self.begin_write()?;
            let boundary = {
                let table = tx.open_table(TRUNCATES).map_err(backend)?;
                table.get(inode).map_err(backend)?.map(|v| v.value())
            };
            let Some(boundary) = boundary else {
                return Ok(());
            };
            let keys = collect_inode_block_keys(&tx, inode, boundary, BLOCK_DELETE_BATCH)?;
            if keys.is_empty() {
                tx.open_table(TRUNCATES)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?;
            } else {
                let mut table = tx.open_table(BLOCKS).map_err(backend)?;
                for key in &keys {
                    table.remove(key.as_slice()).map_err(backend)?;
                }
            }
            tx.commit().map_err(uncertain)?;
            if keys.is_empty() {
                return Ok(());
            }
        }
    }

    pub(crate) fn recover_truncates(&self) -> Result<()> {
        loop {
            let inode = {
                let tx = self.database.begin_read().map_err(backend)?;
                let table = tx.open_table(TRUNCATES).map_err(backend)?;
                table
                    .iter()
                    .map_err(backend)?
                    .next()
                    .transpose()
                    .map_err(backend)?
                    .map(|(k, _)| k.value())
            };
            let Some(inode) = inode else {
                break;
            };
            self.finish_truncate(inode)?;
        }
        Ok(())
    }
}
