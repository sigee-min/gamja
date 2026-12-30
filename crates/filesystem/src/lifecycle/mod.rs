use crate::{FileSystem, format::*, model::*};
use contracts::files::FileKind;
use contracts::{BlobPort, NamespacePort};
use std::sync::atomic::Ordering;

pub(crate) const BLOCK_DELETE_BATCH: usize = 128;

/// Collect up to `limit` block keys belonging to `inode` starting at `start_block` for bounded
/// prefix deletion inside a write transaction.
pub(crate) fn collect_inode_block_keys(
    tx: &volume::kv::WriteTransaction<'_>,
    inode: u64,
    start_block: u64,
    limit: usize,
) -> Result<Vec<Vec<u8>>> {
    let table = tx.open_table(BLOCKS).map_err(backend)?;
    let prefix = inode.to_be_bytes();
    let start = block_key(inode, start_block);
    let mut keys = Vec::new();
    for row in table
        .range(start.as_slice()..)
        .map_err(backend)?
        .take(limit)
    {
        let (k, _) = row.map_err(backend)?;
        if !k.value().starts_with(&prefix) {
            break;
        }
        keys.push(k.value().to_vec());
    }
    Ok(keys)
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn has_active_references(&self) -> Result<bool> {
        let mut any_open = false;
        for shard in &self.locks.opened {
            if !shard.lock().map_err(|_| Error::Resource)?.is_empty() {
                any_open = true;
                break;
            }
        }
        Ok(any_open || self.lifecycle.stages_active.load(Ordering::Acquire) > 0)
    }

    pub fn set_inode_limit(&self, limit: u64) -> Result<()> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(SYSTEM).map_err(backend)?;
        if table
            .get("next_inode")
            .map_err(backend)?
            .ok_or(Error::Invalid)?
            .value()
            > limit
        {
            return Err(Error::Resource);
        }
        self.lifecycle
            .inode_limit
            .fetch_min(limit, Ordering::AcqRel);
        Ok(())
    }

    /// Reclaim physically unreachable inodes after unlink, replacement or restart.
    pub fn reap_orphans(&self, after: Option<u64>, limit: usize) -> Result<Option<u64>> {
        if limit == 0 || limit > 128 {
            return Err(Error::Invalid);
        }
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            self.reap_trees(limit.min(32))?;
            let batch = {
                let tx = self.database.begin_read().map_err(backend)?;
                let table = tx.open_table(NODES).map_err(backend)?;
                let lower = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                let mut rows = Vec::with_capacity(limit);
                for row in table
                    .range((lower, std::ops::Bound::Unbounded))
                    .map_err(backend)?
                    .take(limit)
                {
                    let (k, v) = row.map_err(backend)?;
                    let node = decode_node(v.value())?;
                    rows.push((k.value(), node.attrs.nlink));
                }
                rows
            };
            let next = batch.last().map(|(id, _)| *id);
            for (id, links) in batch {
                if id != 1 && links == 0 {
                    let _inode = self.locks.inodes[id as usize % 64]
                        .write()
                        .map_err(|_| Error::Resource)?;
                    self.reclaim_unlinked(id)?;
                }
            }
            Ok(next)
        })
    }

    fn reserve_open_slot(&self) -> Result<()> {
        let mut current = self.locks.opened_count.load(Ordering::Acquire);
        loop {
            if current >= crate::store::MAX_OPEN_INODES {
                return Err(Error::Resource);
            }
            match self.locks.opened_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn open_inode(&self, inode: u64) -> Result<()> {
        self.require_approval_healthy()?;
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        self.node(inode)?;
        let mut opened = self
            .opened_shard(inode)
            .lock()
            .map_err(|_| Error::Resource)?;
        if let Some(count) = opened.get_mut(&inode) {
            *count = count.checked_add(1).ok_or(Error::Resource)?;
        } else {
            self.reserve_open_slot()?;
            opened.insert(inode, 1);
        }
        Ok(())
    }

    /// Drop the last reader pin independently of physical reclamation.
    pub(crate) fn close_inode(&self, inode: u64) -> Result<()> {
        let _inode = self.locks.inodes[inode as usize % 64]
            .write()
            .map_err(|_| Error::Resource)?;
        let mut opened = self
            .opened_shard(inode)
            .lock()
            .map_err(|_| Error::Resource)?;
        let count = opened.get_mut(&inode).ok_or(Error::Stale)?;
        *count -= 1;
        if *count == 0 {
            opened.remove(&inode);
            self.locks.opened_count.fetch_sub(1, Ordering::Release);
        }
        Ok(())
    }

    pub(crate) fn reclaim_unlinked(&self, inode: u64) -> Result<()> {
        self.reclaim_unlinked_inner(inode, false)
    }

    pub(crate) fn reclaim_unlinked_inner(&self, inode: u64, force: bool) -> Result<()> {
        if !force && !self.lifecycle.reclaim_allowed.load(Ordering::Acquire) {
            return Ok(());
        }
        if self
            .opened_shard(inode)
            .lock()
            .map_err(|_| Error::Resource)?
            .contains_key(&inode)
        {
            return Ok(());
        }
        if self.is_stage(inode)? {
            return Ok(());
        }
        let node = match self.raw_node(inode) {
            Ok(node) => node,
            Err(Error::Stale) => return Ok(()),
            Err(e) => return Err(e),
        };
        if node.attrs.kind == FileKind::Directory {
            let tx = self.database.begin_read().map_err(backend)?;
            if tx
                .open_table(RETIRED_TREES)
                .map_err(backend)?
                .get(inode)
                .map_err(backend)?
                .is_some()
            {
                return Ok(());
            }
        }
        if node.attrs.nlink != 0 {
            return Ok(());
        }
        loop {
            let tx = self.begin_write()?;
            let block_rows = collect_inode_block_keys(&tx, inode, 0, BLOCK_DELETE_BATCH)?;
            if block_rows.is_empty() {
                let owner = tx
                    .open_table(TREE_OWNERS)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?
                    .map(|v| v.value());
                if let Some(owner) = owner {
                    let count = tx
                        .open_table(TREE_STAGES)
                        .map_err(backend)?
                        .get(owner)
                        .map_err(backend)?
                        .map(|v| v.value());
                    if let Some(count) = count
                        && count & crate::trees::ABORTED != 0
                    {
                        let remaining = (count & !crate::trees::ABORTED)
                            .checked_sub(1)
                            .ok_or(Error::Resource)?;
                        if remaining == 0 {
                            tx.open_table(TREE_STAGES)
                                .map_err(backend)?
                                .remove(owner)
                                .map_err(backend)?;
                        } else {
                            tx.open_table(TREE_STAGES)
                                .map_err(backend)?
                                .insert(owner, remaining | crate::trees::ABORTED)
                                .map_err(backend)?;
                        }
                    }
                }
                tx.open_table(PROPERTIES)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?;
                tx.open_table(OBJECT_META)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?;
                tx.open_table(NODES)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?;
                tx.open_table(TRUNCATES)
                    .map_err(backend)?
                    .remove(inode)
                    .map_err(backend)?;
                tx.commit().map_err(uncertain)?;
                break;
            }
            {
                let mut blocks = tx.open_table(BLOCKS).map_err(backend)?;
                for key in &block_rows {
                    blocks.remove(key.as_slice()).map_err(backend)?;
                }
            }
            tx.commit().map_err(uncertain)?;
        }
        Ok(())
    }
}
