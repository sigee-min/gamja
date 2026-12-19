//! Private collection staging, atomic namespace replacement and bounded retirement.
mod copy;
mod retire;
mod usage;
pub use usage::LinkBytePrecondition;
pub(crate) use usage::{
    retired_directory_in, staged_tree_bytes_at, visible_file_at, visible_file_in,
};
pub(crate) const ABORTED: u64 = 1 << 63;
const OWNER_CLEANUP_BATCH: usize = 64;
use crate::{FileSystem, format::*, model::*};
use contracts::{BlobPort, NamespacePort};
use volume::kv::{ReadTransaction, WriteTransaction};

#[derive(Clone, Copy)]
pub(super) enum TreeTx<'a, 'db> {
    Read(&'a ReadTransaction),
    Write(&'a WriteTransaction<'db>),
}

macro_rules! on_tx {
    ($tx:expr, $t:ident => $body:expr) => {
        match $tx {
            crate::trees::TreeTx::Read($t) => $body,
            crate::trees::TreeTx::Write($t) => $body,
        }
    };
}
pub(super) use on_tx;

pub(crate) fn clear_tree_owners_in(tx: &WriteTransaction, root: u64) -> Result<()> {
    let mut owners = tx.open_table(TREE_OWNERS).map_err(backend)?;
    let mut after = None;
    let mut matches = Vec::with_capacity(OWNER_CLEANUP_BATCH);
    loop {
        matches.clear();
        let mut scanned = 0usize;
        let mut last = None;
        let start = after.map_or(std::ops::Bound::Included(root), std::ops::Bound::Excluded);
        for row in owners
            .range((start, std::ops::Bound::Unbounded))
            .map_err(backend)?
            .take(OWNER_CLEANUP_BATCH)
        {
            let (key, value) = row.map_err(backend)?;
            let inode = key.value();
            scanned += 1;
            last = Some(inode);
            if value.value() == root {
                matches.push(inode);
            }
        }
        for inode in &matches {
            owners.remove(*inode).map_err(backend)?;
        }
        if scanned < OWNER_CLEANUP_BATCH {
            break;
        }
        after = last;
    }
    Ok(())
}
pub(super) fn is_private(tx: TreeTx<'_, '_>, node: &Node) -> Result<bool> {
    on_tx!(tx, tx => {
        let owners = tx.open_table(TREE_OWNERS).map_err(backend)?;
        let owner = owners
            .get(node.attrs.inode)
            .map_err(backend)?
            .map(|v| v.value())
            .or(owners
                .get(node.parent)
                .map_err(backend)?
                .map(|v| v.value()));
        match owner {
            Some(owner) => Ok(tx
                .open_table(TREE_STAGES)
                .map_err(backend)?
                .get(owner)
                .map_err(backend)?
                .is_some()),
            None => Ok(false),
        }
    })
}
fn live_epoch(tx: TreeTx<'_, '_>) -> Result<u64> {
    on_tx!(tx, tx => Ok(tx
        .open_table(SYSTEM)
        .map_err(backend)?
        .get("live_epoch")
        .map_err(backend)?
        .map_or(0, |v| v.value())))
}
pub(crate) fn private_in(tx: &WriteTransaction, node: &Node) -> Result<bool> {
    is_private(TreeTx::Write(tx), node)
}
pub(crate) fn private_at(tx: &ReadTransaction, node: &Node) -> Result<bool> {
    is_private(TreeTx::Read(tx), node)
}
pub(crate) fn epoch_in(tx: &WriteTransaction) -> Result<u64> {
    live_epoch(TreeTx::Write(tx))
}
pub(crate) fn epoch_at(tx: &ReadTransaction) -> Result<u64> {
    live_epoch(TreeTx::Read(tx))
}
pub(crate) fn retire_in(tx: &WriteTransaction, inode: u64) -> Result<()> {
    tx.open_table(RETIRED_TREES)
        .map_err(backend)?
        .insert(inode, 1)
        .map_err(backend)?;
    Ok(())
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn live_epoch(&self) -> Result<u64> {
        let (tx, pending) = if let Some(approval) = &self.adapters.approval {
            approval.require_healthy()?;
            let (snapshot, pending) = approval.pending_dataset_count()?;
            (
                self.database.begin_read_at(snapshot).map_err(backend)?,
                pending,
            )
        } else {
            (self.database.begin_read().map_err(backend)?, 0)
        };
        let base = epoch_at(&tx)?;
        base.checked_add(pending).ok_or(Error::Resource)
    }
    pub(crate) fn recover_trees(&self) -> Result<()> {
        let mut after = None;
        loop {
            let rows = {
                let tx = self.database.begin_read().map_err(backend)?;
                let t = tx.open_table(TREE_STAGES).map_err(backend)?;
                let bound = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                t.range((bound, std::ops::Bound::Unbounded))
                    .map_err(backend)?
                    .take(32)
                    .map(|r| r.map(|(k, v)| (k.value(), v.value())).map_err(backend))
                    .collect::<Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                break;
            }
            after = rows.last().map(|r| r.0);
            for (id, state) in rows {
                if state & ABORTED == 0 {
                    self.retire_stage(id)?;
                }
            }
        }
        Ok(())
    }
    pub(crate) fn hidden_tree_node(&self, tx: &ReadTransaction, node: &Node) -> Result<bool> {
        private_at(tx, node)
    }
}
