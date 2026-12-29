use crate::{FileSystem, format::*, model::*};
use contracts::files::{EntryCondition, FileKind};
use contracts::storage::Transaction as _;
use contracts::{BlobPort, NamespacePort};

use super::common::*;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn remove(&self, parent: u64, name: &str) -> Result<()> {
        self.remove_condition(parent, name, None)
    }
    pub fn remove_object(&self, parent: u64, name: &str, condition: EntryCondition) -> Result<()> {
        self.remove_condition(parent, name, Some(condition))
    }
    fn remove_condition(
        &self,
        parent: u64,
        name: &str,
        condition: Option<EntryCondition>,
    ) -> Result<()> {
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let mut attempt = 0usize;
            loop {
                let inode = match self.lookup(parent, name) {
                    Ok(inode) => inode,
                    Err(Error::NotFound) if condition.is_some() => {
                        return match condition {
                            Some(EntryCondition::Version { .. }) => Err(Error::Conflict),
                            _ => Ok(()),
                        };
                    }
                    Err(error) => return Err(error),
                };
                let _lock = self
                    .locks
                    .lock_directory_and_inode_exclusive(parent, inode)?;
                let tx = self.begin_write()?;
                let mut parent_node = directory(&tx, parent)?;
                let Some((current, cookie)) = entry(&tx, parent, name)? else {
                    return match condition {
                        Some(EntryCondition::Version { .. }) => Err(Error::Conflict),
                        Some(_) => Ok(()),
                        None => Err(Error::NotFound),
                    };
                };
                if current != inode {
                    attempt += 1;
                    if attempt >= 16 {
                        return Err(Error::Stale);
                    }
                    continue;
                }
                let mut node = node_in(&tx, inode)?;
                if let Some(condition) = condition {
                    crate::object::check_condition(condition, Some(&node))?;
                }
                let was_visible = crate::trees::visible_file_in(&tx, &node)?;
                if node.attrs.kind == FileKind::Directory {
                    if !is_empty(&tx, inode)? {
                        return Err(Error::NotEmpty);
                    }
                    node.attrs.nlink = 0;
                    parent_node.attrs.nlink = parent_node
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("directory link count underflow"))?;
                } else {
                    node.attrs.nlink = node
                        .attrs
                        .nlink
                        .checked_sub(1)
                        .ok_or_else(|| corrupt("inode link count underflow"))?;
                }
                erase_entry(&tx, parent, name, cookie)?;
                node.touch(false)?;
                parent_node.touch(true)?;
                save_node(&tx, &node)?;
                save_node(&tx, &parent_node)?;
                if was_visible && !crate::trees::visible_file_in(&tx, &node)? && node.attrs.size > 0
                {
                    tx.replace_usage(self.dataset, node.attrs.size, 0)?;
                }
                if !tx.commit_checked().map_err(uncertain)? {
                    attempt += 1;
                    if attempt >= 16 {
                        return Err(Error::Conflict);
                    }
                    continue;
                }
                return Ok(());
            }
        })
    }
    pub fn link(&self, inode: u64, parent: u64, name: &str) -> Result<()> {
        self.link_inner(inode, parent, name, None)
    }
    pub fn link_with_precondition(
        &self,
        inode: u64,
        parent: u64,
        name: &str,
        precondition: crate::LinkBytePrecondition,
    ) -> Result<()> {
        self.link_inner(inode, parent, name, Some(precondition))
    }
    fn link_inner(
        &self,
        inode: u64,
        parent: u64,
        name: &str,
        precondition: Option<crate::LinkBytePrecondition>,
    ) -> Result<()> {
        self.with_cow_barrier(crate::CowBarrierScope::Inode(inode), || {
            let _lock = self
                .locks
                .lock_directory_and_inode_exclusive(parent, inode)?;
            let tx = self.begin_write()?;
            let mut parent_node = directory(&tx, parent)?;
            let mut node = node_in(&tx, inode)?;
            if node.attrs.kind == FileKind::Directory {
                return Err(Error::Permission);
            }
            if node.attrs.nlink == 0 {
                return Err(Error::Stale);
            }
            if entry(&tx, parent, name)?.is_some() {
                return Err(Error::Exists);
            }
            let prev_generation = node.attrs.generation;
            let prev_change = node.attrs.change;
            let was_visible = crate::trees::visible_file_in(&tx, &node)?;
            add_entry(&tx, parent, name, inode)?;
            node.attrs.nlink = node.attrs.nlink.checked_add(1).ok_or(Error::Resource)?;
            node.touch(false)?;
            parent_node.touch(true)?;
            save_node(&tx, &node)?;
            save_node(&tx, &parent_node)?;
            let add_bytes = if !was_visible && crate::trees::visible_file_in(&tx, &node)? {
                node.attrs.size
            } else {
                0
            };
            if let Some(expected) = precondition
                && (prev_generation != expected.generation
                    || prev_change != expected.change
                    || add_bytes != expected.add_bytes)
            {
                return Err(Error::Conflict);
            }
            if add_bytes > 0 {
                tx.replace_usage(self.dataset, 0, add_bytes)?;
            }
            tx.commit().map_err(uncertain)
        })
    }
}
