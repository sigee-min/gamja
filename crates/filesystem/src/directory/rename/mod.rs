use crate::{FileSystem, format::*, model::*};
use contracts::files::{EntryCondition, FileKind};
use contracts::{BlobPort, NamespacePort};

use super::common::*;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn rename(
        &self,
        source_parent: u64,
        source: &str,
        target_parent: u64,
        target: &str,
    ) -> Result<()> {
        self.rename_condition(
            source_parent,
            source,
            target_parent,
            target,
            EntryCondition::Any,
            EntryCondition::Any,
        )
    }
    pub fn rename_condition(
        &self,
        source_parent: u64,
        source: &str,
        target_parent: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> Result<()> {
        self.rename_impl(
            (source_parent, source, source_condition),
            (target_parent, target, target_condition),
            (false, None),
        )
    }
    pub fn rename_tree_condition(&self, edit: TreeEdit<'_>) -> Result<()> {
        self.rename_impl(
            (edit.source.parent, edit.source.name, edit.source.condition),
            (edit.target.parent, edit.target.name, edit.target.condition),
            (true, Some(edit.epoch)),
        )
    }
    fn rename_impl(
        &self,
        source_entry: (u64, &str, EntryCondition),
        target_entry: (u64, &str, EntryCondition),
        options: (bool, Option<u64>),
    ) -> Result<()> {
        let (source_parent, source, source_condition) = source_entry;
        let (target_parent, target, target_condition) = target_entry;
        let (trees, epoch) = options;
        let spec = RenameSpec {
            source_parent,
            source,
            source_condition,
            target_parent,
            target,
            target_condition,
            trees,
        };
        name_key(spec.source_parent, spec.source)?;
        name_key(spec.target_parent, spec.target)?;
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _namespace = self.locks.lock_namespace_exclusive()?;
            let retired_bytes = if spec.trees && self.adapters.track_dataset_bytes {
                let view = self.database.begin_read().map_err(backend)?;
                self.replacement_tree_bytes_at(&view, spec.target_parent, spec.target)?
            } else {
                0
            };
            let mut replaced = None;
            let mut committed = false;
            for _ in 0..16 {
                let tx = self.begin_write()?;
                if epoch.is_some_and(|e| crate::trees::epoch_in(&tx).ok() != Some(e)) {
                    return Err(Error::Conflict);
                }
                let Some((rep_inode, freed_bytes)) = apply_rename_tx(&tx, &spec, retired_bytes)?
                else {
                    return Ok(());
                };
                if freed_bytes > 0 {
                    self.stage_dataset_bytes_delta(
                        &tx,
                        contracts::ops::signed_usage_delta(0, freed_bytes),
                    )?;
                }
                if tx.commit_checked().map_err(uncertain)? {
                    replaced = rep_inode;
                    committed = true;
                    break;
                }
            }
            if !committed {
                return Err(Error::Conflict);
            }
            drop(_namespace);
            if let Some(other) = replaced {
                let _inode = self.locks.inodes[other as usize % 64]
                    .write()
                    .map_err(|_| Error::Resource)?;
                self.reclaim_unlinked(other)?;
            }
            Ok(())
        })
    }
}

struct RenameSpec<'a> {
    source_parent: u64,
    source: &'a str,
    source_condition: EntryCondition,
    target_parent: u64,
    target: &'a str,
    target_condition: EntryCondition,
    trees: bool,
}

enum ReplaceTargetOutcome {
    SameInode,
    NoTarget,
    Replaced(u64, u64),
}

/// Applies the rename mutation inside `tx`.
/// Returns `Ok(None)` for no-op renames (same entry or same inode) that need no commit,
/// or `Ok(Some((replaced_inode, freed_bytes)))` when `tx` must be committed.
fn apply_rename_tx(
    tx: &volume::kv::WriteTransaction<'_>,
    spec: &RenameSpec<'_>,
    retired_bytes: u64,
) -> Result<Option<(Option<u64>, u64)>> {
    let mut from = directory(tx, spec.source_parent)?;
    let mut to = if spec.source_parent == spec.target_parent {
        from.clone()
    } else {
        directory(tx, spec.target_parent)?
    };
    let (inode, cookie) = entry(tx, spec.source_parent, spec.source)?.ok_or(Error::NotFound)?;
    let mut node = node_in(tx, inode)?;
    crate::object::check_condition(spec.source_condition, Some(&node))?;
    if !matches!(spec.target_condition, EntryCondition::Any) {
        let target_node = entry(tx, spec.target_parent, spec.target)?
            .map(|(i, _)| node_in(tx, i))
            .transpose()?;
        crate::object::check_condition(spec.target_condition, target_node.as_ref())?;
    }
    if spec.source_parent == spec.target_parent && spec.source == spec.target {
        return Ok(None);
    }
    if node.attrs.kind == FileKind::Directory {
        ensure_not_descendant_dir(tx, spec.target_parent, inode)?;
    }
    let (replaced, freed_bytes) =
        match replace_existing_target(tx, spec, &node, &mut to, retired_bytes)? {
            ReplaceTargetOutcome::SameInode => return Ok(None),
            ReplaceTargetOutcome::NoTarget => (None, 0),
            ReplaceTargetOutcome::Replaced(other, freed) => (Some(other), freed),
        };
    move_entry_and_save_dirs(tx, spec, cookie, &mut node, &mut from, &mut to)?;
    Ok(Some((replaced, freed_bytes)))
}

fn ensure_not_descendant_dir(
    tx: &volume::kv::WriteTransaction<'_>,
    target_parent: u64,
    inode: u64,
) -> Result<()> {
    let mut cursor = target_parent;
    for depth in 0..4096 {
        if cursor == inode {
            return Err(Error::Invalid);
        }
        if cursor == 1 {
            break;
        }
        cursor = node_in(tx, cursor)?.parent;
        if depth == 4095 {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

fn ensure_source_not_under_target(
    tx: &volume::kv::WriteTransaction<'_>,
    source_parent: u64,
    other: u64,
) -> Result<()> {
    let mut cursor = source_parent;
    for _ in 0..4096 {
        if cursor == other {
            return Err(Error::Invalid);
        }
        let n = node_in(tx, cursor)?;
        if n.parent == cursor {
            break;
        }
        cursor = n.parent;
    }
    Ok(())
}

fn replace_existing_target(
    tx: &volume::kv::WriteTransaction<'_>,
    spec: &RenameSpec<'_>,
    node: &Node,
    to: &mut Node,
    retired_bytes: u64,
) -> Result<ReplaceTargetOutcome> {
    let Some((other, other_cookie)) = entry(tx, spec.target_parent, spec.target)? else {
        return Ok(ReplaceTargetOutcome::NoTarget);
    };
    if other == node.attrs.inode {
        return Ok(ReplaceTargetOutcome::SameInode);
    }
    let mut other_node = node_in(tx, other)?;
    let was_visible = crate::trees::visible_file_in(tx, &other_node)?;
    if (other_node.attrs.kind == FileKind::Directory) != (node.attrs.kind == FileKind::Directory) {
        return Err(if other_node.attrs.kind == FileKind::Directory {
            Error::IsDirectory
        } else {
            Error::NotDirectory
        });
    }
    if other_node.attrs.kind == FileKind::Directory {
        if !is_empty(tx, other)? && !spec.trees {
            return Err(Error::NotEmpty);
        }
        if spec.trees {
            ensure_source_not_under_target(tx, spec.source_parent, other)?;
            crate::trees::retire_in(tx, other)?;
        }
        other_node.attrs.nlink = 0;
        to.attrs.nlink = to
            .attrs
            .nlink
            .checked_sub(1)
            .ok_or_else(|| corrupt("link count underflow"))?;
    } else {
        other_node.attrs.nlink = other_node
            .attrs
            .nlink
            .checked_sub(1)
            .ok_or_else(|| corrupt("link count underflow"))?;
    }
    erase_entry(tx, spec.target_parent, spec.target, other_cookie)?;
    let freed_bytes = if was_visible && !crate::trees::visible_file_in(tx, &other_node)? {
        other_node.attrs.size
    } else {
        retired_bytes
    };
    other_node.touch(false)?;
    save_node(tx, &other_node)?;
    Ok(ReplaceTargetOutcome::Replaced(other, freed_bytes))
}

fn move_entry_and_save_dirs(
    tx: &volume::kv::WriteTransaction<'_>,
    spec: &RenameSpec<'_>,
    cookie: u64,
    node: &mut Node,
    from: &mut Node,
    to: &mut Node,
) -> Result<()> {
    erase_entry(tx, spec.source_parent, spec.source, cookie)?;
    add_entry(tx, spec.target_parent, spec.target, node.attrs.inode)?;
    if spec.source_parent != spec.target_parent && node.attrs.kind == FileKind::Directory {
        from.attrs.nlink = from
            .attrs
            .nlink
            .checked_sub(1)
            .ok_or_else(|| corrupt("link count underflow"))?;
        to.attrs.nlink = to.attrs.nlink.checked_add(1).ok_or(Error::Resource)?;
    }
    node.parent = spec.target_parent;
    node.touch(false)?;
    save_node(tx, node)?;
    if spec.source_parent == spec.target_parent {
        from.attrs.nlink = to.attrs.nlink;
        from.touch(true)?;
        save_node(tx, from)?;
    } else {
        from.touch(true)?;
        to.touch(true)?;
        save_node(tx, from)?;
        save_node(tx, to)?;
    }
    Ok(())
}
