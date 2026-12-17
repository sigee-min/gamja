use super::*;
use crate::directory::common::*;
use contracts::files::{DirEntry, EntryCondition, FileAttributes, FileKind, FileSetAttributes};
use std::{
    collections::VecDeque,
    io::{self, Read},
    sync::atomic::{AtomicBool, Ordering},
};
struct Active<'a>(&'a std::sync::atomic::AtomicUsize);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
struct Input<'a, M, B> {
    fs: &'a FileSystem<M, B>,
    a: FileAttributes,
    offset: u64,
    cancel: &'a AtomicBool,
}
impl<M: NamespacePort, B: BlobPort> Read for Input<'_, M, B> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "tree copy cancelled",
            ));
        }
        let count = out
            .len()
            .min(self.a.size.saturating_sub(self.offset) as usize);
        let n = self
            .fs
            .read_version(
                self.a.inode,
                self.a.generation,
                self.a.change,
                self.offset,
                &mut out[..count],
            )
            .map_err(io::Error::other)?;
        self.offset += n as u64;
        Ok(n)
    }
}
struct Frame {
    source: u64,
    target: u64,
    generation: u64,
    change: u64,
    after: Option<String>,
    pending: VecDeque<DirEntry>,
    eof: bool,
}
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Build privately with bounded DFS state, then replace the collection in one durable root.
    pub fn copy_tree(&self, edit: TreeEdit<'_>, cancel: &AtomicBool) -> Result<FileAttributes> {
        self.require_approval_healthy()?;
        self.lifecycle
            .stages_active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 4).then_some(n + 1)
            })
            .map_err(|_| Error::Resource)?;
        let _active = Active(&self.lifecycle.stages_active);

        let (root, source_attrs) = self.stage_copy_root(&edit)?;
        if let Err(error) = self.populate_staged_tree(root, &source_attrs, edit.recursive, cancel) {
            if let Ok(_recovery) = self.locks.recovery.read() {
                let _ = self.retire_stage(root);
            }
            return Err(error);
        }

        let result = self.commit_staged_tree(&edit, root, cancel);
        if result.is_err()
            && !matches!(
                result,
                Err(Error::Storage(::model::Error::OutcomeUnknown(_)))
            )
            && let Ok(_recovery) = self.locks.recovery.read()
        {
            let _ = self.retire_stage(root);
        }
        result
    }

    fn stage_copy_root(&self, edit: &TreeEdit<'_>) -> Result<(u64, FileAttributes)> {
        let from = edit.source.parent;
        let source = edit.source.name;
        let to = edit.target.parent;
        let target = edit.target.name;
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
            let _ns = self.locks.lock_namespace_exclusive()?;
            let tx = self.begin_write()?;
            if epoch_in(&tx)? != edit.epoch {
                return Err(Error::Conflict);
            }
            let source_id = entry(&tx, from, source)?.ok_or(Error::NotFound)?.0;
            let src = node_in(&tx, source_id)?;
            crate::object::check_condition(edit.source.condition, Some(&src))?;
            if src.attrs.kind != FileKind::Directory {
                return Err(Error::NotDirectory);
            }
            directory(&tx, to)?;
            let existing = entry(&tx, to, target)?
                .map(|(id, _)| node_in(&tx, id))
                .transpose()?;
            crate::object::check_condition(edit.target.condition, existing.as_ref())?;
            if let Some(existing) = existing {
                if existing.attrs.kind != FileKind::Directory {
                    return Err(Error::NotDirectory);
                }
                let mut ancestor = source_id;
                for _ in 0..4096 {
                    if ancestor == existing.attrs.inode {
                        return Err(Error::Invalid);
                    }
                    let n = node_in(&tx, ancestor)?;
                    if n.parent == ancestor {
                        break;
                    }
                    ancestor = n.parent;
                }
            }
            let inode = {
                let mut sys = tx.open_table(SYSTEM).map_err(backend)?;
                let id = sys
                    .get("next_inode")
                    .map_err(backend)?
                    .ok_or(Error::Invalid)?
                    .value()
                    .checked_add(1)
                    .ok_or(Error::Resource)?;
                if id > self.lifecycle.inode_limit.load(Ordering::Acquire) {
                    return Err(Error::Resource);
                }
                sys.insert("next_inode", id).map_err(backend)?;
                id
            };
            tx.open_table(TREE_STAGES)
                .map_err(backend)?
                .insert(inode, 1)
                .map_err(backend)?;
            tx.open_table(TREE_OWNERS)
                .map_err(backend)?
                .insert(inode, inode)
                .map_err(backend)?;
            let mut node = src.clone();
            node.attrs.inode = inode;
            node.attrs.generation = 1;
            node.attrs.change = 1;
            node.attrs.nlink = 2;
            node.attrs.mode &= 0o777;
            node.parent = to;
            node.base = None;
            node.base_visible = 0;
            node.data_change = 1;
            save_node(&tx, &node)?;
            crate::properties::copy_in(&tx, source_id, inode)?;
            tx.commit().map_err(uncertain)?;
            Ok((inode, src.attrs))
        })
    }

    fn populate_staged_tree(
        &self,
        root: u64,
        source_attrs: &FileAttributes,
        recursive: bool,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let mut stack = if recursive {
            vec![Frame {
                source: source_attrs.inode,
                target: root,
                generation: source_attrs.generation,
                change: source_attrs.change,
                after: None,
                pending: VecDeque::new(),
                eof: false,
            }]
        } else {
            Vec::new()
        };
        while let Some(frame) = stack.last_mut() {
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Conflict);
            }
            if frame.pending.is_empty() {
                if frame.eof {
                    stack.pop();
                    continue;
                }
                let attrs = self.getattr(frame.source)?;
                if attrs.generation != frame.generation || attrs.change != frame.change {
                    return Err(Error::Conflict);
                }
                let page = self.readdir_names(frame.source, frame.after.as_deref(), 64)?;
                if let Some(last) = page.entries.last() {
                    frame.after = Some(last.name.clone());
                }
                frame.eof = page.eof;
                frame.pending.extend(page.entries);
            }
            let Some(child) = frame.pending.pop_front() else {
                stack.pop();
                continue;
            };
            let parent = frame.target;
            let a = self.getattr(child.inode)?;
            match a.kind {
                FileKind::Symlink => return Err(Error::Invalid),
                FileKind::Directory => {
                    if stack.len() >= 64 {
                        return Err(Error::Resource);
                    }
                    let child_target = self.copy_staged_directory(root, parent, &child.name, &a)?;
                    stack.push(Frame {
                        source: a.inode,
                        target: child_target,
                        generation: a.generation,
                        change: a.change,
                        after: None,
                        pending: VecDeque::new(),
                        eof: false,
                    });
                }
                FileKind::File => {
                    self.copy_staged_file(parent, &child.name, &a, cancel)?;
                }
            }
        }
        Ok(())
    }

    fn copy_staged_directory(
        &self,
        root: u64,
        parent: u64,
        name: &str,
        attrs: &FileAttributes,
    ) -> Result<u64> {
        let child_target = self.create_node(
            parent,
            name,
            FileKind::Directory,
            &FileSetAttributes {
                mode: Some(attrs.mode & 0o777),
                uid: Some(attrs.uid),
                gid: Some(attrs.gid),
                mtime: Some(attrs.mtime),
                ..Default::default()
            },
            None,
        )?;
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        let tx = self.begin_write()?;
        tx.open_table(TREE_OWNERS)
            .map_err(backend)?
            .insert(child_target, root)
            .map_err(backend)?;
        let count = tx
            .open_table(TREE_STAGES)
            .map_err(backend)?
            .get(root)
            .map_err(backend)?
            .ok_or(Error::Stale)?
            .value();
        tx.open_table(TREE_STAGES)
            .map_err(backend)?
            .insert(root, count.checked_add(1).ok_or(Error::Resource)?)
            .map_err(backend)?;
        crate::properties::copy_in(&tx, attrs.inode, child_target)?;
        tx.commit().map_err(uncertain)?;
        Ok(child_target)
    }

    fn copy_staged_file(
        &self,
        parent: u64,
        name: &str,
        attrs: &FileAttributes,
        cancel: &AtomicBool,
    ) -> Result<()> {
        let (_, metadata) =
            self.metadata_for_version(attrs.inode, attrs.generation, attrs.change)?;
        let props = self.file_properties(attrs.inode)?;
        let mut input = Input {
            fs: self,
            a: attrs.clone(),
            offset: 0,
            cancel,
        };
        let (created, _) = self.replace_object_properties(
            parent,
            name,
            &mut input,
            EntryCondition::Missing,
            &metadata,
            &props,
        )?;
        let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
        let tx = self.begin_write()?;
        let mut n = node_in(&tx, created.inode)?;
        n.attrs.mode = attrs.mode & 0o777;
        n.attrs.uid = attrs.uid;
        n.attrs.gid = attrs.gid;
        n.attrs.mtime = attrs.mtime;
        save_node(&tx, &n)?;
        tx.commit().map_err(uncertain)?;
        Ok(())
    }

    fn commit_staged_tree(
        &self,
        edit: &TreeEdit<'_>,
        root: u64,
        cancel: &AtomicBool,
    ) -> Result<FileAttributes> {
        let from = edit.source.parent;
        let source = edit.source.name;
        let to = edit.target.parent;
        let target = edit.target.name;
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _recovery = self.locks.recovery.read().map_err(|_| Error::Resource)?;
            let _ns = self.locks.lock_namespace_exclusive()?;
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Conflict);
            }
            let (published_bytes, retired_bytes) = if self.adapters.track_dataset_bytes {
                let view = self.database.begin_read().map_err(backend)?;
                (
                    staged_tree_bytes_at(&view, root)?,
                    self.replacement_tree_bytes_at(&view, to, target)?,
                )
            } else {
                (0, 0)
            };
            let tx = self.begin_write()?;
            if epoch_in(&tx)? != edit.epoch || cancel.load(Ordering::Acquire) {
                return Err(Error::Conflict);
            }
            let src = entry(&tx, from, source)?
                .map(|(i, _)| node_in(&tx, i))
                .transpose()?;
            crate::object::check_condition(edit.source.condition, src.as_ref())?;
            let mut parent = directory(&tx, to)?;
            let existing = entry(&tx, to, target)?
                .map(|(id, cookie)| node_in(&tx, id).map(|node| (id, cookie, node)))
                .transpose()?;
            crate::object::check_condition(
                edit.target.condition,
                existing.as_ref().map(|(_, _, node)| node),
            )?;
            if let Some((id, cookie, mut old)) = existing {
                if old.attrs.kind != FileKind::Directory {
                    return Err(Error::NotDirectory);
                }
                old.attrs.nlink = 0;
                save_node(&tx, &old)?;
                erase_entry(&tx, to, target, cookie)?;
                retire_in(&tx, id)?;
                parent.attrs.nlink = parent.attrs.nlink.checked_sub(1).ok_or(Error::Resource)?;
            }
            let mut node = node_in(&tx, root)?;
            node.parent = to;
            let stage = tx
                .open_table(TREE_STAGES)
                .map_err(backend)?
                .remove(root)
                .map_err(backend)?
                .map(|v| v.value());
            if stage.is_none_or(|state| state & ABORTED != 0) {
                return Err(Error::Stale);
            }
            clear_tree_owners_in(&tx, root)?;
            save_node(&tx, &node)?;
            add_entry(&tx, to, target, root)?;
            parent.attrs.nlink = parent.attrs.nlink.checked_add(1).ok_or(Error::Resource)?;
            parent.touch(true)?;
            save_node(&tx, &parent)?;
            self.stage_dataset_bytes_delta(
                &tx,
                contracts::ops::signed_usage_delta(published_bytes, retired_bytes),
            )?;
            tx.commit().map_err(uncertain)?;
            Ok(node.attrs)
        })
    }
}
