//! [`FilesPropertyPort`] and [`FilesTreePort`] implementations for [`MemFiles`].

use super::{MemFiles, State};
use contracts::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FilesError, FilesPropertyPort, FilesResult,
        FilesTreePort, PropertyChange, TreeEditKind, TreeEditRequest,
    },
};
use std::sync::atomic::{AtomicBool, Ordering};

impl FilesPropertyPort for MemFiles {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        Ok(self
            .lock()
            .inodes
            .get(&inode)
            .ok_or(FilesError::NotFound)?
            .properties
            .clone())
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        let mut state = self.lock();
        let inode = if name == "." {
            state.ensure_dir(parent)?;
            parent
        } else {
            State::validate_name(name)?;
            state.check_condition(parent, name, condition)?;
            state.lookup_direct(parent, name)?
        };
        let entry = state.inodes.get_mut(&inode).ok_or(FilesError::NotFound)?;
        for change in changes {
            entry.properties.retain(|prop| {
                (prop.namespace.as_str(), prop.name.as_str())
                    != (
                        change.property.namespace.as_str(),
                        change.property.name.as_str(),
                    )
            });
            if change.set {
                entry.properties.push(change.property.clone());
            }
        }
        entry.attrs.change = entry.attrs.change.saturating_add(1);
        Ok(entry.attrs.clone())
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        let state = self.lock();
        let entry = state.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.generation != generation || entry.attrs.change != change {
            return Err(FilesError::conflict("file version changed"));
        }
        let hash =
            (entry.attrs.kind == FileKind::File).then(|| *blake3::hash(&entry.data).as_bytes());
        Ok((hash, entry.application_metadata.clone()))
    }
}

impl FilesTreePort for MemFiles {
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(self.lock().tree_epoch)
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        if cancel.load(Ordering::Relaxed) {
            return Err(FilesError::conflict("tree edit cancelled"));
        }
        let mut state = self.lock();
        if request.epoch != state.tree_epoch {
            return Err(FilesError::conflict("tree epoch changed"));
        }
        State::validate_name(&request.source.name)?;
        State::validate_name(&request.target.name)?;
        state.ensure_dir(request.source.parent)?;
        state.ensure_dir(request.target.parent)?;
        state.check_condition(
            request.source.parent,
            &request.source.name,
            request.source.condition,
        )?;
        state.check_condition(
            request.target.parent,
            &request.target.name,
            request.target.condition,
        )?;
        let src_inode = state.lookup_direct(request.source.parent, &request.source.name)?;

        match request.kind {
            TreeEditKind::CopyTree => {
                let dst_inode = state.copy_subtree(
                    src_inode,
                    request.target.parent,
                    &request.target.name,
                    request.recursive,
                )?;
                Ok(state
                    .inodes
                    .get(&dst_inode)
                    .ok_or(FilesError::NotFound)?
                    .attrs
                    .clone())
            }
            TreeEditKind::CopyDirectoryProperties => {
                let props = state
                    .inodes
                    .get(&src_inode)
                    .ok_or(FilesError::NotFound)?
                    .properties
                    .clone();
                let dst_inode = state.lookup_direct(request.target.parent, &request.target.name)?;
                let dst = state
                    .inodes
                    .get_mut(&dst_inode)
                    .ok_or(FilesError::NotFound)?;
                dst.properties = props;
                dst.attrs.change = dst.attrs.change.saturating_add(1);
                let attrs = dst.attrs.clone();
                state.tree_epoch = state.tree_epoch.saturating_add(1);
                Ok(attrs)
            }
            TreeEditKind::MoveTree => {
                if state
                    .entries
                    .contains_key(&(request.target.parent, request.target.name.clone()))
                {
                    state.unlink_entry(request.target.parent, &request.target.name)?;
                }
                state
                    .entries
                    .remove(&(request.source.parent, request.source.name.clone()));
                state.entries.insert(
                    (request.target.parent, request.target.name.clone()),
                    src_inode,
                );
                if let Some(entry) = state.inodes.get_mut(&src_inode) {
                    entry.parent = request.target.parent;
                    entry.attrs.change = entry.attrs.change.saturating_add(1);
                }
                state.bump_parent_change(request.source.parent);
                if request.target.parent != request.source.parent {
                    state.bump_parent_change(request.target.parent);
                }
                Ok(state
                    .inodes
                    .get(&src_inode)
                    .ok_or(FilesError::NotFound)?
                    .attrs
                    .clone())
            }
        }
    }
}
