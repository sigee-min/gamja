//! Namespace and handle implementation for [`MemFiles`].

use super::{MemFiles, State};
use crate::files::{
    DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError,
    FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesResult,
    NameDirPage,
};

impl FilesNamespaceReadPort for MemFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(self.info)
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        Ok(self
            .lock()
            .inodes
            .get(&inode)
            .ok_or(FilesError::NotFound)?
            .attrs
            .clone())
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.lock().lookup_direct(directory, name)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        Ok(self
            .lock()
            .inodes
            .get(&inode)
            .ok_or(FilesError::NotFound)?
            .parent)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir limit must be positive"));
        }
        let state = self.lock();
        state.ensure_dir(directory)?;
        let mut children: Vec<DirEntry> = state
            .entries
            .iter()
            .filter(|((parent, _), child)| *parent == directory && **child > after_cookie)
            .map(|((_, name), child)| DirEntry {
                cookie: *child,
                name: name.clone(),
                inode: *child,
                attrs: None,
            })
            .collect();
        children.sort_by_key(|e| e.cookie);
        let eof = children.len() <= limit;
        children.truncate(limit);
        Ok(DirPage {
            entries: children,
            eof,
        })
    }

    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir limit must be positive"));
        }
        let state = self.lock();
        state.ensure_dir(directory)?;
        let mut children: Vec<DirEntry> = state
            .entries
            .iter()
            .filter(|((parent, _), child)| *parent == directory && **child > after_cookie)
            .map(|((_, name), child)| DirEntry {
                cookie: *child,
                name: name.clone(),
                inode: *child,
                attrs: state.inodes.get(child).map(|entry| entry.attrs.clone()),
            })
            .collect();
        children.sort_by_key(|e| e.cookie);
        let eof = children.len() <= limit;
        children.truncate(limit);
        Ok(DirPage {
            entries: children,
            eof,
        })
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir_names limit must be positive"));
        }
        let state = self.lock();
        state.ensure_dir(directory)?;
        let directory_attrs = state
            .inodes
            .get(&directory)
            .ok_or(FilesError::NotFound)?
            .attrs
            .clone();
        let mut children = state.entries.iter().filter(|((parent, name), _)| {
            *parent == directory && after_name.is_none_or(|a| name.as_str() > a)
        });
        let entries = children
            .by_ref()
            .take(limit)
            .map(|((_, name), child)| {
                Ok(DirEntry {
                    cookie: *child,
                    name: name.clone(),
                    inode: *child,
                    attrs: Some(
                        state
                            .inodes
                            .get(child)
                            .ok_or(FilesError::NotFound)?
                            .attrs
                            .clone(),
                    ),
                })
            })
            .collect::<FilesResult<Vec<_>>>()?;
        Ok(NameDirPage {
            directory: directory_attrs,
            entries,
            eof: children.next().is_none(),
        })
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        let state = self.lock();
        let entry = state.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        entry
            .symlink_target
            .clone()
            .ok_or_else(|| FilesError::invalid("inode is not a symlink"))
    }
}

impl FilesNamespaceWritePort for MemFiles {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        State::validate_name(name)?;
        let mut state = self.lock();
        state.ensure_dir(directory)?;
        if state.entries.contains_key(&(directory, name.to_owned())) {
            return Err(FilesError::Exists);
        }
        if kind == FileKind::Symlink && attributes.symlink_target.is_none() {
            return Err(FilesError::invalid("symlink requires symlink_target"));
        }
        let inode = state.allocate_inode(directory, kind, attributes, exclusive_verifier);
        state.entries.insert((directory, name.to_owned()), inode);
        if kind == FileKind::Directory
            && let Some(parent) = state.inodes.get_mut(&directory)
        {
            parent.attrs.nlink = parent.attrs.nlink.saturating_add(1);
        }
        state.bump_parent_change(directory);
        Ok(inode)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.remove_checked(directory, name, EntryCondition::Any)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        State::validate_name(name)?;
        let mut state = self.lock();
        state.ensure_dir(directory)?;
        if matches!(condition, EntryCondition::Missing) {
            return Err(FilesError::NotFound);
        }
        state.check_condition(directory, name, condition)?;
        state.unlink_entry(directory, name)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            EntryCondition::Any,
            EntryCondition::Any,
        )
    }

    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()> {
        State::validate_name(source)?;
        State::validate_name(target)?;
        let mut state = self.lock();
        state.ensure_dir(source_directory)?;
        state.ensure_dir(target_directory)?;
        if matches!(source_condition, EntryCondition::Missing) {
            return Err(FilesError::NotFound);
        }
        state.check_condition(source_directory, source, source_condition)?;
        state.check_condition(target_directory, target, target_condition)?;

        let src_inode = state
            .entries
            .get(&(source_directory, source.to_owned()))
            .copied()
            .ok_or(FilesError::NotFound)?;
        if source_directory == target_directory && source == target {
            return Ok(());
        }
        if state
            .entries
            .contains_key(&(target_directory, target.to_owned()))
        {
            state.unlink_entry(target_directory, target)?;
        }
        state.entries.remove(&(source_directory, source.to_owned()));
        state
            .entries
            .insert((target_directory, target.to_owned()), src_inode);
        if let Some(entry) = state.inodes.get_mut(&src_inode) {
            entry.parent = target_directory;
            entry.attrs.change = entry.attrs.change.saturating_add(1);
        }
        state.bump_parent_change(source_directory);
        if target_directory != source_directory {
            state.bump_parent_change(target_directory);
        }
        Ok(())
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        let mut state = self.lock();
        let entry = state.inodes.get_mut(&inode).ok_or(FilesError::NotFound)?;
        if attributes.symlink_target.is_some() {
            return Err(FilesError::invalid(
                "cannot change symlink target via setattr",
            ));
        }
        if let Some(new_size) = attributes.size {
            if entry.attrs.kind != FileKind::File {
                return Err(FilesError::IsDirectory);
            }
            let new_len =
                usize::try_from(new_size).map_err(|_| FilesError::invalid("size out of bounds"))?;
            entry.data.resize(new_len, 0);
            entry.attrs.size = new_size;
        }
        if let Some(mode) = attributes.mode {
            entry.attrs.mode = mode;
        }
        if let Some(uid) = attributes.uid {
            entry.attrs.uid = uid;
        }
        if let Some(gid) = attributes.gid {
            entry.attrs.gid = gid;
        }
        if let Some(atime) = attributes.atime {
            entry.attrs.atime = atime;
        }
        if let Some(mtime) = attributes.mtime {
            entry.attrs.mtime = mtime;
        }
        entry.attrs.change = entry.attrs.change.saturating_add(1);
        Ok(())
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        State::validate_name(name)?;
        let mut state = self.lock();
        state.ensure_dir(directory)?;
        if state.entries.contains_key(&(directory, name.to_owned())) {
            return Err(FilesError::Exists);
        }
        let entry = state.inodes.get_mut(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.kind == FileKind::Directory {
            return Err(FilesError::IsDirectory);
        }
        entry.attrs.nlink = entry.attrs.nlink.saturating_add(1);
        entry.attrs.change = entry.attrs.change.saturating_add(1);
        state.entries.insert((directory, name.to_owned()), inode);
        state.bump_parent_change(directory);
        Ok(())
    }
}

impl FilesHandlePort for MemFiles {
    fn open(&self, inode: u64) -> FilesResult<()> {
        self.getattr(inode).map(|_| ())
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.getattr(inode).map(|_| ())
    }
}
