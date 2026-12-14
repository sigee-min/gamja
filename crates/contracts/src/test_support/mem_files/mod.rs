//! Thread-safe in-memory [`FilesPort`](crate::files::FilesPort) fake for tests.
#![allow(clippy::disallowed_types)]

mod ext_ports;
mod io_port;
mod meta_port;

use crate::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime, FilesError,
        FilesExportInfo, FilesNamespaceWritePort, FilesResult, FilesWriteIoPort,
        MAX_WRITE_GROUP_OPS,
    },
};
use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard},
};

use crate::files::ROOT_INODE;
const DEFAULT_MTIME: FileTime = FileTime {
    seconds: 1_700_000_000,
    nanos: 0,
};

#[derive(Clone)]
pub(super) struct InodeEntry {
    pub(super) attrs: FileAttributes,
    pub(super) parent: u64,
    pub(super) data: Vec<u8>,
    pub(super) symlink_target: Option<String>,
    pub(super) properties: Vec<FileProperty>,
    pub(super) application_metadata: Vec<u8>,
}

pub(super) struct State {
    pub(super) inodes: BTreeMap<u64, InodeEntry>,
    pub(super) entries: BTreeMap<(u64, String), u64>,
    pub(super) next_inode: u64,
    pub(super) tree_epoch: u64,
}

impl State {
    fn new(root_mode: u32) -> Self {
        let root = InodeEntry {
            attrs: FileAttributes {
                inode: ROOT_INODE,
                generation: 1,
                kind: FileKind::Directory,
                size: 0,
                mode: root_mode,
                uid: 0,
                gid: 0,
                nlink: 2,
                change: 1,
                atime: DEFAULT_MTIME,
                mtime: DEFAULT_MTIME,
                ctime: DEFAULT_MTIME,
                exclusive_verifier: None,
            },
            parent: ROOT_INODE,
            data: Vec::new(),
            symlink_target: None,
            properties: Vec::new(),
            application_metadata: Vec::new(),
        };
        Self {
            inodes: BTreeMap::from([(ROOT_INODE, root)]),
            entries: BTreeMap::new(),
            next_inode: ROOT_INODE + 1,
            tree_epoch: 1,
        }
    }

    pub(super) fn ensure_dir(&self, inode: u64) -> FilesResult<()> {
        let entry = self.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.kind != FileKind::Directory {
            return Err(FilesError::NotDirectory);
        }
        Ok(())
    }

    pub(super) fn validate_name(name: &str) -> FilesResult<()> {
        if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
            return Err(FilesError::invalid("invalid entry name"));
        }
        Ok(())
    }

    pub(super) fn lookup_direct(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.ensure_dir(directory)?;
        if name == "." {
            return Ok(directory);
        }
        if name == ".." {
            return Ok(self
                .inodes
                .get(&directory)
                .ok_or(FilesError::NotFound)?
                .parent);
        }
        self.entries
            .get(&(directory, name.to_owned()))
            .copied()
            .ok_or(FilesError::NotFound)
    }

    pub(super) fn check_condition(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        let existing = self.entries.get(&(directory, name.to_owned())).copied();
        match condition {
            EntryCondition::Any => Ok(()),
            EntryCondition::Missing => {
                if existing.is_some() {
                    Err(FilesError::Exists)
                } else {
                    Ok(())
                }
            }
            EntryCondition::Version {
                inode,
                generation,
                change,
            } => {
                let actual = existing.ok_or(FilesError::NotFound)?;
                let attrs = &self.inodes.get(&actual).ok_or(FilesError::NotFound)?.attrs;
                if attrs.inode == inode && attrs.generation == generation && attrs.change == change
                {
                    Ok(())
                } else {
                    Err(FilesError::conflict("directory entry version changed"))
                }
            }
        }
    }

    pub(super) fn dir_has_children(&self, directory: u64) -> bool {
        self.entries.keys().any(|(parent, _)| *parent == directory)
    }

    pub(super) fn allocate_inode(
        &mut self,
        parent: u64,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> u64 {
        let inode = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        let default_mode = match kind {
            FileKind::Directory => 0o755,
            FileKind::File => 0o644,
            FileKind::Symlink => 0o777,
        };
        let entry = InodeEntry {
            attrs: FileAttributes {
                inode,
                generation: 1,
                kind,
                size: 0,
                mode: attributes.mode.unwrap_or(default_mode),
                uid: attributes.uid.unwrap_or(0),
                gid: attributes.gid.unwrap_or(0),
                nlink: if kind == FileKind::Directory { 2 } else { 1 },
                change: 1,
                atime: attributes.atime.unwrap_or(DEFAULT_MTIME),
                mtime: attributes.mtime.unwrap_or(DEFAULT_MTIME),
                ctime: DEFAULT_MTIME,
                exclusive_verifier,
            },
            parent,
            data: Vec::new(),
            symlink_target: if kind == FileKind::Symlink {
                attributes.symlink_target.clone()
            } else {
                None
            },
            properties: Vec::new(),
            application_metadata: Vec::new(),
        };
        self.inodes.insert(inode, entry);
        inode
    }

    pub(super) fn bump_parent_change(&mut self, directory: u64) {
        if let Some(parent) = self.inodes.get_mut(&directory) {
            parent.attrs.change = parent.attrs.change.saturating_add(1);
        }
        self.tree_epoch = self.tree_epoch.saturating_add(1);
    }

    pub(super) fn unlink_entry(&mut self, directory: u64, name: &str) -> FilesResult<()> {
        let inode = self
            .entries
            .get(&(directory, name.to_owned()))
            .copied()
            .ok_or(FilesError::NotFound)?;
        let is_dir = self
            .inodes
            .get(&inode)
            .is_some_and(|e| e.attrs.kind == FileKind::Directory);
        if is_dir && self.dir_has_children(inode) {
            return Err(FilesError::NotEmpty);
        }
        self.entries.remove(&(directory, name.to_owned()));
        if let Some(entry) = self.inodes.get_mut(&inode) {
            entry.attrs.nlink = entry.attrs.nlink.saturating_sub(1);
            let remove_inode = if is_dir {
                entry.attrs.nlink <= 1
            } else {
                entry.attrs.nlink == 0
            };
            if remove_inode {
                self.inodes.remove(&inode);
            } else {
                entry.attrs.change = entry.attrs.change.saturating_add(1);
            }
        }
        if is_dir && let Some(parent) = self.inodes.get_mut(&directory) {
            parent.attrs.nlink = parent.attrs.nlink.saturating_sub(1);
        }
        self.bump_parent_change(directory);
        Ok(())
    }

    pub(super) fn write_inode(
        &mut self,
        inode: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        let entry = self.inodes.get_mut(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.kind == FileKind::Directory {
            return Err(FilesError::IsDirectory);
        }
        let start = usize::try_from(offset)
            .map_err(|_| FilesError::invalid("write offset out of bounds"))?;
        let end = start
            .checked_add(input.len())
            .ok_or_else(|| FilesError::invalid("write length overflow"))?;
        if end > entry.data.len() {
            entry.data.resize(end, 0);
        }
        entry.data[start..end].copy_from_slice(input);
        entry.attrs.size = entry.data.len() as u64;
        entry.attrs.change = entry.attrs.change.saturating_add(1);
        Ok(input.len())
    }

    pub(super) fn copy_subtree(
        &mut self,
        src_inode: u64,
        dst_parent: u64,
        dst_name: &str,
        recursive: bool,
    ) -> FilesResult<u64> {
        let src = self
            .inodes
            .get(&src_inode)
            .ok_or(FilesError::NotFound)?
            .clone();
        if let Some(existing) = self
            .entries
            .get(&(dst_parent, dst_name.to_owned()))
            .copied()
        {
            if self.inodes.get(&existing).is_some_and(|e| {
                e.attrs.kind == FileKind::Directory && self.dir_has_children(existing)
            }) {
                return Err(FilesError::NotEmpty);
            }
            self.unlink_entry(dst_parent, dst_name)?;
        }
        let new_inode = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        let mut cloned = src.clone();
        cloned.attrs.inode = new_inode;
        cloned.attrs.generation = 1;
        cloned.attrs.change = 1;
        cloned.attrs.nlink = if cloned.attrs.kind == FileKind::Directory {
            2
        } else {
            1
        };
        cloned.parent = dst_parent;
        self.inodes.insert(new_inode, cloned);
        self.entries
            .insert((dst_parent, dst_name.to_owned()), new_inode);
        if src.attrs.kind == FileKind::Directory {
            if let Some(parent) = self.inodes.get_mut(&dst_parent) {
                parent.attrs.nlink = parent.attrs.nlink.saturating_add(1);
            }
            if recursive {
                let children: Vec<(String, u64)> = self
                    .entries
                    .iter()
                    .filter(|((p, _), _)| *p == src_inode)
                    .map(|((_, name), child)| (name.clone(), *child))
                    .collect();
                for (name, child) in children {
                    self.copy_subtree(child, new_inode, &name, true)?;
                }
            }
        }
        self.bump_parent_change(dst_parent);
        Ok(new_inode)
    }
}

/// Complete in-memory [`FilesPort`](crate::files::FilesPort) fake.
///
/// Designed as a single reusable test double for `gw-nfs`, `gw-webdav`, `console`, and `nfs`
/// tests without needing per-test stub macros.
pub struct MemFiles {
    pub(super) info: FilesExportInfo,
    state: Mutex<State>,
}

impl Default for MemFiles {
    fn default() -> Self {
        Self::new(1)
    }
}

impl MemFiles {
    pub fn new(dataset: u64) -> Self {
        Self {
            info: FilesExportInfo {
                export_id: [0x11; 16],
                root: ROOT_INODE,
                dataset,
                write_batch_limit: Some(MAX_WRITE_GROUP_OPS),
            },
            state: Mutex::new(State::new(0o755)),
        }
    }

    pub fn with_export_id(mut self, export_id: [u8; 16]) -> Self {
        self.info.export_id = export_id;
        self
    }

    pub fn with_write_batch_limit(mut self, limit: Option<usize>) -> Self {
        self.info.write_batch_limit = limit;
        self
    }

    pub fn with_root_mode(self, mode: u32) -> Self {
        if let Some(root) = self.lock().inodes.get_mut(&ROOT_INODE) {
            root.attrs.mode = mode;
        }
        self
    }

    /// Convenience helper creating a subdirectory under `parent`.
    pub fn seed_dir(&self, parent: u64, name: &str) -> FilesResult<u64> {
        self.create(
            parent,
            name,
            FileKind::Directory,
            &FileSetAttributes::default(),
            None,
        )
    }

    /// Convenience helper creating or replacing a file with `data` under `parent`.
    pub fn seed_file(&self, parent: u64, name: &str, data: &[u8]) -> FilesResult<FileAttributes> {
        let mut cursor = std::io::Cursor::new(data);
        self.replace_file(parent, name, EntryCondition::Any, &[], None, &mut cursor)
    }

    /// Convenience helper reading the full byte payload of `inode`.
    pub fn read_all(&self, inode: u64) -> FilesResult<Vec<u8>> {
        let state = self.lock();
        let entry = state.inodes.get(&inode).ok_or(FilesError::NotFound)?;
        if entry.attrs.kind == FileKind::Directory {
            return Err(FilesError::IsDirectory);
        }
        Ok(entry.data.clone())
    }

    pub(super) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}
