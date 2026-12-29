use crate::{FileSystem, format::*, model::*};
use contracts::files::{FileAttributes, FileKind, FileSetAttributes, FileTime};
use contracts::storage::Transaction as _;
use contracts::{BlobPort, NamespacePort};

use super::common::*;
impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn create_node(
        &self,
        parent: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.require_approval_healthy()?;
        name_key(parent, name)?;
        if attributes
            .symlink_target
            .as_ref()
            .is_some_and(|s| s.len() > 4096 || s.contains('\0'))
        {
            return Err(Error::Invalid);
        }
        if kind != FileKind::Symlink && attributes.symlink_target.is_some() {
            return Err(Error::Invalid);
        }
        if kind != FileKind::File && attributes.size.unwrap_or(0) != 0 {
            return Err(Error::Invalid);
        }
        let _dir = self.locks.lock_directory_exclusive(parent)?;
        for _ in 0..16 {
            let tx = self.begin_write()?;
            let mut parent_node = directory(&tx, parent)?;
            if let Some((inode, _)) = entry(&tx, parent, name)? {
                let node = node_in(&tx, inode)?;
                if verifier.is_some()
                    && node.attrs.exclusive_verifier == verifier
                    && node.attrs.kind == kind
                {
                    return Ok(inode);
                }
                return Err(Error::Exists);
            }
            let inode = {
                let mut sys = tx.open_table(SYSTEM).map_err(backend)?;
                let id = sys
                    .get("next_inode")
                    .map_err(backend)?
                    .ok_or_else(|| corrupt("missing inode counter"))?
                    .value()
                    .checked_add(1)
                    .ok_or(Error::Resource)?;
                if id
                    > self
                        .lifecycle
                        .inode_limit
                        .load(std::sync::atomic::Ordering::Acquire)
                {
                    return Err(Error::Resource);
                }
                sys.insert("next_inode", id).map_err(backend)?;
                id
            };
            let now = FileTime::now();
            let target = attributes.symlink_target.clone().unwrap_or_default();
            let size = if kind == FileKind::Symlink {
                target.len() as u64
            } else {
                attributes.size.unwrap_or(0)
            };
            let atime = attributes
                .atime
                .filter(|_| !attributes.atime_now)
                .unwrap_or(now);
            let mtime = attributes
                .mtime
                .filter(|_| !attributes.mtime_now)
                .unwrap_or(now);
            if atime.nanos >= 1_000_000_000 || mtime.nanos >= 1_000_000_000 {
                return Err(Error::Invalid);
            }
            let node = Node {
                data_change: 1,
                base: None,
                base_visible: 0,
                attrs: FileAttributes {
                    inode,
                    generation: 1,
                    kind,
                    size,
                    mode: attributes.mode.unwrap_or(if kind == FileKind::Directory {
                        0o755
                    } else {
                        0o644
                    }) & 0o7777,
                    uid: attributes.uid.unwrap_or(0),
                    gid: attributes.gid.unwrap_or(0),
                    nlink: if kind == FileKind::Directory { 2 } else { 1 },
                    change: 1,
                    atime,
                    mtime,
                    ctime: now,
                    exclusive_verifier: verifier,
                },
                parent,
                target,
            };
            save_node(&tx, &node)?;
            add_entry(&tx, parent, name, inode)?;
            if kind == FileKind::Directory {
                parent_node.attrs.nlink = parent_node
                    .attrs
                    .nlink
                    .checked_add(1)
                    .ok_or(Error::Resource)?;
            }
            parent_node.touch(true)?;
            save_node(&tx, &parent_node)?;
            if size > 0 && crate::trees::visible_file_in(&tx, &node)? {
                tx.replace_usage(self.dataset, 0, size)?;
            }
            if tx.commit_checked().map_err(uncertain)? {
                return Ok(inode);
            }
        }
        Err(Error::Conflict)
    }
}
