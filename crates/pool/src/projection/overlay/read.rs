#![forbid(unsafe_code)]
//! Read-only and COW-branch-merged virtual POSIX metadata lookup and `readdir` traversal.

use super::decode_inode_id;
use crate::projection::keys::{self, ProjectionCatalogRecord};
use branch::view::View;
use contracts::files::{FilesError, ROOT_INODE};
use contracts::unified_view::{
    ProjectedDirPage, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionMode,
    validate_entry_name,
};
use model::{Error, Result, binary::prefix_end};
use std::{collections::HashSet, sync::Arc};
use volume::Store;

const MAX_SCAN: usize = volume::tree::MAX_SCAN;

/// Adapter unifying read-only snapshot access and copy-on-write branch overlay views so
/// branch resolution, directory traversal, and inode resolution share a single pinned snapshot.
enum ProjectionReader {
    ReadOnly(volume::Snapshot),
    CowBranch {
        snapshot: volume::Snapshot,
        view: View,
    },
}

impl ProjectionReader {
    fn from_snapshot(snapshot: volume::Snapshot, mode: &ProjectionMode) -> Result<Self> {
        match mode {
            ProjectionMode::ReadOnly => Ok(Self::ReadOnly(snapshot)),
            ProjectionMode::CowBranchOverlay { branch_id } => {
                let view = View::open_branch(&snapshot, branch_id, None)?;
                Ok(Self::CowBranch { snapshot, view })
            }
        }
    }

    fn get_with<R>(&self, key: &[u8], f: impl FnOnce(&[u8]) -> Result<R>) -> Result<Option<R>> {
        match self {
            Self::ReadOnly(snap) => snap.get_with(key, f),
            Self::CowBranch { snapshot, view } => match view.get_key(snapshot, key)? {
                Some(bytes) => Ok(Some(f(&bytes)?)),
                None => Ok(None),
            },
        }
    }

    fn get_inode(&self, m: &ProjectionCatalogRecord, id: u64) -> Result<ProjectedInode> {
        let key = keys::proj_inode_key(&m.record.projection_id, m.incarnation, id);
        self.get_with(&key, |bytes| decode_checked_inode(id, bytes))?
            .ok_or(Error::NotFound)
    }

    fn load_inode(&self, m: &ProjectionCatalogRecord, id: u64) -> Result<ProjectedInode> {
        let inode = self.get_inode(m, id)?;
        resolve_inode_from(inode, id, None, |parent| self.get_inode(m, parent))
    }

    fn load_child_inode(
        &self,
        m: &ProjectionCatalogRecord,
        dir: &ProjectedInode,
        child_id: u64,
    ) -> Result<ProjectedInode> {
        let mut child = self.get_inode(m, child_id)?;
        if child_id != ROOT_INODE && child_id != dir.inode && child.parent_inode == dir.inode {
            validate_persisted_name(&child.name)?;
            let base = dir.full_path.strip_suffix('/').unwrap_or(&dir.full_path);
            let mut path = String::with_capacity(base.len() + 1 + child.name.len());
            path.push_str(base);
            path.push('/');
            path.push_str(&child.name);
            child.full_path = path;
            return Ok(child);
        }
        resolve_inode_from(child, child_id, None, |parent| self.get_inode(m, parent))
    }

    fn scan_dentry_ids(
        &self,
        prefix: &[u8],
        after_key: Option<&[u8]>,
        limit: Option<usize>,
    ) -> Result<(Vec<u64>, bool)> {
        let mut child_ids = Vec::with_capacity(limit.map_or(0, |lim| lim.min(MAX_SCAN)));
        let eof = match self {
            Self::ReadOnly(snap) => {
                let mut cursor: Option<Vec<u8>> = None;
                loop {
                    let ask = limit.map_or(MAX_SCAN, |lim| (lim - child_ids.len()).min(MAX_SCAN));
                    let page = snap.scan_prefix(prefix, cursor.as_deref().or(after_key), ask)?;
                    if page.entries.is_empty() {
                        break true;
                    }
                    for (key, value) in &page.entries {
                        let Some(id) = decode_dentry_id(prefix, key, value.as_slice())? else {
                            return Ok((child_ids, true));
                        };
                        child_ids.push(id);
                    }
                    let Some(next) = &page.next_cursor else {
                        break true;
                    };
                    if limit.is_some_and(|lim| child_ids.len() >= lim) {
                        break false;
                    }
                    let buf = cursor.get_or_insert_with(|| Vec::with_capacity(next.len()));
                    buf.clear();
                    buf.extend_from_slice(next);
                }
            }
            Self::CowBranch { snapshot, view } => {
                let end = prefix_end(prefix);
                let mut eof = true;
                view.scan_merged_range(
                    snapshot,
                    prefix,
                    end.as_deref(),
                    after_key,
                    true,
                    |key, value| {
                        if limit.is_some_and(|lim| child_ids.len() >= lim) {
                            if key.starts_with(prefix) {
                                eof = false;
                            }
                            return Ok(false);
                        }
                        let Some(id) = decode_dentry_id(prefix, key, value)? else {
                            return Ok(false);
                        };
                        child_ids.push(id);
                        Ok(true)
                    },
                )?;
                eof
            }
        };
        Ok((child_ids, eof))
    }
}

fn decode_dentry_id(prefix: &[u8], key: &[u8], value: &[u8]) -> Result<Option<u64>> {
    if !key.starts_with(prefix) {
        return Ok(None);
    }
    keys::decode_dentry_name(key, prefix)?;
    Ok(Some(decode_inode_id(value)?))
}

fn decode_checked_inode(id: u64, bytes: &[u8]) -> Result<ProjectedInode> {
    let inode = keys::decode_inode(bytes)?;
    if inode.inode != id {
        return Err(Error::Corruption("projected inode id mismatch".into()));
    }
    Ok(inode)
}

fn validate_persisted_name(name: &str) -> Result<()> {
    validate_entry_name(name)
        .map_err(|_| Error::Corruption("invalid persisted projected inode name".into()))
}

/// Resolve the current path from the canonical parent/name links in one pinned namespace.
/// The inode codec's persisted path is a materialized value, not a namespace authority:
/// moving any ancestor changes the current path without rewriting descendant records.
pub(super) fn resolve_inode(
    projection_id: &ProjectionId,
    incarnation: u128,
    inode_id: u64,
    forbidden_ancestor: Option<u64>,
    get: impl Fn(&[u8]) -> Result<Option<Vec<u8>>>,
) -> Result<ProjectedInode> {
    let load = |id| {
        let key = keys::proj_inode_key(projection_id, incarnation, id);
        decode_checked_inode(id, &get(&key)?.ok_or(Error::NotFound)?)
    };
    resolve_inode_from(load(inode_id)?, inode_id, forbidden_ancestor, load)
}

fn resolve_inode_from(
    mut inode: ProjectedInode,
    inode_id: u64,
    forbidden_ancestor: Option<u64>,
    load: impl Fn(u64) -> Result<ProjectedInode>,
) -> Result<ProjectedInode> {
    let mut current = inode_id;
    let mut parent = inode.parent_inode;
    let mut kind = inode.kind;
    let mut seen = HashSet::new();
    let mut ancestors: Vec<String> = Vec::new();
    let mut pending_name: Option<String> = None;
    let mut total_len = 0usize;
    loop {
        if forbidden_ancestor == Some(current) {
            return Err(Error::InvalidArgument(
                "cannot move directory into its own descendant".into(),
            ));
        }
        let cur_name = pending_name.as_deref().unwrap_or(&inode.name);
        if current == ROOT_INODE {
            if parent != ROOT_INODE || cur_name != "/" || kind != ProjectedInodeKind::Directory {
                return Err(Error::Corruption("invalid projected root inode".into()));
            }
            break;
        }
        if !seen.insert(current) {
            return Err(Error::Corruption(
                "projected directory hierarchy cycle".into(),
            ));
        }
        validate_persisted_name(cur_name)?;
        total_len += 1 + cur_name.len();
        if let Some(name) = pending_name.take() {
            ancestors.push(name);
        }
        current = parent;
        let ancestor = load(current).map_err(|err| match err {
            Error::NotFound => Error::Corruption("missing projected parent inode".into()),
            other => other,
        })?;
        if ancestor.kind != ProjectedInodeKind::Directory {
            return Err(Error::Corruption(
                "projected parent inode is not a directory".into(),
            ));
        }
        parent = ancestor.parent_inode;
        pending_name = Some(ancestor.name);
        kind = ancestor.kind;
    }
    let mut full_path = String::with_capacity(total_len.max(1));
    for name in ancestors.iter().rev() {
        full_path.push('/');
        full_path.push_str(name);
    }
    full_path.push('/');
    if inode_id != ROOT_INODE {
        full_path.push_str(&inode.name);
    }
    inode.full_path = full_path;
    Ok(inode)
}

pub(super) fn join_child_path(mut parent_path: String, name: &str) -> String {
    if parent_path != "/" {
        parent_path.push('/');
    }
    parent_path.push_str(name);
    parent_path
}

/// Prove that `mode`'s read path opens (for `CowBranchOverlay`: the branch view resolves).
///
/// The catalog publishes a projection only after this succeeds, so every visible projection
/// opens through the exact reader every lookup, `readdir`, and range read uses.
pub(in crate::projection) fn verify_readable(
    store: &Arc<Store>,
    mode: &ProjectionMode,
) -> Result<()> {
    ProjectionReader::from_snapshot(store.snapshot()?, mode).map(drop)
}

pub(in crate::projection) fn load_inode(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    inode: u64,
) -> Result<ProjectedInode> {
    ProjectionReader::from_snapshot(snapshot, &mounted.record.mode)?.load_inode(mounted, inode)
}

pub(in crate::projection) fn lookup_child(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    parent_inode: u64,
    name: &str,
) -> Result<ProjectedInode> {
    let pid = &mounted.record.projection_id;
    let dkey = keys::proj_dentry_key(pid, mounted.incarnation, parent_inode, name)?;
    let reader = ProjectionReader::from_snapshot(snapshot, &mounted.record.mode)?;
    let parent = reader.load_inode(mounted, parent_inode)?;
    if parent.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let child_inode = reader
        .get_with(&dkey, decode_inode_id)?
        .ok_or(Error::NotFound)?;
    reader.load_child_inode(mounted, &parent, child_inode)
}

fn read_dir_page(
    snapshot: volume::Snapshot,
    m: &ProjectionCatalogRecord,
    dir_inode: u64,
    after_key: Option<&[u8]>,
    limit: Option<usize>,
) -> Result<ProjectedDirPage> {
    let reader = ProjectionReader::from_snapshot(snapshot, &m.record.mode)?;
    let directory = reader.load_inode(m, dir_inode)?;
    if directory.kind != ProjectedInodeKind::Directory {
        return Err(FilesError::NotDirectory.into());
    }
    let prefix = keys::proj_dentry_prefix(&m.record.projection_id, m.incarnation, dir_inode);
    let (child_ids, eof) = reader.scan_dentry_ids(&prefix, after_key, limit)?;
    let mut entries = Vec::with_capacity(child_ids.len());
    for child_id in child_ids {
        entries.push(reader.load_child_inode(m, &directory, child_id)?);
    }
    Ok(ProjectedDirPage {
        directory,
        entries,
        eof,
    })
}

pub(in crate::projection) fn list_dir(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    dir_inode: u64,
) -> Result<Vec<ProjectedInode>> {
    Ok(read_dir_page(snapshot, mounted, dir_inode, None, None)?.entries)
}

pub(in crate::projection) fn list_dir_page(
    snapshot: volume::Snapshot,
    mounted: &ProjectionCatalogRecord,
    dir_inode: u64,
    after: Option<&str>,
    limit: usize,
) -> Result<ProjectedDirPage> {
    if limit == 0 {
        return Err(Error::InvalidArgument(
            "readdir_page limit must be positive".into(),
        ));
    }
    let pid = &mounted.record.projection_id;
    let after_key = after
        .map(|name| keys::proj_dentry_key(pid, mounted.incarnation, dir_inode, name))
        .transpose()?;
    let after = after_key.as_deref();
    read_dir_page(snapshot, mounted, dir_inode, after, Some(limit))
}
