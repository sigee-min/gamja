#![forbid(unsafe_code)]
//! `FilesPort` decorator enforcing [`AgentQuotaRuntime`] hard limits and usage accounting.

use super::{AgentQuotaRuntime, QuotaCountingReader, signed_delta};
use contracts::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FileSetAttributes, FilesError, FilesHandlePort,
        FilesNamespaceReadPort, FilesNamespaceWritePort, FilesPort, FilesPropertyPort,
        FilesReadIoPort, FilesResult, FilesTreePort, FilesWriteIoPort, TreeEditKind,
        TreeEditRequest, WriteGroupError, WriteOp, WriteSlice,
    },
};
use model::{DatasetId, Error};
use pool::QuotaReservation;
use std::{
    collections::{BTreeMap, VecDeque},
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const TREE_WALK_PAGE_LIMIT: usize = 64;
const TREE_WALK_MAX_DEPTH: usize = 64;

struct TreeSizeFrame {
    inode: u64,
    generation: u64,
    change: u64,
    after_cookie: u64,
    pending_dirs: VecDeque<(u64, u64, u64)>,
    eof: bool,
}

/// Measure bytes copied, not visible usage: a copy creates a distinct file for every
/// regular directory entry, even when several source names link to the same inode.
pub(super) fn subtree_copy_bytes(
    port: &dyn FilesPort,
    root_inode: u64,
    cancel: &AtomicBool,
) -> FilesResult<u64> {
    if cancel.load(Ordering::Acquire) {
        return Err(FilesError::conflict("tree edit cancelled"));
    }
    let root_attrs = port.getattr(root_inode)?;
    match root_attrs.kind {
        FileKind::File => return Ok(root_attrs.size),
        FileKind::Symlink => return Ok(0),
        FileKind::Directory => {}
    }

    let mut total_bytes = 0u64;
    let mut stack = vec![TreeSizeFrame {
        inode: root_attrs.inode,
        generation: root_attrs.generation,
        change: root_attrs.change,
        after_cookie: 0,
        pending_dirs: VecDeque::new(),
        eof: false,
    }];

    while let Some(frame) = stack.last_mut() {
        if cancel.load(Ordering::Acquire) {
            return Err(FilesError::conflict("tree edit cancelled"));
        }
        if frame.pending_dirs.is_empty() {
            if frame.eof {
                stack.pop();
                continue;
            }
            let dir_attrs = port.getattr(frame.inode)?;
            if dir_attrs.generation != frame.generation || dir_attrs.change != frame.change {
                return Err(FilesError::conflict("directory changed during tree walk"));
            }
            let page = port.readdir_plus(frame.inode, frame.after_cookie, TREE_WALK_PAGE_LIMIT)?;
            if let Some(last) = page.entries.last() {
                frame.after_cookie = last.cookie;
                frame.eof = page.eof;
            } else {
                frame.eof = true;
            }
            for entry in page.entries {
                let entry_attrs = match entry.attrs {
                    Some(attrs) => attrs,
                    None => port.getattr(entry.inode)?,
                };
                match entry_attrs.kind {
                    FileKind::File => {
                        total_bytes = total_bytes.saturating_add(entry_attrs.size);
                    }
                    FileKind::Directory => {
                        frame.pending_dirs.push_back((
                            entry_attrs.inode,
                            entry_attrs.generation,
                            entry_attrs.change,
                        ));
                    }
                    FileKind::Symlink => {}
                }
            }
        }
        if let Some((inode, generation, change)) = frame.pending_dirs.pop_front() {
            if stack.len() >= TREE_WALK_MAX_DEPTH {
                return Err(FilesError::resource("tree depth limit exceeded"));
            }
            stack.push(TreeSizeFrame {
                inode,
                generation,
                change,
                after_cookie: 0,
                pending_dirs: VecDeque::new(),
                eof: false,
            });
        }
    }

    Ok(total_bytes)
}

/// [`FilesPort`] wrapper enforcing tenant/volume byte quotas and rate limits on live file writes,
/// streaming replacements, extensions, and crediting freed bytes on truncations and unlinks.
pub struct QuotaFilesPort {
    dataset: DatasetId,
    inner: Arc<dyn FilesPort>,
    quota: Arc<AgentQuotaRuntime>,
}

impl QuotaFilesPort {
    pub fn new(
        dataset: DatasetId,
        inner: Arc<dyn FilesPort>,
        quota: Arc<AgentQuotaRuntime>,
    ) -> Self {
        Self {
            dataset,
            inner,
            quota,
        }
    }

    fn lookup_unlinked_file_size(&self, directory: u64, name: &str, has_scopes: bool) -> u64 {
        if !has_scopes && self.quota.tracked_dataset_bytes(self.dataset) == 0 {
            return 0;
        }
        let Ok(inode) = self.inner.lookup(directory, name) else {
            return 0;
        };
        let Ok(attrs) = self.inner.getattr(inode) else {
            return 0;
        };
        if attrs.kind == FileKind::File && attrs.nlink <= 1 {
            attrs.size
        } else {
            0
        }
    }

    fn current_inode_size(&self, inode: u64, has_scopes: bool) -> u64 {
        if !has_scopes && self.quota.tracked_dataset_bytes(self.dataset) == 0 {
            return 0;
        }
        self.inner.getattr(inode).map_or(0, |a| a.size)
    }

    fn map_quota_err(err: Error) -> FilesError {
        match err {
            Error::ResourceExhausted(_) => FilesError::NoSpace,
            other => FilesError::from(other),
        }
    }

    fn settle_delta(&self, scopes: &[pool::QuotaScope], delta: i64, reservation: QuotaReservation) {
        self.quota
            .refresh_after_commit(self.dataset, scopes, delta, reservation);
    }

    fn admit_single_write(
        &self,
        inode: u64,
        offset: u64,
        len: usize,
        do_write: impl FnOnce() -> FilesResult<usize>,
    ) -> FilesResult<usize> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let old_size = self.current_inode_size(inode, !scopes.is_empty());
        let projected_end = offset.saturating_add(len as u64);
        let growth = projected_end.saturating_sub(old_size);
        let reservation = self
            .quota
            .admit_known_write(self.dataset, &scopes, growth, len as u64)
            .map_err(Self::map_quota_err)?;
        let written = do_write()?;
        let actual_end = offset.saturating_add(written as u64);
        let actual_growth = actual_end.saturating_sub(old_size);
        self.settle_delta(&scopes, signed_delta(actual_growth, 0), reservation);
        Ok(written)
    }
}

impl FilesNamespaceReadPort for QuotaFilesPort {
    contracts::delegate_files_namespace_read_port!(self => self.inner; all);
}

impl FilesNamespaceWritePort for QuotaFilesPort {
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let owner = self
            .quota
            .catalog
            .filesystem_by_dataset(self.dataset, false)
            .map_err(FilesError::from)?;
        let precondition = owner
            .link_byte_precondition(inode, directory)
            .map_err(FilesError::from)?;
        let reservation = if precondition.add_bytes > 0 {
            self.quota
                .admit_known_write(self.dataset, &scopes, precondition.add_bytes, 0)
                .map_err(Self::map_quota_err)?
        } else {
            QuotaReservation::default()
        };
        owner
            .link_with_precondition(inode, directory, name, precondition)
            .map_err(FilesError::from)?;
        self.settle_delta(
            &scopes,
            signed_delta(precondition.add_bytes, 0),
            reservation,
        );
        Ok(())
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let init_size = attributes.size.unwrap_or(0);
        let reservation = self
            .quota
            .admit_known_write(self.dataset, &scopes, init_size, init_size)
            .map_err(Self::map_quota_err)?;
        let inode = self
            .inner
            .create(directory, name, kind, attributes, exclusive_verifier)?;
        self.settle_delta(&scopes, signed_delta(init_size, 0), reservation);
        Ok(inode)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = self.lookup_unlinked_file_size(directory, name, !scopes.is_empty());
        self.inner.remove(directory, name)?;
        self.settle_delta(&scopes, signed_delta(0, freed), QuotaReservation::default());
        Ok(())
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = self.lookup_unlinked_file_size(directory, name, !scopes.is_empty());
        self.inner.remove_checked(directory, name, condition)?;
        self.settle_delta(&scopes, signed_delta(0, freed), QuotaReservation::default());
        Ok(())
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = if source_directory == target_directory && source == target {
            0
        } else {
            self.lookup_unlinked_file_size(target_directory, target, !scopes.is_empty())
        };
        self.inner
            .rename(source_directory, source, target_directory, target)?;
        if source_directory != target_directory || source != target {
            self.settle_delta(&scopes, signed_delta(0, freed), QuotaReservation::default());
        }
        Ok(())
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
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let freed = if source_directory == target_directory && source == target {
            0
        } else {
            self.lookup_unlinked_file_size(target_directory, target, !scopes.is_empty())
        };
        self.inner.rename_checked(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )?;
        if source_directory != target_directory || source != target {
            self.settle_delta(&scopes, signed_delta(0, freed), QuotaReservation::default());
        }
        Ok(())
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        let Some(new_size) = attributes.size else {
            return self.inner.setattr(inode, attributes);
        };
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let old_size = self.current_inode_size(inode, !scopes.is_empty());
        let growth = new_size.saturating_sub(old_size);
        let reservation = if growth > 0 {
            self.quota
                .admit_known_write(self.dataset, &scopes, growth, growth)
                .map_err(Self::map_quota_err)?
        } else {
            QuotaReservation::default()
        };
        self.inner.setattr(inode, attributes)?;
        self.settle_delta(&scopes, signed_delta(new_size, old_size), reservation);
        Ok(())
    }
}

impl FilesHandlePort for QuotaFilesPort {
    contracts::delegate_files_handle_port!(self => self.inner; all);
}

impl FilesReadIoPort for QuotaFilesPort {
    contracts::delegate_files_read_io_port!(self => self.inner; all);
}

impl FilesWriteIoPort for QuotaFilesPort {
    contracts::delegate_files_write_io_port!(self => self.inner; commit);
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.admit_single_write(inode, offset, input.len(), || {
            self.inner.write(inode, offset, input)
        })
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.admit_single_write(inode, offset, input.len(), || {
            self.inner
                .write_checked(inode, generation, change, offset, input)
        })
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let prev_size = self.lookup_unlinked_file_size(parent, name, !scopes.is_empty());
        if scopes.is_empty() {
            let attrs = self.inner.replace_file(
                parent,
                name,
                condition,
                application_metadata,
                properties,
                input,
            )?;
            self.quota
                .refresh_dataset_cache(self.dataset, signed_delta(attrs.size, prev_size));
            return Ok(attrs);
        }
        let mut reservation = self
            .quota
            .admit_known_write(self.dataset, &scopes, 0, 0)
            .map_err(Self::map_quota_err)?;
        let (result, failure) = {
            let mut reader =
                QuotaCountingReader::new(input, &self.quota, &scopes, &mut reservation, prev_size);
            let result = self.inner.replace_file(
                parent,
                name,
                condition,
                application_metadata,
                properties,
                &mut reader,
            );
            (result, reader.take_failure())
        };
        match result {
            Ok(attrs) => {
                self.settle_delta(&scopes, signed_delta(attrs.size, prev_size), reservation);
                Ok(attrs)
            }
            Err(err) => Err(failure.map_or(err, Self::map_quota_err)),
        }
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let slices: Vec<WriteSlice<'_>> = ops
            .iter()
            .map(|op| WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            })
            .collect();
        self.write_group_slices(&slices)
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let scopes = self.quota.resolve_scopes(self.dataset, true);
        let track = !scopes.is_empty() || self.quota.tracked_dataset_bytes(self.dataset) > 0;
        let mut base_sizes: BTreeMap<u64, u64> = BTreeMap::new();
        let mut max_ends: BTreeMap<u64, u64> = BTreeMap::new();
        let mut total_io = 0u64;
        for op in ops {
            total_io = total_io.saturating_add(op.data.len() as u64);
            let old = *base_sizes
                .entry(op.inode)
                .or_insert_with(|| self.current_inode_size(op.inode, track));
            let end = op.offset.saturating_add(op.data.len() as u64);
            let entry = max_ends.entry(op.inode).or_insert(old);
            if end > *entry {
                *entry = end;
            }
        }
        let projected_growth = max_ends.iter().fold(0u64, |acc, (inode, end)| {
            let old = base_sizes.get(inode).copied().unwrap_or(0);
            acc.saturating_add(end.saturating_sub(old))
        });
        let first_inode = ops.first().map_or(0, |op| op.inode);
        let reservation = self
            .quota
            .admit_known_write(self.dataset, &scopes, projected_growth, total_io)
            .map_err(|err| WriteGroupError::rejected(first_inode, Self::map_quota_err(err)))?;

        let counts = self.inner.write_group_slices(ops)?;
        let mut actual_ends: BTreeMap<u64, u64> = BTreeMap::new();
        for (op, &written) in ops.iter().zip(counts.iter()) {
            let old = base_sizes.get(&op.inode).copied().unwrap_or(0);
            let end = op.offset.saturating_add(written as u64);
            let entry = actual_ends.entry(op.inode).or_insert(old);
            if end > *entry {
                *entry = end;
            }
        }
        let actual_growth = actual_ends.iter().fold(0u64, |acc, (inode, end)| {
            let old = base_sizes.get(inode).copied().unwrap_or(0);
            acc.saturating_add(end.saturating_sub(old))
        });
        self.quota.refresh_after_commit(
            self.dataset,
            &scopes,
            signed_delta(actual_growth, 0),
            reservation,
        );
        Ok(counts)
    }
}

impl FilesPropertyPort for QuotaFilesPort {
    contracts::delegate_files_property_port!(self => self.inner; all);
}

impl FilesTreePort for QuotaFilesPort {
    contracts::delegate_files_tree_port!(self => self.inner; tree_epoch);

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        if matches!(request.kind, TreeEditKind::CopyDirectoryProperties) {
            return self.inner.tree_edit(request, cancel);
        }
        if cancel.load(Ordering::Acquire) {
            return Err(FilesError::conflict("tree edit cancelled"));
        }

        let scopes = self.quota.resolve_scopes(self.dataset, true);

        // Verify the caller's tree epoch before walking so we measure under one stable version.
        if self.inner.tree_epoch()? != request.epoch {
            return Err(FilesError::conflict("tree epoch changed"));
        }

        let source_inode = match self
            .inner
            .lookup(request.source.parent, &request.source.name)
        {
            Ok(inode) => Some(inode),
            Err(FilesError::NotFound) => None,
            Err(err) => return Err(err),
        };
        let target_inode = match self
            .inner
            .lookup(request.target.parent, &request.target.name)
        {
            Ok(inode) => Some(inode),
            Err(FilesError::NotFound) => None,
            Err(err) => return Err(err),
        };
        let same_inode = source_inode.is_some() && source_inode == target_inode;

        let copy_bytes = match (request.kind, source_inode) {
            (TreeEditKind::CopyTree, Some(inode)) if request.recursive => {
                subtree_copy_bytes(self.inner.as_ref(), inode, cancel)?
            }
            _ => 0,
        };
        let prev_target = match target_inode {
            Some(_) if !same_inode => {
                // The filesystem owns visibility and retired-link counts, including
                // internally hard-linked trees and links left by earlier retirements.
                let owner = self
                    .quota
                    .catalog
                    .filesystem_by_dataset(self.dataset, false)
                    .map_err(FilesError::from)?;
                owner
                    .replacement_tree_bytes(
                        request.target.parent,
                        &request.target.name,
                        request.epoch,
                    )
                    .map_err(FilesError::from)?
            }
            _ => 0,
        };

        // Re-verify tree_epoch after walking so any concurrent live mutation is rejected before
        // admission; inner.tree_edit also checks epoch atomically at commit time.
        if self.inner.tree_epoch()? != request.epoch {
            return Err(FilesError::conflict("tree epoch changed"));
        }

        let net_add = copy_bytes.saturating_sub(prev_target);
        let reservation = if matches!(request.kind, TreeEditKind::CopyTree)
            && source_inode.is_some()
            && !scopes.is_empty()
        {
            self.quota
                .admit_known_write(self.dataset, &scopes, net_add, copy_bytes)
                .map_err(Self::map_quota_err)?
        } else {
            QuotaReservation::default()
        };

        let attrs = self.inner.tree_edit(request, cancel)?;
        let delta = match request.kind {
            TreeEditKind::CopyTree => signed_delta(copy_bytes, prev_target),
            TreeEditKind::MoveTree => signed_delta(0, prev_target),
            TreeEditKind::CopyDirectoryProperties => 0,
        };
        self.settle_delta(&scopes, delta, reservation);
        Ok(attrs)
    }
}
