//! `contracts::files::FilesPort` implementation directly over `filesystem::FileSystem<M, B>`.
//!
//! Because `pool::Files` is a type alias for `filesystem::FileSystem<MetadataStore, NativeBlob>`,
//! both `pool::Files` and `Arc<pool::Files>` implement `FilesPort` directly with zero adapter glue.

use crate::{FileSystem, model as fs};
use contracts::{
    BlobPort, NamespacePort,
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FilesError, FilesExportInfo, FilesHandlePort, FilesNamespaceReadPort,
        FilesNamespaceWritePort, FilesPropertyPort, FilesReadIoPort, FilesResult, FilesTreePort,
        FilesWriteIoPort, MAX_DIR_PAGE_LIMIT, MAX_PROPERTY_CHANGES, MAX_WRITE_GROUP_OPS,
        NameDirPage, PropertyChange, TreeEditKind, TreeEditRequest, WriteGroupError, WriteOp,
        WriteSlice,
    },
};
use std::{
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
};

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesNamespaceReadPort
    for FileSystem<M, B>
{
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(FilesExportInfo {
            export_id: self.export_id()?,
            root: self.root(),
            dataset: self.dataset_id().0,
            write_batch_limit: self.max_write_group_blocks(),
        })
    }

    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.getattr(inode).map_err(FilesError::from)
    }

    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.lookup(directory, name).map_err(FilesError::from)
    }

    fn parent(&self, inode: u64) -> FilesResult<u64> {
        self.parent(inode).map_err(FilesError::from)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        self.readdir(directory, after_cookie, limit.min(MAX_DIR_PAGE_LIMIT))
            .map_err(FilesError::from)
    }

    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.readdir_plus(directory, after_cookie, limit.min(MAX_DIR_PAGE_LIMIT))
            .map_err(FilesError::from)
    }

    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        self.readdir_names(directory, after_name, limit.min(MAX_DIR_PAGE_LIMIT))
            .map_err(FilesError::from)
    }

    fn readlink(&self, inode: u64) -> FilesResult<String> {
        self.readlink(inode).map_err(FilesError::from)
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesNamespaceWritePort
    for FileSystem<M, B>
{
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        self.create_node(directory, name, kind, attributes, exclusive_verifier)
            .map_err(FilesError::from)
    }

    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.remove(directory, name).map_err(FilesError::from)
    }

    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()> {
        self.remove_object(directory, name, condition)
            .map_err(FilesError::from)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()> {
        self.rename(source_directory, source, target_directory, target)
            .map_err(FilesError::from)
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
        self.rename_condition(
            source_directory,
            source,
            target_directory,
            target,
            source_condition,
            target_condition,
        )
        .map_err(FilesError::from)
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        self.setattr(inode, attributes).map_err(FilesError::from)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.link(inode, directory, name).map_err(FilesError::from)
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesHandlePort
    for FileSystem<M, B>
{
    fn open(&self, inode: u64) -> FilesResult<()> {
        self.open_inode(inode).map_err(FilesError::from)
    }

    fn close(&self, inode: u64) -> FilesResult<()> {
        self.close_inode(inode).map_err(FilesError::from)
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesReadIoPort
    for FileSystem<M, B>
{
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        self.read(inode, offset, output).map_err(FilesError::from)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.read_version(inode, generation, change, offset, output)
            .map_err(FilesError::from)
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesWriteIoPort
    for FileSystem<M, B>
{
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.commit(inode, offset, count).map_err(FilesError::from)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.write(inode, offset, input).map_err(FilesError::from)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.write_checked(inode, generation, offset, input)
            .map_err(FilesError::from)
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
        let attrs = match properties {
            Some(props) => {
                self.replace_object_properties(
                    parent,
                    name,
                    input,
                    condition,
                    application_metadata,
                    props,
                )?
                .0
            }
            None => {
                self.replace_object(parent, name, input, condition, application_metadata)?
                    .0
            }
        };
        Ok(attrs)
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }
        let mut slices = [WriteSlice {
            inode: 0,
            offset: 0,
            data: &[],
            precondition: None,
        }; MAX_WRITE_GROUP_OPS];
        for (dst, op) in slices.iter_mut().zip(ops) {
            *dst = WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            };
        }
        self.write_group_slices(&slices[..ops.len()])
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }

        // Fast atomic FILE_SYNC4 path for aligned multi-block groups when supported.
        let mut entries = [(0u64, 0u64, &[][..]); MAX_WRITE_GROUP_OPS];
        for (dst, op) in entries.iter_mut().zip(ops) {
            *dst = (op.inode, op.offset, op.data);
        }
        match self.prepare_write_group(&entries[..ops.len()]) {
            Ok(Some(prepared)) => {
                let mut denied: Option<FilesError> = None;
                return self
                    .publish_prepared_group_checked(prepared, |inode, attrs| {
                        for op in ops {
                            if op.inode == inode
                                && let Some(pre) = op.precondition
                                && let Err(err) = pre.check(attrs)
                            {
                                denied = Some(err);
                                return Err(fs::Error::Permission);
                            }
                        }
                        Ok(())
                    })
                    .map_err(|failure| match failure {
                        WriteGroupError::Rejected { inode, error } => WriteGroupError::Rejected {
                            inode,
                            error: denied.unwrap_or_else(|| FilesError::from(error)),
                        },
                        failure => failure.map_error(FilesError::from),
                    });
            }
            Ok(None) => {}
            Err(error) => {
                // Read-only preparation failed before publication; check preconditions to
                // surface exact `Rejected { inode, error }` when applicable.
                for op in ops {
                    let attrs = self
                        .getattr(op.inode)
                        .map_err(|e| WriteGroupError::Rejected {
                            inode: op.inode,
                            error: FilesError::from(e),
                        })?;
                    if let Some(pre) = op.precondition {
                        pre.check(&attrs).map_err(|e| WriteGroupError::Rejected {
                            inode: op.inode,
                            error: e,
                        })?;
                    }
                }
                return Err(WriteGroupError::Failed {
                    error: FilesError::from(error),
                });
            }
        }

        // Fallback path for single writes or unaligned/non-block-sized groups:
        // verify all preconditions upfront before publishing any bytes.
        for op in ops {
            let attrs = self
                .getattr(op.inode)
                .map_err(|e| WriteGroupError::Rejected {
                    inode: op.inode,
                    error: FilesError::from(e),
                })?;
            if let Some(pre) = op.precondition {
                pre.check(&attrs).map_err(|e| WriteGroupError::Rejected {
                    inode: op.inode,
                    error: e,
                })?;
            }
        }

        let mut written = Vec::with_capacity(ops.len());
        for op in ops {
            let res = if let Some(generation) = op.precondition.and_then(|p| p.expected_generation)
            {
                self.write_checked(op.inode, generation, op.offset, op.data)
            } else {
                self.write(op.inode, op.offset, op.data)
            };
            let count = res.map_err(|e| WriteGroupError::Failed {
                error: FilesError::from(e),
            })?;
            written.push(count);
        }
        Ok(written)
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesPropertyPort
    for FileSystem<M, B>
{
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.file_properties(inode).map_err(FilesError::from)
    }

    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        if changes.len() > MAX_PROPERTY_CHANGES {
            return Err(FilesError::resource("property patch exceeds limit"));
        }
        self.patch_file_properties(parent, name, condition, changes)
            .map_err(FilesError::from)
    }

    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        let (digest, meta) = self.metadata_for_version(inode, generation, change)?;
        Ok((digest.map(|id| id.0), meta))
    }
}

impl<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync> FilesTreePort for FileSystem<M, B> {
    fn tree_epoch(&self) -> FilesResult<u64> {
        self.live_epoch().map_err(FilesError::from)
    }

    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes> {
        if cancel.load(Ordering::Acquire) {
            return Err(FilesError::conflict("tree edit cancelled"));
        }
        let edit = fs::TreeEdit {
            source: fs::TreeEntry {
                parent: request.source.parent,
                name: &request.source.name,
                condition: request.source.condition,
            },
            target: fs::TreeEntry {
                parent: request.target.parent,
                name: &request.target.name,
                condition: request.target.condition,
            },
            epoch: request.epoch,
            recursive: request.recursive,
        };
        match request.kind {
            TreeEditKind::CopyTree => self.copy_tree(edit, cancel).map_err(FilesError::from),
            TreeEditKind::CopyDirectoryProperties => self
                .copy_directory_properties(edit)
                .map_err(FilesError::from),
            TreeEditKind::MoveTree => {
                self.rename_tree_condition(edit)?;
                let target_inode = self.lookup(request.target.parent, &request.target.name)?;
                self.getattr(target_inode).map_err(FilesError::from)
            }
        }
    }
}
