#![forbid(unsafe_code)]
//! Read and write I/O implementation for [`ProjectedFilesAdapter`].

use super::{ProjectedFilesAdapter, STREAM_CHUNK_BYTES};
use crate::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FilesError, FilesNamespaceReadPort,
        FilesReadIoPort, FilesResult, FilesWriteIoPort, MAX_WRITE_GROUP_OPS, WriteGroupError,
        WriteOp, WriteSlice,
    },
    unified_view::{ProjectedInodeKind, ProjectionActor},
};
use std::io::{Cursor, Read, Write};

impl ProjectedFilesAdapter {
    pub(super) fn check_version_match(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<()> {
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation || attrs.change != change {
            return Err(FilesError::Conflict {
                message: "projected inode version changed".into(),
            });
        }
        Ok(())
    }
}

impl FilesReadIoPort for ProjectedFilesAdapter {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let mut cursor = Cursor::new(output);
        let len = cursor.get_ref().len() as u64;
        let read = self
            .port
            .read_range(
                &self.projection_id,
                inode,
                offset,
                len,
                ProjectionActor::new(&self.principal, &self.roles),
                &mut cursor,
            )
            .map_err(FilesError::from)?;
        Ok(read as usize)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.check_version_match(inode, generation, change)?;
        self.read(inode, offset, output)
    }

    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        if let Some((generation, change)) = version {
            self.check_version_match(inode, generation, change)?;
        }
        self.port
            .read_range(
                &self.projection_id,
                inode,
                offset,
                length,
                ProjectionActor::new(&self.principal, &self.roles),
                output,
            )
            .map_err(FilesError::from)
    }
}

impl FilesWriteIoPort for ProjectedFilesAdapter {
    fn commit(&self, inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        self.ensure_writable()?;
        let attrs = self.getattr(inode)?;
        if attrs.kind != FileKind::File {
            return Err(FilesError::IsDirectory);
        }
        Ok(())
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        self.ensure_writable()?;
        let written = self
            .port
            .write_overlay(
                &self.projection_id,
                inode,
                offset,
                input,
                ProjectionActor::new(&self.principal, &self.roles),
            )
            .map_err(FilesError::from)?;
        Ok(written as usize)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.ensure_writable()?;
        let attrs = self.getattr(inode)?;
        if attrs.generation != generation {
            return Err(FilesError::Stale);
        }
        self.write(inode, offset, input)
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        _application_metadata: &[u8],
        _properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        self.ensure_writable()?;
        self.verify_entry_condition(parent, name, condition)?;
        match self.lookup_inode(parent, name) {
            Ok(existing) => {
                if existing.kind != ProjectedInodeKind::File {
                    return Err(FilesError::IsDirectory);
                }
                self.port
                    .unlink_overlay(
                        &self.projection_id,
                        parent,
                        name,
                        &self.principal,
                        &self.roles,
                    )
                    .map_err(FilesError::from)?;
            }
            Err(FilesError::NotFound) => {}
            Err(err) => return Err(err),
        }
        let created = self
            .port
            .create_overlay_file(
                &self.projection_id,
                parent,
                name,
                0o644,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut offset = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let wrote = self
                .port
                .write_overlay(
                    &self.projection_id,
                    created.inode,
                    offset,
                    &buf[..n],
                    ProjectionActor::new(&self.principal, &self.roles),
                )
                .map_err(FilesError::from)?;
            offset = offset
                .checked_add(wrote)
                .ok_or_else(|| FilesError::invalid("projected file size overflow"))?;
        }
        self.getattr(created.inode)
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
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        if ops.len() > MAX_WRITE_GROUP_OPS {
            return Err(WriteGroupError::Failed {
                error: FilesError::invalid("write group exceeds MAX_WRITE_GROUP_OPS"),
            });
        }
        self.ensure_writable()
            .map_err(|error| WriteGroupError::Failed { error })?;
        for op in ops {
            let attrs = self
                .getattr(op.inode)
                .map_err(|error| WriteGroupError::Rejected {
                    inode: op.inode,
                    error,
                })?;
            if let Some(pre) = op.precondition {
                pre.check(&attrs)
                    .map_err(|error| WriteGroupError::Rejected {
                        inode: op.inode,
                        error,
                    })?;
            } else if attrs.kind == FileKind::Directory {
                return Err(WriteGroupError::Rejected {
                    inode: op.inode,
                    error: FilesError::IsDirectory,
                });
            }
        }
        let mut written = Vec::with_capacity(ops.len());
        for op in ops {
            let count = self
                .port
                .write_overlay(
                    &self.projection_id,
                    op.inode,
                    op.offset,
                    op.data,
                    ProjectionActor::new(&self.principal, &self.roles),
                )
                .map_err(|err| WriteGroupError::Failed {
                    error: FilesError::from(err),
                })?;
            written.push(count as usize);
        }
        Ok(written)
    }
}
