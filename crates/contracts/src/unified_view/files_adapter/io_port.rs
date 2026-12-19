#![forbid(unsafe_code)]
//! Read and write I/O implementation for [`ProjectedFilesAdapter`].

use super::{ProjectedFilesAdapter, STREAM_CHUNK_BYTES};
use crate::{
    FileProperty,
    files::{
        EntryCondition, FileAttributes, FileKind, FilesError, FilesNamespaceReadPort,
        FilesReadIoPort, FilesResult, FilesWriteIoPort, WriteGroupError, WriteOp, WriteSlice,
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
        WriteSlice::with_ops(ops, |slices| self.write_group_slices(slices))
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        WriteSlice::check_len(ops.len())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        branch::BranchId,
        files::{MAX_WRITE_GROUP_OPS, WritePrecondition},
        unified_view::{
            CreateProjectionReq, DeleteProjectionReq, ProjectedDirPage, ProjectedInode,
            ProjectionId, ProjectionMode, ProjectionPort, ProjectionRbacScope, ProjectionRef,
            ProjectionSource,
        },
    };
    use parking_lot::Mutex;
    use std::sync::Arc;

    #[derive(Default)]
    struct StubProjection(Mutex<Vec<(u64, u64, Vec<u8>)>>, Mutex<usize>);

    impl ProjectionPort for StubProjection {
        fn create_projection(&self, _: &CreateProjectionReq) -> model::Result<ProjectionRef> {
            Err(model::Error::NotFound)
        }
        fn get_projection(&self, id: &ProjectionId) -> model::Result<ProjectionRef> {
            *self.1.lock() += 1;
            Ok(ProjectionRef {
                projection_id: id.clone(),
                export_path: "/p".into(),
                source: ProjectionSource::S3Bucket {
                    bucket: "b".into(),
                    prefix: String::new(),
                },
                mode: ProjectionMode::CowBranchOverlay {
                    branch_id: BranchId::parse("feat").unwrap(),
                },
                rbac: ProjectionRbacScope {
                    owner_principal: "owner".into(),
                    allowed_principals: vec![],
                    allow_read_roles: vec![],
                    allow_write_roles: vec![],
                    read_only_for_non_owners: true,
                },
                file_count: 1,
                dir_count: 1,
                total_bytes: 0,
                copied_bytes: 0,
                created_at_ms: 0,
            })
        }
        fn list_projections(&self) -> model::Result<Vec<ProjectionRef>> {
            Err(model::Error::NotFound)
        }
        fn delete_projection(&self, _: &DeleteProjectionReq) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
        fn getattr(
            &self,
            _: &ProjectionId,
            inode: u64,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedInode> {
            Ok(ProjectedInode {
                inode,
                parent_inode: 1,
                name: "f".into(),
                full_path: "/f".into(),
                kind: ProjectedInodeKind::File,
                size_bytes: 0,
                mode: 0o644,
                mtime_secs: 0,
                spans: vec![],
            })
        }
        fn lookup(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(model::Error::NotFound)
        }
        fn readdir(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: &[String],
        ) -> model::Result<Vec<ProjectedInode>> {
            Err(model::Error::NotFound)
        }
        fn readdir_page(
            &self,
            _: &ProjectionId,
            _: u64,
            _: Option<&str>,
            _: usize,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedDirPage> {
            Err(model::Error::NotFound)
        }
        fn read_range(
            &self,
            _: &ProjectionId,
            _: u64,
            _: u64,
            _: u64,
            _: ProjectionActor<'_>,
            _: &mut dyn Write,
        ) -> model::Result<u64> {
            Err(model::Error::NotFound)
        }
        fn write_overlay(
            &self,
            _: &ProjectionId,
            inode: u64,
            offset: u64,
            data: &[u8],
            _: ProjectionActor<'_>,
        ) -> model::Result<u64> {
            self.0.lock().push((inode, offset, data.to_vec()));
            Ok(data.len() as u64)
        }
        fn create_overlay_file(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: u32,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(model::Error::NotFound)
        }
        fn mkdir_overlay(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: u32,
            _: &str,
            _: &[String],
        ) -> model::Result<ProjectedInode> {
            Err(model::Error::NotFound)
        }
        fn unlink_overlay(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: &str,
            _: &[String],
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
        fn rename_overlay(
            &self,
            _: &ProjectionId,
            _: u64,
            _: &str,
            _: u64,
            _: &str,
            _: ProjectionActor<'_>,
        ) -> model::Result<()> {
            Err(model::Error::NotFound)
        }
    }

    #[test]
    fn projected_write_group_bounds_offsets_and_precondition() {
        let stub = Arc::new(StubProjection::default());
        let adapter = ProjectedFilesAdapter::new(
            stub.clone(),
            ProjectionId::parse("proj").unwrap(),
            "owner",
            vec![],
        );
        let mk = |n: usize, expected_gen: Option<u64>| -> Vec<WriteOp> {
            (0..n)
                .map(|i| WriteOp {
                    inode: 2,
                    offset: i as u64 * 13,
                    data: vec![i as u8 + 1; 2],
                    precondition: expected_gen.map(|g| WritePrecondition {
                        expected_generation: Some(g),
                        ..Default::default()
                    }),
                })
                .collect()
        };

        assert!(adapter.write_group(&mk(0, None)).unwrap().is_empty());
        assert_eq!(*stub.1.lock(), 0);
        let err = adapter
            .write_group(&mk(MAX_WRITE_GROUP_OPS + 1, None))
            .unwrap_err();
        assert!(matches!(
            err,
            WriteGroupError::Failed {
                error: FilesError::Invalid { .. }
            }
        ));
        assert_eq!(*stub.1.lock(), 0);
        assert!(stub.0.lock().is_empty());

        for n in [1, MAX_WRITE_GROUP_OPS] {
            stub.0.lock().clear();
            assert_eq!(adapter.write_group(&mk(n, Some(1))).unwrap(), vec![2; n]);
            let recorded = stub.0.lock();
            assert_eq!(recorded.len(), n);
            assert!(
                recorded
                    .iter()
                    .enumerate()
                    .all(|(i, (_, off, _))| *off == i as u64 * 13)
            );
        }

        stub.0.lock().clear();
        let err = adapter.write_group(&mk(2, Some(999))).unwrap_err();
        assert!(matches!(
            err,
            WriteGroupError::Rejected {
                inode: 2,
                error: FilesError::Stale
            }
        ));
        assert!(stub.0.lock().is_empty());
    }
}
