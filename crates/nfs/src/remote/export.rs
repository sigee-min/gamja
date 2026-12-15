//! Single-export [`FileSystem`] implementation over `Arc<dyn FilesPort>`.

use crate::{
    filesystem::{FileSystem, PreparedWriteBatch, WriteGroupResult},
    wire::{NfsError, Result},
};
use contracts::files::{
    DirPage, FileAttributes, FileKind, FileSetAttributes, FilesExportInfo, FilesPort,
    MAX_DIR_PAGE_LIMIT, MAX_WRITE_GROUP_OPS, WriteGroupError, WritePrecondition, WriteSlice,
};
use model::DatasetId;
use std::{collections::BTreeMap, sync::Arc};

/// Single-export `nfs::FileSystem` backed by `Arc<dyn contracts::files::FilesPort>`.
pub struct RemoteExport {
    port: Arc<dyn FilesPort>,
    info: FilesExportInfo,
}

impl RemoteExport {
    /// Query `export_info()` once and wrap `port` as an [`FileSystem`].
    pub fn new(port: Arc<dyn FilesPort>) -> Result<Self> {
        let info = port.export_info()?;
        Ok(Self { port, info })
    }

    pub fn info(&self) -> FilesExportInfo {
        self.info
    }

    pub fn dataset(&self) -> DatasetId {
        self.info.dataset_id()
    }

    pub fn port(&self) -> &Arc<dyn FilesPort> {
        &self.port
    }
}

struct RemotePreparedWriteGroup<'a> {
    port: Arc<dyn FilesPort>,
    ops: [(u64, u64, &'a [u8]); MAX_WRITE_GROUP_OPS],
    len: usize,
}

impl PreparedWriteBatch for RemotePreparedWriteGroup<'_> {
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> Result<Vec<usize>> {
        self.publish_group(check)
            .map_err(WriteGroupError::into_error)
    }

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> WriteGroupResult {
        // Verify caller-supplied attribute checks per unique inode before dispatching the
        // remote write_group_slices, and bind each WriteSlice's expected_generation so the owner
        // re-checks freshness atomically under its publication guard.
        let ops = &self.ops[..self.len];
        let mut preconditions: BTreeMap<u64, WritePrecondition> = BTreeMap::new();
        for &(inode, _, _) in ops {
            if preconditions.contains_key(&inode) {
                continue;
            }
            let attrs = self
                .port
                .getattr(inode)
                .map_err(|e| WriteGroupError::Rejected {
                    inode,
                    error: e.into(),
                })?;
            check(&attrs).map_err(|error| WriteGroupError::Rejected { inode, error })?;
            preconditions.insert(
                inode,
                WritePrecondition {
                    expected_generation: Some(attrs.generation),
                    require_regular_file: true,
                    caller_uid: None,
                    caller_gids: Vec::new(),
                },
            );
        }
        let mut wire_ops = [WriteSlice {
            inode: 0,
            offset: 0,
            data: &[],
            precondition: None,
        }; MAX_WRITE_GROUP_OPS];
        for (dst, &(inode, offset, data)) in wire_ops.iter_mut().zip(ops) {
            *dst = WriteSlice {
                inode,
                offset,
                data,
                precondition: preconditions.get(&inode),
            };
        }
        self.port
            .write_group_slices(&wire_ops[..self.len])
            .map_err(|failure| failure.map_error(NfsError::from))
    }
}

impl FileSystem for RemoteExport {
    fn export_id(&self) -> [u8; 16] {
        self.info.export_id
    }

    fn root(&self) -> u64 {
        self.info.root
    }

    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        self.port
            .getattr(inode)
            .map_err(|e| NfsError::from_operation("getattr", e))
    }

    fn lookup(&self, directory: u64, name: &str) -> Result<u64> {
        self.port.lookup(directory, name).map_err(NfsError::from)
    }

    fn parent(&self, inode: u64) -> Result<u64> {
        self.port.parent(inode).map_err(NfsError::from)
    }

    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        self.port
            .readdir(directory, after_cookie, limit.min(MAX_DIR_PAGE_LIMIT))
            .map_err(NfsError::from)
    }

    fn readdir_plus(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        self.port
            .readdir_plus(directory, after_cookie, limit.min(MAX_DIR_PAGE_LIMIT))
            .map_err(NfsError::from)
    }

    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64> {
        self.port
            .create(directory, name, kind, attributes, exclusive_verifier)
            .map_err(NfsError::from)
    }

    fn remove(&self, directory: u64, name: &str) -> Result<()> {
        self.port.remove(directory, name).map_err(NfsError::from)
    }

    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> Result<()> {
        self.port
            .rename(source_directory, source, target_directory, target)
            .map_err(NfsError::from)
    }

    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize> {
        self.port
            .read(inode, offset, output)
            .map_err(NfsError::from)
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize> {
        self.port
            .write(inode, offset, input)
            .map_err(NfsError::from)
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.port
            .write_checked(inode, generation, change, offset, input)
            .map_err(NfsError::from)
    }

    fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        let ops = [
            WriteSlice {
                inode,
                offset: first_offset,
                data: first,
                precondition: None,
            },
            WriteSlice {
                inode,
                offset: second_offset,
                data: second,
                precondition: None,
            },
        ];
        Some(
            self.port
                .write_group_slices(&ops)
                .map_err(|err| NfsError::from(err.into_error()))
                .and_then(|counts| {
                    counts
                        .try_into()
                        .map_err(|_| NfsError(crate::wire::SERVERFAULT))
                }),
        )
    }

    fn write_batch_limit(&self, _inode: u64) -> Option<Result<usize>> {
        self.info
            .write_batch_limit
            .map(|limit| Ok(limit.min(MAX_WRITE_GROUP_OPS)))
    }

    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        if writes.is_empty() || writes.len() > MAX_WRITE_GROUP_OPS {
            return None;
        }
        let mut ops = [WriteSlice {
            inode: 0,
            offset: 0,
            data: &[],
            precondition: None,
        }; MAX_WRITE_GROUP_OPS];
        for (dst, &(offset, data)) in ops.iter_mut().zip(writes) {
            *dst = WriteSlice {
                inode,
                offset,
                data,
                precondition: None,
            };
        }
        Some(
            self.port
                .write_group_slices(&ops[..writes.len()])
                .map_err(|err| NfsError::from(err.into_error())),
        )
    }

    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        if writes.is_empty() || writes.len() > MAX_WRITE_GROUP_OPS {
            return None;
        }
        let mut ops = [(0, 0, &[][..]); MAX_WRITE_GROUP_OPS];
        for (dst, &(offset, data)) in ops.iter_mut().zip(writes) {
            *dst = (inode, offset, data);
        }
        Some(Ok(Box::new(RemotePreparedWriteGroup {
            port: self.port.clone(),
            ops,
            len: writes.len(),
        }) as Box<dyn PreparedWriteBatch + 'a>))
    }

    fn can_group_writes(&self, _first: u64, _second: u64) -> bool {
        self.info.write_batch_limit.is_some()
    }

    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        if writes.is_empty() || writes.len() > MAX_WRITE_GROUP_OPS {
            return None;
        }
        let mut ops = [(0, 0, &[][..]); MAX_WRITE_GROUP_OPS];
        ops[..writes.len()].copy_from_slice(writes);
        Some(Ok(Box::new(RemotePreparedWriteGroup {
            port: self.port.clone(),
            ops,
            len: writes.len(),
        }) as Box<dyn PreparedWriteBatch + 'a>))
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()> {
        self.port.setattr(inode, attributes).map_err(NfsError::from)
    }

    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.port
            .commit(inode, offset, count)
            .map_err(NfsError::from)
    }

    fn readlink(&self, inode: u64) -> Result<String> {
        self.port.readlink(inode).map_err(NfsError::from)
    }

    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()> {
        self.port
            .link(inode, directory, name)
            .map_err(NfsError::from)
    }

    fn open(&self, inode: u64) -> Result<()> {
        self.port.open(inode).map_err(NfsError::from)
    }

    fn close(&self, inode: u64) -> Result<()> {
        self.port.close(inode).map_err(NfsError::from)
    }
}
