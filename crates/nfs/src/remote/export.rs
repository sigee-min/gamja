//! Single-export [`FileSystem`] implementation over `Arc<dyn FilesPort>`.

use crate::{
    filesystem::FileSystem,
    wire::{NfsError, Result},
};
use contracts::files::{
    DirPage, FileAttributes, FileKind, FileSetAttributes, FilesExportInfo, FilesPort, FilesResult,
    MAX_DIR_PAGE_LIMIT,
};
use model::DatasetId;
use std::sync::Arc;

/// Single-export `nfs::FileSystem` backed by `Arc<dyn contracts::files::FilesPort>`.
pub struct RemoteExport {
    port: Arc<dyn FilesPort>,
    info: FilesExportInfo,
}

impl RemoteExport {
    /// Query `export_info()` once and wrap `port` as an [`FileSystem`].
    pub fn new(port: Arc<dyn FilesPort>) -> FilesResult<Self> {
        let info = port.export_info()?;
        Ok(Self { port, info })
    }

    pub fn dataset(&self) -> DatasetId {
        self.info.dataset_id()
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
