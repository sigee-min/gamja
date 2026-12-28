//! Persistent inode contract. Names are directory entries, never file handles.
pub mod routing;

use crate::wire::{NfsError, Result};
use contracts::files::{DirPage, FileAttributes, FileKind, FileSetAttributes, WriteGroupError};

/// All modifying operations must be persistent before returning success.
/// Implementations must confine inode resolution to this export and preserve opened
/// inode data after unlink until its final open reference is released.
/// Memory-only one-shot preparation. Drop publishes nothing; publish errors are never retried.
pub trait PreparedWriteBatch: Send {
    /// Authoritative attributes must be checked before append; check is pure and takes no state/I/O locks.
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> Result<Vec<usize>>;

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> WriteGroupResult {
        self.publish(check).map_err(WriteGroupError::failed)
    }
}

/// NFS-status instantiation of the single [`WriteGroupError`] contract.
pub type WriteGroupResult = std::result::Result<Vec<usize>, WriteGroupError<NfsError>>;

/// Attributes and optional immutable data from the same lookup.
pub struct ReadPreparation {
    pub attributes: FileAttributes,
    pub body: Option<Box<dyn contracts::shard::ReadBody>>,
}

/// Full persistent inode filesystem contract served by the NFSv4 server.
pub trait FileSystem: Send + Sync + 'static {
    fn export_id(&self) -> [u8; 16];
    fn fsid(&self, _inode: u64) -> Result<[u8; 16]> {
        Ok(self.export_id())
    }
    fn root(&self) -> u64;
    fn getattr(&self, inode: u64) -> Result<FileAttributes>;
    fn lookup(&self, directory: u64, name: &str) -> Result<u64>;
    fn parent(&self, inode: u64) -> Result<u64>;
    /// Cookies must be nonzero and stable for an unchanged directory; at most limit entries.
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage>;
    /// Single-snapshot directory listing that populates `DirEntry::attrs` when available.
    fn readdir_plus(&self, directory: u64, after_cookie: u64, limit: usize) -> Result<DirPage> {
        self.readdir(directory, after_cookie, limit)
    }
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> Result<u64>;
    fn remove(&self, directory: u64, name: &str) -> Result<()>;
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> Result<()>;
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> Result<usize>;
    /// A returned body must retain the same inode version through unlink and CLOSE.
    fn prepare_read(&self, _inode: u64) -> Option<Result<ReadPreparation>> {
        None
    }
    /// FILE_SYNC4 semantics: data and all modified filesystem metadata are stable on success.
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> Result<usize>;
    /// Supply the inode version authorized by the WRITE operation. A backend that approves a
    /// write must verify this version under its publication guard before any effects.
    fn write_checked(
        &self,
        inode: u64,
        _generation: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.write(inode, offset, input)
    }
    /// Optional native batch capacity. This read-only query must not publish filesystem changes.
    /// None or a limit < 2 keeps the single-write path.
    fn write_batch_limit(&self, _inode: u64) -> Option<Result<usize>> {
        None
    }
    /// Reserve receive-buffer capacity before allocation/consumption. None has no effects.
    /// The owned lease must remain alive until the corresponding allocation is dropped.
    fn reserve_write_buffer(&self, _inode: u64, _bytes: usize) -> Option<Result<Box<dyn Send>>> {
        None
    }
    fn prepare_write_batch<'a>(
        &self,
        _inode: u64,
        _writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        None
    }
    /// Pure owner check before consuming a peeked record, charged to the first owner's budget.
    fn can_group_writes(&self, _first: u64, _second: u64) -> bool {
        false
    }
    /// Memory-only preparation. A refusal or error may be re-dispatched independently.
    /// No data or metadata may be published before `publish_group`.
    fn prepare_write_group<'a>(
        &self,
        _writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn PreparedWriteBatch + 'a>>> {
        None
    }

    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> Result<()>;
    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()>;
    fn readlink(&self, inode: u64) -> Result<String>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> Result<()>;
    /// Backend may defer unlink reclamation while these references are held.
    fn open(&self, inode: u64) -> Result<()>;
    fn close(&self, inode: u64) -> Result<()>;
}
