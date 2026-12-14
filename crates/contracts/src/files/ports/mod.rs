#![forbid(unsafe_code)]
//! Independent capabilities composing [`super::FilesPort`].
//! Wrapping a read-only provider does not grant write access.
//!
//! ```compile_fail,E0277
//! use contracts::files::{FilesNamespaceReadPort, FilesReadIoPort, FilesWriteIoPort};
//! use std::sync::Arc;
//! fn read_only<T: FilesNamespaceReadPort + FilesReadIoPort>(files: Arc<T>) {
//!     FilesWriteIoPort::write(&files, 7, 0, b"data").unwrap();
//! }
//! ```

use super::{
    DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesExportInfo, FilesResult, NameDirPage, WriteGroupError, WriteOp, WriteSlice,
};
use std::io::{Read, Write};

fn stream_read_chunks<F>(
    offset: u64,
    length: u64,
    output: &mut dyn Write,
    mut read_chunk: F,
) -> FilesResult<u64>
where
    F: FnMut(u64, &mut [u8]) -> FilesResult<usize>,
{
    let mut buf = vec![0u8; 64 * 1024];
    let mut copied = 0u64;
    while copied < length {
        let want = (length - copied).min(buf.len() as u64) as usize;
        let pos = offset
            .checked_add(copied)
            .ok_or_else(|| FilesError::invalid("read stream offset overflow"))?;
        let read = read_chunk(pos, &mut buf[..want])?;
        if read == 0 {
            break;
        }
        output.write_all(&buf[..read])?;
        copied += read as u64;
    }
    Ok(copied)
}

fn write_slices_to_owned(ops: &[WriteSlice<'_>]) -> Vec<WriteOp> {
    ops.iter()
        .map(|op| WriteOp {
            inode: op.inode,
            offset: op.offset,
            data: op.data.to_vec(),
            precondition: op.precondition.cloned(),
        })
        .collect()
}

/// Read-only POSIX namespace and inode-metadata capability.
pub trait FilesNamespaceReadPort: Send + Sync {
    fn export_info(&self) -> FilesResult<FilesExportInfo>;
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes>;
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64>;
    fn parent(&self, inode: u64) -> FilesResult<u64>;
    /// Cookies are nonzero and stable for an unchanged directory; bounded by `limit`.
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage>;
    /// Single-snapshot directory listing that populates `DirEntry::attrs` when available.
    fn readdir_plus(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        self.readdir(directory, after_cookie, limit)
    }
    /// Bounded lexicographic directory listing for WebDAV / Console pagination.
    /// Directory version and all entry attributes are read from the same admitted snapshot.
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage>;
    fn readlink(&self, inode: u64) -> FilesResult<String>;
}

/// Mutating POSIX namespace and attribute-update capability.
pub trait FilesNamespaceWritePort: Send + Sync {
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64>;
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()>;
    fn remove_checked(
        &self,
        directory: u64,
        name: &str,
        condition: EntryCondition,
    ) -> FilesResult<()>;
    fn rename(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
    ) -> FilesResult<()>;
    fn rename_checked(
        &self,
        source_directory: u64,
        source: &str,
        target_directory: u64,
        target: &str,
        source_condition: EntryCondition,
        target_condition: EntryCondition,
    ) -> FilesResult<()>;
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()>;
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()>;
}

/// Open-handle reference tracking capability for deferred unlink reclamation.
pub trait FilesHandlePort: Send + Sync {
    fn open(&self, inode: u64) -> FilesResult<()>;
    fn close(&self, inode: u64) -> FilesResult<()>;
}

/// Read-only byte-range and streaming file I/O capability.
pub trait FilesReadIoPort: Send + Sync {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize>;
    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize>;
    /// Stream up to `length` bytes starting at `offset` into `output` in bounded 64 KiB chunks.
    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        stream_read_chunks(offset, length, output, |pos, chunk| match version {
            Some((generation, change)) => {
                Self::read_version(self, inode, generation, change, pos, chunk)
            }
            None => Self::read(self, inode, pos, chunk),
        })
    }
}

/// Durable write, version-checked write, streaming replace, `commit`, and write-group capability.
pub trait FilesWriteIoPort: Send + Sync {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()>;
    /// `FILE_SYNC4` semantics: data and metadata are durable on success.
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize>;
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize>;
    /// Atomic streaming file creation or conditional replacement (Console / WebDAV).
    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes>;
    /// Atomic `FILE_SYNC4` multi-write batch with per-inode precondition verification.
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError>;
    /// Borrowed zero-copy variant of [`FilesWriteIoPort::write_group`].
    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let owned = write_slices_to_owned(ops);
        Self::write_group(self, &owned)
    }
}
