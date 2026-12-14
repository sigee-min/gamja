//! Pure domain contracts for remote and local filesystem operations (`FilesPort`).
//!
//! Transport- and storage-agnostic POD types and segregated sub-ports shared by
//! `gamja-agent` (backed locally by `pool::Files`), `transport::FilesClient`,
//! `crates/nfs`, `crates/webdav`, and `gamja-console`.

mod delegate;
mod error;
pub mod ports;
mod types;

pub use crate::FileProperty;
pub use error::{FilesError, FilesResult, WriteGroupError};
pub use types::{
    DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileSetAttributes, FileTime,
    FilesExportInfo, INODE_BITS, LOCAL_INODE_MAX, MAX_DIR_PAGE_LIMIT, MAX_PROPERTY_CHANGES,
    MAX_PROPERTY_NAME_BYTES, MAX_PROPERTY_NAMESPACE_BYTES, MAX_WRITE_GROUP_OPS, NameDirPage,
    PropertyChange, ROOT_INODE, TreeEditKind, TreeEditRequest, TreeEntrySpec, WriteOp,
    WritePrecondition, WriteSlice,
};

pub use ports::{
    FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesReadIoPort,
    FilesWriteIoPort,
};
use std::sync::{Arc, atomic::AtomicBool};

/// Extended properties and versioned application-metadata sub-port.
pub trait FilesPropertyPort: Send + Sync {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>>;
    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes>;
    fn metadata_for_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)>;
}

/// Directory-tree epoch and atomic collection-edit transaction sub-port.
pub trait FilesTreePort: Send + Sync {
    fn tree_epoch(&self) -> FilesResult<u64>;
    fn tree_edit(
        &self,
        request: &TreeEditRequest,
        cancel: &AtomicBool,
    ) -> FilesResult<FileAttributes>;
}

/// Synchronous filesystem port shared across local `pool::Files` and remote `/v1/files*` RPC.
///
/// Mutations are durable on success. No DB transactions or host paths cross this boundary.
pub trait FilesPort:
    FilesNamespaceReadPort
    + FilesNamespaceWritePort
    + FilesHandlePort
    + FilesReadIoPort
    + FilesWriteIoPort
    + FilesPropertyPort
    + FilesTreePort
{
}

impl<
    T: FilesNamespaceReadPort
        + FilesNamespaceWritePort
        + FilesHandlePort
        + FilesReadIoPort
        + FilesWriteIoPort
        + FilesPropertyPort
        + FilesTreePort
        + ?Sized,
> FilesPort for T
{
}

impl<T: FilesNamespaceReadPort + ?Sized> FilesNamespaceReadPort for Arc<T> {
    crate::delegate_files_namespace_read_port!(self => **self; all);
}

impl<T: FilesNamespaceWritePort + ?Sized> FilesNamespaceWritePort for Arc<T> {
    crate::delegate_files_namespace_write_port!(self => **self; all);
}

impl<T: FilesHandlePort + ?Sized> FilesHandlePort for Arc<T> {
    crate::delegate_files_handle_port!(self => **self; all);
}

impl<T: FilesReadIoPort + ?Sized> FilesReadIoPort for Arc<T> {
    crate::delegate_files_read_io_port!(self => **self; all);
}

impl<T: FilesWriteIoPort + ?Sized> FilesWriteIoPort for Arc<T> {
    crate::delegate_files_write_io_port!(self => **self; all);
}

impl<T: FilesPropertyPort + ?Sized> FilesPropertyPort for Arc<T> {
    crate::delegate_files_property_port!(self => **self; all);
}

impl<T: FilesTreePort + ?Sized> FilesTreePort for Arc<T> {
    crate::delegate_files_tree_port!(self => **self; all);
}

#[cfg(test)]
mod tests;
