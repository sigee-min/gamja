//! Pure domain contracts for remote and local filesystem operations (`FilesPort`).
//!
//! Transport- and storage-agnostic POD types and segregated sub-ports shared by
//! `gamja-agent` (backed locally by `pool::Files`), `transport::FilesClient`,
//! `crates/nfs`, `crates/webdav`, and `gamja-console`.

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
    FilesHandlePort, FilesNamespaceReadPort, FilesNamespaceWritePort, FilesPropertyPort,
    FilesReadIoPort, FilesTreePort, FilesWriteIoPort,
};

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

#[cfg(test)]
mod tests;
