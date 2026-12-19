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
    FilesExportInfo, FilesResult, NameDirPage, PropertyChange, TreeEditRequest, WriteGroupError,
    WriteOp, WriteSlice,
};
use std::{
    io::{Read, Write},
    sync::{Arc, atomic::AtomicBool},
};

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

impl From<FilesError> for WriteGroupError {
    fn from(error: FilesError) -> Self {
        Self::failed(error)
    }
}

// The trait gets the original signatures, docs and default bodies verbatim.
macro_rules! declare {
    ($(#[$doc:meta])* pub trait $port:ident $methods:tt) => {
        $(#[$doc])*
        pub trait $port: Send + Sync $methods
    };
}

/// Implement filesystem capabilities on a wrapper. The target expression
/// returns a reference and may use `?` to resolve a provider or enforce policy.
/// Generic wrappers require only the corresponding capability on the inner type.
/// Use `except` for whole handwritten impls. A guard runs before target access
/// on forwarded methods only. Handwritten overrides own their policy.
#[macro_export]
macro_rules! forward_files {
    ($wrapper:ident $(<$inner:ident $(: ?$bound:ident)?>)?, $this:ident => $target:expr;
        $(except [$($skip:ident),+];)?
        $(guard $policy:tt)?
        $(fn $custom:ident $args:tt -> $ret:ty $body:block)*
    ) => {
        const _: () = {
            use $crate::files::*;
            use ::std::{io::{Read, Write}, result::Result, sync::atomic::AtomicBool};

            macro_rules! method {
                $(($custom, $default:item) => { fn $custom $args -> $ret $body };)*
                ($name:ident, $default:item) => { $default };
            }
            macro_rules! visit {
                $($( (#[$doc:meta] pub trait $skip $methods:tt) => {}; )+)?
                (#[$doc:meta] pub trait $port:ident $methods:tt) => {
                    impl $(<$inner: $port $(+ ?$bound)?>)? $port for $wrapper $(<$inner>)? {
                        $crate::forward_files!(@methods $port $this ($target)
                            [$($policy)?] $methods);
                    }
                };
            }
            $crate::forward_files!(@each visit);
        };
    };
    // Ignore the terminating semicolon or default body and always dispatch to the target.
    (@methods $port:ident $this:ident ($target:expr) $policy:tt {
        $($(#[$attr:meta])* fn $name:ident(&self $(, $arg:ident: $ty:ty)* $(,)?)
            -> $result:ident<$($value:ty),+> $end:tt)*
    }) => {
        $(method!($name, fn $name(&$this, $($arg: $ty),*) -> $result<$($value),+> {
            $crate::forward_files!(@check $policy $name);
            $port::$name($target, $($arg),*)
        });)*
    };
    (@check [] $name:ident) => {};
    (@check [($check:expr)] $name:ident) => { $check? };
    // No fallback: an explicit policy must cover every forwarded method.
    (@check [{ $([$($guarded:ident),+] => $check:block)+ }] $name:ident) => {
        macro_rules! check {
            $($(($guarded) => { $check };)+)+
        }
        check!($name);
    };
    (@each $visit:ident) => {
        $visit! {
            /// Read-only POSIX namespace and inode-metadata capability.
            pub trait FilesNamespaceReadPort {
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
        }

        $visit! {
            /// Mutating POSIX namespace and attribute-update capability.
            pub trait FilesNamespaceWritePort {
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
        }

        $visit! {
            /// Open-handle reference tracking capability for deferred unlink reclamation.
            pub trait FilesHandlePort {
                fn open(&self, inode: u64) -> FilesResult<()>;
                fn close(&self, inode: u64) -> FilesResult<()>;
            }
        }

        $visit! {
            /// Read-only byte-range and streaming file I/O capability.
            pub trait FilesReadIoPort {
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
        }

        $visit! {
            /// Durable write, version-checked write, streaming replace, `commit`, and write-group capability.
            pub trait FilesWriteIoPort {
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
                fn write_group(&self, ops: &[WriteOp]) -> Result<Vec<usize>, WriteGroupError>;
                /// Borrowed zero-copy variant of [`FilesWriteIoPort::write_group`].
                fn write_group_slices(
                    &self,
                    ops: &[WriteSlice<'_>],
                ) -> Result<Vec<usize>, WriteGroupError> {
                    WriteSlice::check_len(ops.len())?;
                    let owned: Vec<WriteOp> = ops
                        .iter()
                        .map(|op| WriteOp {
                            inode: op.inode,
                            offset: op.offset,
                            data: op.data.to_vec(),
                            precondition: op.precondition.cloned(),
                        })
                        .collect();
                    Self::write_group(self, &owned)
                }
            }
        }

        $visit! {
            /// Extended properties and versioned application-metadata sub-port.
            pub trait FilesPropertyPort {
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
        }

        $visit! {
            /// Directory-tree epoch and atomic collection-edit transaction sub-port.
            pub trait FilesTreePort {
                fn tree_epoch(&self) -> FilesResult<u64>;
                fn tree_edit(
                    &self,
                    request: &TreeEditRequest,
                    cancel: &AtomicBool,
                ) -> FilesResult<FileAttributes>;
            }
        }
    };
}

crate::forward_files!(@each declare);
crate::forward_files!(Arc<T: ?Sized>, self => &**self;);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::{MAX_WRITE_GROUP_OPS, WritePrecondition};
    use std::sync::atomic::AtomicUsize;

    struct OwnedOnly(AtomicUsize);
    impl FilesWriteIoPort for OwnedOnly {
        fn commit(&self, _: u64, _: u64, _: u32) -> FilesResult<()> {
            Err(FilesError::ReadOnly)
        }
        fn write(&self, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn write_checked(&self, _: u64, _: u64, _: u64, _: u64, _: &[u8]) -> FilesResult<usize> {
            Err(FilesError::ReadOnly)
        }
        fn replace_file(
            &self,
            _: u64,
            _: &str,
            _: EntryCondition,
            _: &[u8],
            _: Option<&[FileProperty]>,
            _: &mut dyn Read,
        ) -> FilesResult<FileAttributes> {
            Err(FilesError::ReadOnly)
        }
        fn write_group(&self, ops: &[WriteOp]) -> Result<Vec<usize>, WriteGroupError> {
            self.0
                .fetch_add(ops.len(), std::sync::atomic::Ordering::SeqCst);
            Ok(ops.iter().map(|op| op.data.len()).collect())
        }
    }

    fn mk_ops(n: usize) -> Vec<WriteOp> {
        (0..n)
            .map(|i| WriteOp {
                inode: 10 + i as u64,
                offset: i as u64 * 17,
                data: vec![i as u8; 1 + (i % 5)],
                precondition: (i % 2 == 1).then(|| WritePrecondition {
                    expected_generation: Some(i as u64),
                    ..Default::default()
                }),
            })
            .collect()
    }

    #[test]
    fn write_slice_bounds_zero_copy_and_fallback() {
        for n in [0, 1, MAX_WRITE_GROUP_OPS] {
            let ops = mk_ops(n);
            let got = WriteSlice::with_ops(&ops, |slices| {
                assert_eq!(slices.len(), n);
                for (s, op) in slices.iter().zip(&ops) {
                    assert_eq!((s.inode, s.offset), (op.inode, op.offset));
                    assert!(std::ptr::eq(s.data, op.data.as_slice()));
                    assert_eq!(
                        s.precondition.map(std::ptr::from_ref),
                        op.precondition.as_ref().map(std::ptr::from_ref)
                    );
                }
                Ok(n)
            });
            assert_eq!(got.unwrap(), n);
        }

        let oversize = mk_ops(MAX_WRITE_GROUP_OPS + 1);
        let mut called = false;
        let err = WriteSlice::with_ops(&oversize, |_| {
            called = true;
            Ok(())
        })
        .unwrap_err();
        assert!(!called);
        assert!(matches!(
            err,
            WriteGroupError::Failed {
                error: FilesError::Invalid { .. }
            }
        ));

        let port = OwnedOnly(AtomicUsize::new(0));
        let slices17: Vec<_> = oversize
            .iter()
            .map(|op| WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            })
            .collect();
        let err = port.write_group_slices(&slices17).unwrap_err();
        assert_eq!(port.0.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(matches!(
            err,
            WriteGroupError::Failed {
                error: FilesError::Invalid { .. }
            }
        ));
        assert_eq!(port.write_group_slices(&slices17[..2]).unwrap(), vec![1, 2]);
        assert_eq!(port.0.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
