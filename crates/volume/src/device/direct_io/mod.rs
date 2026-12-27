//! Isolated physical I/O backend: Linux hard-cut `O_DIRECT` + `io_uring`, minimal positional
//! fallback on non-Linux hosts (macOS dev/test), plus 4 KiB-aligned buffers charged to `MemoryLease`.
#![deny(unsafe_code)]

mod aligned;
#[cfg(not(target_os = "linux"))]
mod fallback;
#[cfg(target_os = "linux")]
mod linux;
mod ops;
#[cfg(any(target_os = "linux", test))]
mod ring_wait;
#[cfg(test)]
mod tests;

use super::IoFile;
use crate::{PAGE_BYTES, Result};
use std::{fs::File, io, path::Path};

pub(crate) const DIRECT_ALIGN: usize = PAGE_BYTES;
pub(crate) const MAX_BATCH_OPS: usize = 64;
pub(crate) const BATCH_SUBMIT_ENTRY_BYTES: usize = platform::BATCH_SUBMIT_ENTRY_BYTES;

#[cfg(not(target_os = "linux"))]
use fallback as platform;
#[cfg(target_os = "linux")]
use linux as platform;

pub(crate) use aligned::{AlignedBuf, AlignedPage, AlignedPair, AlignedPool};
#[cfg(target_os = "linux")]
pub(crate) use aligned::{StagingWriter, is_aligned_range};
pub(crate) use ops::{BatchResults, DirectOp, DurableWrite, tear_write};

#[forbid(unsafe_code)]
pub(crate) fn verify_io_backend() -> Result<()> {
    platform::verify_io_backend()
}

/// Flags governing how [`open_device_file`] opens a backing file or block device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectOpenFlags {
    pub writable: bool,
    pub create_new: bool,
    pub block_excl: bool,
}

impl DirectOpenFlags {
    pub(crate) const fn read_only() -> Self {
        Self {
            writable: false,
            create_new: false,
            block_excl: false,
        }
    }

    pub(crate) const fn create_new() -> Self {
        Self {
            writable: true,
            create_new: true,
            block_excl: false,
        }
    }

    pub(crate) const fn open_existing(writable: bool, block_excl: bool) -> Self {
        Self {
            writable,
            create_new: false,
            block_excl,
        }
    }
}

#[forbid(unsafe_code)]
pub(crate) fn open_device_file(path: &Path, flags: DirectOpenFlags) -> Result<File> {
    platform::open_device_file(path, flags)
}

#[forbid(unsafe_code)]
pub(crate) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
    #[cfg(all(feature = "test-diagnostics", target_os = "linux"))]
    let _sync = ops
        .iter()
        .any(|op| matches!(op, DirectOp::Fsync { .. }))
        .then(|| crate::durability::start(crate::durability::Stage::SyncBatch));
    platform::submit_batch(ops)
}

pub(crate) fn submit_durable_chain(ops: &[DurableWrite<'_>]) -> io::Result<BatchResults> {
    #[cfg(all(feature = "test-diagnostics", target_os = "linux"))]
    let _sync = crate::durability::start(crate::durability::Stage::SyncBatch);
    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    if let Some(disk) = DISK.with_borrow(Clone::clone) {
        return ops::submit_durable_chain(ops, |file, at, bytes| {
            disk.stage(at, bytes)?;
            let n = platform::write_durable(file, at, bytes)?;
            disk.complete(at, n)?;
            Ok(n)
        });
    }
    ops::submit_durable_chain(ops, platform::write_durable)
}

#[forbid(unsafe_code)]
pub(crate) fn read_at(file: &IoFile, offset: u64, output: &mut [u8]) -> io::Result<usize> {
    platform::read_at(file, offset, output)
}

#[forbid(unsafe_code)]
pub(crate) fn write_at(file: &IoFile, offset: u64, input: &[u8]) -> io::Result<usize> {
    platform::write_at(file, offset, input)
}

#[cfg(all(feature = "test-fast-sync", not(debug_assertions)))]
compile_error!("test-fast-sync must never be enabled in release builds");

#[inline]
#[forbid(unsafe_code)]
pub(super) fn fast_sync_enabled() -> bool {
    #[cfg(any(test, feature = "test-fast-sync"))]
    {
        static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ENABLED
            .get_or_init(|| std::env::var_os(model::env::TEST_FAST_SYNC).is_some_and(|v| v == "1"))
    }
    #[cfg(not(any(test, feature = "test-fast-sync")))]
    {
        false
    }
}

#[forbid(unsafe_code)]
pub(crate) fn sync_file(file: &IoFile, datasync: bool) -> io::Result<()> {
    if fast_sync_enabled() {
        return Ok(());
    }
    #[cfg(feature = "test-diagnostics")]
    let _sync = crate::durability::start(crate::durability::Stage::DeviceSync);
    platform::sync_file(file, datasync)
}

#[cfg(test)]
#[forbid(unsafe_code)]
pub(crate) fn sync_raw_file(file: &File) -> io::Result<()> {
    if fast_sync_enabled() {
        return Ok(());
    }
    file.sync_all()
}

#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub trait JournalDisk {
    /// The write is volatile until the real ordered data-sync returns.
    fn stage(&self, offset: u64, bytes: &[u8]) -> io::Result<()>;
    fn complete(&self, offset: u64, written: usize) -> io::Result<()>;
}

#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
thread_local! {
    static DISK: std::cell::RefCell<Option<std::sync::Arc<dyn JournalDisk>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub fn with_journal_disk<T>(disk: std::sync::Arc<dyn JournalDisk>, run: impl FnOnce() -> T) -> T {
    struct Reset(Option<std::sync::Arc<dyn JournalDisk>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            DISK.set(self.0.take());
        }
    }
    let _reset = Reset(DISK.replace(Some(disk)));
    run()
}
