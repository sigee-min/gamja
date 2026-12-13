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

#[cfg(test)]
pub(crate) use aligned::StagedAllocObserver;
pub(crate) use aligned::{AlignedBuf, AlignedPage, AlignedPair, AlignedPool};
#[cfg(any(target_os = "linux", test))]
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

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct BatchFailure {
    pub index: usize,
    pub completion: rustix::io::Errno,
    pub wait_error: Option<rustix::io::Errno>,
}

#[cfg(test)]
thread_local! {
    pub(crate) static CANCEL_LINKED_SQES: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
    // Inject a device failure after executing the durable prefix.
    pub(crate) static FAIL_AT: std::cell::Cell<Option<BatchFailure>> =
        const { std::cell::Cell::new(None) };
}

#[forbid(unsafe_code)]
pub(crate) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
    #[cfg(test)]
    if CANCEL_LINKED_SQES.get() && ops.len() > 1 {
        let codes = [-rustix::io::Errno::CANCELED.raw_os_error(); MAX_BATCH_OPS];
        return tests::ring_wait_tests::cancel_after_wait_error(
            &codes[..ops.len()],
            0,
            rustix::io::Errno::IO,
        );
    }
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
    #[cfg(test)]
    if let Some(BatchFailure {
        index,
        completion,
        wait_error,
    }) = FAIL_AT.get()
    {
        let prefix = ops::submit_durable_chain(&ops[..index], platform::write_durable)?;
        let mut codes = [-rustix::io::Errno::CANCELED.raw_os_error(); MAX_BATCH_OPS];
        for (idx, code) in codes[..index].iter_mut().enumerate() {
            *code = prefix.result(idx)? as i32;
        }
        codes[index] = -completion.raw_os_error();
        if let Some(error) = wait_error {
            return tests::ring_wait_tests::cancel_after_wait_error(
                &codes[..ops.len()],
                index,
                error,
            );
        }
        return Ok(BatchResults::new(codes, ops.len()));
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
