//! Persistent file handle with optional shared device-queue admission and drop-time flock release.

use super::{
    scheduler::{DeviceIoStats, DeviceQueue, IoDomain, IoLimits, IoOp},
    trace::{JournalPhase, JournalTrace, journal_phase_probe_enabled},
};
use crate::Result;
use std::{fs::File, io, ops::Deref, sync::Arc};

#[cfg(unix)]
fn backing_id(file: &File) -> Option<u64> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let metadata = file.metadata().ok()?;
    Some(if metadata.file_type().is_block_device() {
        metadata.rdev()
    } else {
        metadata.dev()
    })
}

#[cfg(not(unix))]
fn backing_id(_file: &File) -> Option<u64> {
    None
}

fn domain(dev: Option<u64>) -> IoDomain {
    #[cfg(target_os = "linux")]
    if let Some(device) = crate::device::backing::linux_device(dev) {
        return device.domain;
    }
    dev.map_or(IoDomain::Unknown, IoDomain::DeviceId)
}

struct UnlockOnDrop(Arc<File>);

impl Drop for UnlockOnDrop {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Persistent handle with optional shared queue admission. Activation is visible to cached clones.
pub(crate) struct IoFile {
    file: Arc<File>,
    pub(super) queue: Arc<DeviceQueue>,
    lock_guard: Option<Arc<UnlockOnDrop>>,
    window: Option<(u64, u64)>,
    #[cfg(any(target_os = "linux", test))]
    backing_id: Option<u64>,
}

impl IoFile {
    /// Classify only the enclosed durable I/O.
    pub(crate) fn observe_journal_phase<T>(
        &self,
        phase: JournalPhase,
        io: impl FnOnce() -> T,
    ) -> T {
        if !journal_phase_probe_enabled() {
            return io();
        }
        JournalTrace {
            phase,
            commit_stage: None,
        }
        .observe(io)
    }

    pub fn new(file: File) -> Self {
        let backing_id = backing_id(&file);
        Self::with_backing_id(file, backing_id)
    }

    pub(super) fn with_backing_id(file: File, backing_id: Option<u64>) -> Self {
        Self {
            file: Arc::new(file),
            queue: DeviceQueue::for_domain(domain(backing_id)),
            lock_guard: None,
            window: None,
            #[cfg(any(target_os = "linux", test))]
            backing_id,
        }
    }

    pub(crate) fn with_window(&self, base_offset: u64, window_len: u64) -> Result<Self> {
        if window_len == 0 || base_offset.checked_add(window_len).is_none() {
            return Err(crate::Error::InvalidArgument(
                "IoFile window bounds must be non-empty and not overflow".into(),
            ));
        }
        Ok(Self {
            file: Arc::clone(&self.file),
            queue: Arc::clone(&self.queue),
            lock_guard: self.lock_guard.clone(),
            window: Some((base_offset, window_len)),
            #[cfg(any(target_os = "linux", test))]
            backing_id: self.backing_id,
        })
    }

    pub(crate) fn window(&self) -> Option<(u64, u64)> {
        self.window
    }

    pub(crate) fn check_window(&self, offset: u64, len: usize) -> io::Result<()> {
        let Some((_, window_len)) = self.window else {
            return Ok(());
        };
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "window offset overflow"))?;
        if end > window_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "I/O range exceeds IoFile window",
            ));
        }
        Ok(())
    }

    pub(crate) fn translate_range(&self, offset: u64, len: usize) -> io::Result<u64> {
        self.check_window(offset, len)?;
        let Some((base, _)) = self.window else {
            return Ok(offset);
        };
        base.checked_add(offset)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "physical offset overflow"))
    }

    pub(crate) fn mark_locked(&mut self) {
        if self.lock_guard.is_none() {
            self.lock_guard = Some(Arc::new(UnlockOnDrop(Arc::clone(&self.file))));
        }
    }

    pub(crate) fn stable_backing_id(&self) -> Option<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = self.file.metadata().ok()?;
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::FileTypeExt;
                if metadata.file_type().is_block_device() {
                    let device = crate::device::backing::linux_device(self.backing_id)?;
                    if device.domain == self.queue.domain() {
                        return device.stable_id();
                    }
                    return None;
                }
            }
            if metadata.is_file() {
                return Some(format!(
                    "file-{:016x}-{:016x}",
                    metadata.dev(),
                    metadata.ino()
                ));
            }
        }
        None
    }

    pub fn enable_queue(&self, limits: IoLimits) -> Result<()> {
        self.queue.enable(limits)
    }

    pub(crate) fn queue_stats(&self) -> Option<DeviceIoStats> {
        self.queue.stats()
    }

    #[cfg(test)]
    pub(crate) fn isolate_queue_for_test(&mut self, transfer: usize) -> Result<()> {
        self.isolate_queue_with_depth_for_test(1, transfer)
    }

    #[cfg(test)]
    pub(crate) fn isolate_queue_with_depth_for_test(
        &mut self,
        depth: usize,
        transfer: usize,
    ) -> Result<()> {
        let queue = Arc::new(DeviceQueue::new_for_test(self.queue.domain()));
        queue.enable(IoLimits::new(depth, transfer)?)?;
        self.queue = queue;
        Ok(())
    }

    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn reserve_staging(&self, bytes: usize) -> super::scheduler::StagingReservation<'_> {
        self.queue.reserve_staging(bytes)
    }

    #[cfg(test)]
    pub(crate) fn staging_bytes(&self) -> usize {
        self.queue.staging_bytes()
    }

    #[cfg(test)]
    pub(crate) fn peak_staging_bytes(&self) -> usize {
        self.queue.peak_staging_bytes()
    }

    #[cfg(test)]
    pub(crate) fn staged_alloc_observer(&self) -> crate::device::direct_io::StagedAllocObserver {
        self.queue.staged_alloc_observer()
    }

    pub fn max_transfer(&self) -> usize {
        self.queue
            .limits()
            .map_or(usize::MAX, |limits| limits.transfer)
    }

    pub fn queued(
        &self,
        op: IoOp,
        bytes: usize,
        io: impl FnOnce() -> io::Result<usize>,
    ) -> io::Result<usize> {
        #[cfg(test)]
        let _alloc_scope = self.queue.staged_alloc_observer().enter();
        self.queue.run(op, bytes, Some(&self.file), io)
    }

    #[cfg(unix)]
    pub fn read_at(&self, bytes: &mut [u8], offset: u64) -> io::Result<usize> {
        let len = bytes.len().min(self.max_transfer());
        self.check_window(offset, len)?;
        self.queued(IoOp::Read, len, || {
            crate::device::direct_io::read_at(self, offset, &mut bytes[..len])
        })
    }

    #[cfg(unix)]
    pub fn write_at(&self, bytes: &[u8], offset: u64) -> io::Result<usize> {
        let len = bytes.len().min(self.max_transfer());
        self.check_window(offset, len)?;
        self.queued(IoOp::Write, len, || {
            crate::device::direct_io::write_at(self, offset, &bytes[..len])
        })
    }

    #[cfg(unix)]
    pub fn read_exact_at(&self, mut bytes: &mut [u8], mut offset: u64) -> io::Result<()> {
        self.check_window(offset, bytes.len())?;
        while !bytes.is_empty() {
            match self.read_at(bytes, offset) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => {
                    bytes = &mut bytes[count..];
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(io::ErrorKind::InvalidInput)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    pub fn write_all_at(&self, mut bytes: &[u8], mut offset: u64) -> io::Result<()> {
        self.check_window(offset, bytes.len())?;
        while !bytes.is_empty() {
            match self.write_at(bytes, offset) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(count) => {
                    bytes = &bytes[count..];
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(io::ErrorKind::InvalidInput)?;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn sync_all(&self) -> io::Result<()> {
        self.queued(IoOp::Flush, 0, || {
            crate::device::direct_io::sync_file(self, false).map(|()| 0)
        })
        .map(|_| ())
    }

    pub fn sync_data(&self) -> io::Result<()> {
        self.queued(IoOp::Flush, 0, || {
            crate::device::direct_io::sync_file(self, true).map(|()| 0)
        })
        .map(|_| ())
    }

    pub fn set_len(&self, len: u64) -> io::Result<()> {
        self.queued(IoOp::Write, 0, || self.file.set_len(len).map(|()| 0))
            .map(|_| ())
    }
}

impl Deref for IoFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}
