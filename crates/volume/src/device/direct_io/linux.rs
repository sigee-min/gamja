//! Linux hard-cut backend: `O_DIRECT` + `io_uring` (fail-closed, no buffered fallback).
#![allow(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use super::super::IoFile;
use super::{
    DIRECT_ALIGN, MAX_BATCH_OPS,
    aligned::{AlignedBuf, AlignedPage, is_aligned_ptr, is_aligned_range},
    ops::{BatchResults, DirectOp, validate_batch_ops},
    ring_wait::{AbortFailStop, InFlightGuard, ReapedCqe, RingWaitDriver, wait_and_reap},
};
use crate::{Error, Result};
use io_uring::{IoUring, opcode, squeue, types};
use rustix::fs::{AtFlags, OFlags, StatxFlags, statx};
use std::{
    cell::RefCell,
    fs::{File, OpenOptions},
    io,
    os::unix::{fs::OpenOptionsExt, io::AsRawFd},
    path::Path,
};

const RING_ENTRIES: u32 = MAX_BATCH_OPS as u32;
const BOUNCE_CHUNK_BYTES: usize = 256 * 1024;
pub(super) const BATCH_SUBMIT_ENTRY_BYTES: usize = 0;

thread_local! {
    static RING: RefCell<Option<IoUring>> = const { RefCell::new(None) };
    static BOUNCE_BUF: RefCell<Option<AlignedBuf>> = const { RefCell::new(None) };
}

fn with_ring<T>(f: impl FnOnce(&mut IoUring) -> io::Result<T>) -> io::Result<T> {
    RING.with(|cell| {
        let mut slot = cell.borrow_mut();
        let ring = match slot.as_mut() {
            Some(ring) => ring,
            None => slot.insert(IoUring::new(RING_ENTRIES)?),
        };
        f(ring)
    })
}

fn with_bounce_buf<T>(
    aligned_len: usize,
    f: impl FnOnce(&mut AlignedBuf) -> io::Result<T>,
) -> io::Result<T> {
    BOUNCE_BUF.with(|cell| {
        if let Ok(mut slot) = cell.try_borrow_mut() {
            let needs_alloc = slot.as_ref().is_none_or(|buf| buf.capacity() < aligned_len);
            if needs_alloc {
                let buf = AlignedBuf::new_zeroed(aligned_len.max(DIRECT_ALIGN), None)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                *slot = Some(buf);
            }
            if let Some(buf) = slot.as_mut() {
                buf.set_len(aligned_len)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                return f(buf);
            }
        }
        let mut buf = AlignedBuf::new_zeroed(aligned_len, None)
            .map_err(|e| io::Error::other(e.to_string()))?;
        f(&mut buf)
    })
}

pub(super) fn verify_io_backend() -> Result<()> {
    with_ring(|_| Ok(())).map_err(|error| {
        Error::Io(io::Error::new(
            error.kind(),
            format!("Linux io_uring initialization failed (no buffered fallback): {error}"),
        ))
    })
}

fn validate_direct_alignment(file: &File) -> Result<()> {
    match statx(file, c"", AtFlags::EMPTY_PATH, StatxFlags::DIOALIGN) {
        Ok(st) if st.stx_mask & StatxFlags::DIOALIGN.bits() != 0 => {
            if st.stx_dio_mem_align == 0 || st.stx_dio_offset_align == 0 {
                return Err(Error::InvalidArgument(
                    "backing filesystem or device does not support O_DIRECT".into(),
                ));
            }
            if st.stx_dio_mem_align > DIRECT_ALIGN as u32
                || st.stx_dio_offset_align > DIRECT_ALIGN as u32
            {
                return Err(Error::InvalidArgument(
                    "O_DIRECT alignment requirement exceeds 4 KiB page size".into(),
                ));
            }
            Ok(())
        }
        Ok(_) => Ok(()),
        Err(rustix::io::Errno::NOSYS | rustix::io::Errno::OPNOTSUPP) => Ok(()),
        Err(error) => Err(io::Error::from(error).into()),
    }
}

pub(super) fn open_device_file(path: &Path, open_flags: super::DirectOpenFlags) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(open_flags.writable)
        .create_new(open_flags.create_new);
    let mut flags = OFlags::DIRECT;
    if !open_flags.create_new {
        flags |= OFlags::NONBLOCK;
    }
    if open_flags.block_excl {
        flags |= OFlags::EXCL;
    }
    options.custom_flags(flags.bits() as i32);
    let file = options.open(path)?;
    validate_direct_alignment(&file)?;
    Ok(file)
}

struct LinuxRingDriver<'a> {
    ring: &'a mut IoUring,
}

impl RingWaitDriver for LinuxRingDriver<'_> {
    fn submit_and_wait(&mut self, want: usize) -> io::Result<usize> {
        self.ring.submit_and_wait(want)
    }

    fn drain_cqes(&mut self, mut on_cqe: impl FnMut(ReapedCqe)) {
        let mut cq = self.ring.completion();
        for cqe in &mut cq {
            on_cqe(ReapedCqe {
                user_data: cqe.user_data(),
                result: cqe.result(),
            });
        }
    }

    fn cancel_inflight(&mut self) -> io::Result<()> {
        self.ring
            .submitter()
            .register_sync_cancel(None, types::CancelBuilder::any())
    }
}

// Fused publication already runs on a blocking approval worker. Submit
// RWF_DSYNC on that thread: no io-wq handoff and no outstanding payload
// SQE for a failed io_uring_enter's synchronous cancel to invalidate.
pub(super) fn write_durable(file: &IoFile, offset: u64, buf: &[u8]) -> io::Result<usize> {
    use rustix::io::{ReadWriteFlags, pwritev2};
    let flags = if super::fast_sync_enabled() {
        ReadWriteFlags::empty()
    } else {
        ReadWriteFlags::DSYNC
    };
    let raw: &File = file;
    Ok(pwritev2(raw, &[io::IoSlice::new(buf)], offset, flags)?)
}

pub(super) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
    validate_batch_ops(ops)?;
    let count = ops.len();
    if count == 0 {
        return Ok(BatchResults::new([0; MAX_BATCH_OPS], 0));
    }

    // Pre-translate all logical ranges and validate lengths before pushing any SQE so an
    // invalid op mid-batch can never leave stale SQEs pointing to dropped buffers in the SQ.
    let mut prepared = [(0u64, 0u32); MAX_BATCH_OPS];
    for (idx, op) in ops.iter().enumerate() {
        prepared[idx] = match op {
            DirectOp::Read {
                file, offset, buf, ..
            } => (
                file.translate_range(*offset, buf.len())?,
                u32::try_from(buf.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "direct I/O read length exceeds u32::MAX",
                    )
                })?,
            ),
            DirectOp::Write {
                file, offset, buf, ..
            } => (
                file.translate_range(*offset, buf.len())?,
                u32::try_from(buf.len()).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "direct I/O write length exceeds u32::MAX",
                    )
                })?,
            ),
            DirectOp::Fsync { .. } => (0, 0),
        };
    }

    with_ring(|ring| {
        let last = count - 1;
        // Arm unwind protection before pushing the first SQE so any unwind after >= 1
        // accepted entry triggers `AbortFailStop` instead of leaving published entries
        // referencing dropped borrowed buffers in the thread-local ring.
        let mut guard = InFlightGuard::new(&AbortFailStop);
        {
            let mut sq = ring.submission();
            if sq.capacity() - sq.len() < count {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "io_uring SQ full",
                ));
            }
            for (idx, op) in ops.iter_mut().enumerate() {
                let (phys, len) = prepared[idx];
                let (mut sqe, link) = match op {
                    DirectOp::Read {
                        file, buf, link, ..
                    } => (
                        opcode::Read::new(types::Fd(file.as_raw_fd()), buf.as_mut_ptr(), len)
                            .offset(phys)
                            .build(),
                        *link,
                    ),
                    DirectOp::Write {
                        file, buf, link, ..
                    } => (
                        opcode::Write::new(types::Fd(file.as_raw_fd()), buf.as_ptr(), len)
                            .offset(phys)
                            .build(),
                        *link,
                    ),
                    DirectOp::Fsync {
                        file,
                        datasync,
                        link,
                    } => {
                        let sqe = if super::fast_sync_enabled() {
                            opcode::Nop::new().build()
                        } else {
                            opcode::Fsync::new(types::Fd(file.as_raw_fd()))
                                .flags(if *datasync {
                                    types::FsyncFlags::DATASYNC
                                } else {
                                    types::FsyncFlags::empty()
                                })
                                .build()
                        };
                        (sqe, *link)
                    }
                };
                if link && idx < last {
                    sqe = sqe.flags(squeue::Flags::IO_LINK);
                }
                sqe = sqe.user_data(idx as u64);
                // SAFETY: Every `DirectOp` buffer slice and file descriptor stays alive and
                // pinned in place for the entire duration of `submit_batch`. `guard` is armed
                // from the first accepted SQE through the final reaped CQE in `wait_and_reap`,
                // reaping all CQEs (across transient errors or synchronous cancellation) or
                // aborting without unwinding before caller buffers can ever be dropped.
                if unsafe { sq.push(&sqe) }.is_err() {
                    break;
                }
                guard.record_accepted();
            }
        }

        let pushed = guard.accepted();
        if pushed == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "io_uring SQ full",
            ));
        }

        let mut driver = LinuxRingDriver { ring };
        let results = wait_and_reap(&mut driver, guard)?;
        if pushed < count {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "io_uring SQ full",
            ));
        }
        Ok(results)
    })
}

pub(super) fn read_at(file: &IoFile, offset: u64, output: &mut [u8]) -> io::Result<usize> {
    if output.is_empty() {
        return Ok(0);
    }
    let max_len = output.len().min(file.max_transfer());
    file.check_window(offset, max_len)?;
    if is_aligned_range(offset, max_len) && is_aligned_ptr(output.as_ptr()) {
        let mut ops = [DirectOp::Read {
            file,
            offset,
            buf: &mut output[..max_len],
            link: false,
        }];
        return submit_batch(&mut ops)?.result(0);
    }

    let aligned_start = offset & !(DIRECT_ALIGN as u64 - 1);
    let lead = (offset - aligned_start) as usize;
    let max_transfer = file.max_transfer();
    let max_chunk = if max_transfer >= DIRECT_ALIGN {
        (max_transfer / DIRECT_ALIGN * DIRECT_ALIGN).min(BOUNCE_CHUNK_BYTES)
    } else {
        DIRECT_ALIGN
    };
    let aligned_len = (lead + max_len)
        .checked_next_multiple_of(DIRECT_ALIGN)
        .ok_or(io::ErrorKind::InvalidInput)?
        .min(max_chunk);
    if aligned_len == DIRECT_ALIGN {
        let mut page = AlignedPage::zeroed();
        let mut ops = [DirectOp::Read {
            file,
            offset: aligned_start,
            buf: page.as_mut_slice(),
            link: false,
        }];
        let read = submit_batch(&mut ops)?.result(0)?;
        if read <= lead {
            return Ok(0);
        }
        let avail = (read - lead).min(max_len);
        output[..avail].copy_from_slice(&page[lead..lead + avail]);
        return Ok(avail);
    }

    with_bounce_buf(aligned_len, |bounce| {
        let mut ops = [DirectOp::Read {
            file,
            offset: aligned_start,
            buf: bounce.as_mut_slice(),
            link: false,
        }];
        let read = submit_batch(&mut ops)?.result(0)?;
        if read <= lead {
            return Ok(0);
        }
        let avail = (read - lead).min(max_len);
        output[..avail].copy_from_slice(&bounce[lead..lead + avail]);
        Ok(avail)
    })
}

pub(super) fn write_at(file: &IoFile, offset: u64, input: &[u8]) -> io::Result<usize> {
    if input.is_empty() {
        return Ok(0);
    }
    let max_len = input.len().min(file.max_transfer());
    file.check_window(offset, max_len)?;
    if is_aligned_range(offset, max_len) && is_aligned_ptr(input.as_ptr()) {
        let mut ops = [DirectOp::Write {
            file,
            offset,
            buf: &input[..max_len],
            link: false,
        }];
        return submit_batch(&mut ops)?.result(0);
    }

    // Aligned offset + >= 1 full page: bounce the largest aligned prefix (zero RMW).
    if offset.is_multiple_of(DIRECT_ALIGN as u64) && max_len >= DIRECT_ALIGN {
        let aligned_len = (max_len / DIRECT_ALIGN * DIRECT_ALIGN).min(BOUNCE_CHUNK_BYTES);
        if aligned_len == DIRECT_ALIGN {
            let mut page = AlignedPage::zeroed();
            page.copy_from_slice(&input[..DIRECT_ALIGN]);
            let mut ops = [DirectOp::Write {
                file,
                offset,
                buf: page.as_slice(),
                link: false,
            }];
            return submit_batch(&mut ops)?.result(0);
        }
        return with_bounce_buf(aligned_len, |bounce| {
            bounce.copy_from_slice(&input[..aligned_len]);
            let mut ops = [DirectOp::Write {
                file,
                offset,
                buf: bounce.as_slice(),
                link: false,
            }];
            submit_batch(&mut ops)?.result(0)
        });
    }

    // Sub-page or unaligned write (e.g., FaultAction::Tear or test corruption):
    // perform one 4 KiB-aligned read-modify-write so O_DIRECT never sees EINVAL.
    let aligned_start = offset & !(DIRECT_ALIGN as u64 - 1);
    let lead = (offset - aligned_start) as usize;
    let take = (DIRECT_ALIGN - lead).min(max_len);
    let mut page = AlignedPage::zeroed();
    {
        let mut read_ops = [DirectOp::Read {
            file,
            offset: aligned_start,
            buf: page.as_mut_slice(),
            link: false,
        }];
        // Ignore short EOF read on a fresh file; unread tail remains zeroed.
        let _ = submit_batch(&mut read_ops)?.result(0)?;
    }
    page[lead..lead + take].copy_from_slice(&input[..take]);
    let mut write_ops = [DirectOp::Write {
        file,
        offset: aligned_start,
        buf: page.as_slice(),
        link: false,
    }];
    submit_batch(&mut write_ops)?.check_exact(0, DIRECT_ALIGN)?;
    Ok(take)
}

pub(super) fn sync_file(file: &IoFile, datasync: bool) -> io::Result<()> {
    let mut ops = [DirectOp::Fsync {
        file,
        datasync,
        link: false,
    }];
    submit_batch(&mut ops)?.result(0).map(|_| ())
}
