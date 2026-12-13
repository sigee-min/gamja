//! Direct I/O batch operation types, alignment validation, and aligned tear read-modify-write.
#![forbid(unsafe_code)]

use super::super::IoFile;
use super::{
    DIRECT_ALIGN, MAX_BATCH_OPS,
    aligned::{AlignedPage, is_aligned_ptr, is_aligned_range},
    submit_batch,
};
use std::io;

/// One physical I/O operation submitted as part of a `submit_batch` call.
///
/// Every `Read` / `Write` operation passed to `submit_batch` MUST supply a 4 KiB-aligned
/// offset, length, and buffer pointer so Linux `O_DIRECT` + `io_uring` stays zero-copy.
pub(crate) enum DirectOp<'a> {
    Read {
        file: &'a IoFile,
        offset: u64,
        buf: &'a mut [u8],
        link: bool,
    },
    Write {
        file: &'a IoFile,
        offset: u64,
        buf: &'a [u8],
        link: bool,
    },
    Fsync {
        file: &'a IoFile,
        datasync: bool,
        link: bool,
    },
}

/// Stack-allocated completion codes for `submit_batch` (non-negative = byte count / 0, negative = `-errno`).
pub(crate) struct BatchResults {
    codes: [i32; MAX_BATCH_OPS],
    len: usize,
    pub(super) wait_error: Option<io::Error>,
    pub(super) reaped_before_cancel: u64,
}

impl BatchResults {
    pub(super) const fn new(codes: [i32; MAX_BATCH_OPS], len: usize) -> Self {
        Self {
            codes,
            len,
            wait_error: None,
            reaped_before_cancel: 0,
        }
    }

    // The CQEs remain authoritative for which writes completed, even when
    // io_uring_enter failed. Keep that syscall error separate from each errno.
    pub(crate) fn wait_failure(&self) -> Option<String> {
        self.wait_error.as_ref().map(|error| {
            format!(
                "io_uring_enter failed: {error}, reaped_mask_before_cancel={}, cqes={:?}",
                self.reaped_before_cancel,
                &self.codes[..self.len]
            )
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn result(&self, index: usize) -> io::Result<usize> {
        debug_assert!(index < self.len);
        let code = self.codes[index];
        if code < 0 {
            Err(io::Error::from_raw_os_error(-code))
        } else {
            Ok(code as usize)
        }
    }

    pub(crate) fn check_exact(&self, index: usize, expected: usize) -> io::Result<()> {
        let count = self.result(index)?;
        if count != expected {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("short direct I/O transfer ({count} != {expected})"),
            ));
        }
        Ok(())
    }
}

/// Kept out of DirectOp so a durable link cannot be submitted to the ring.
pub(crate) struct DurableWrite<'a> {
    pub file: &'a IoFile,
    pub offset: u64,
    pub buf: &'a [u8],
}

/// One admitted payload -> proof -> optional wrap chain. Validate every
/// range before issuing I/O. A short write or errno stops the chain and
/// the unissued suffix never reaches the device.
pub(super) fn submit_durable_chain(
    ops: &[DurableWrite<'_>],
    mut write: impl FnMut(&IoFile, u64, &[u8]) -> io::Result<usize>,
) -> io::Result<BatchResults> {
    if ops.len() > MAX_BATCH_OPS {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut offsets = [0; MAX_BATCH_OPS];
    for (i, op) in ops.iter().enumerate() {
        validate_write(op.offset, op.buf)?;
        offsets[i] = op.file.translate_range(op.offset, op.buf.len())?;
    }
    let mut codes = [-rustix::io::Errno::CANCELED.raw_os_error(); MAX_BATCH_OPS];
    for (i, op) in ops.iter().enumerate() {
        match write(op.file, offsets[i], op.buf) {
            Ok(n) => {
                codes[i] = i32::try_from(n).unwrap_or(i32::MAX);
                if n != op.buf.len() {
                    break;
                }
            }
            Err(error) => {
                codes[i] = -error
                    .raw_os_error()
                    .unwrap_or(rustix::io::Errno::IO.raw_os_error());
                break;
            }
        }
    }
    Ok(BatchResults::new(codes, ops.len()))
}

fn validate_write(offset: u64, buf: &[u8]) -> io::Result<()> {
    if !is_aligned_range(offset, buf.len())
        || !is_aligned_ptr(buf.as_ptr())
        || buf.len() > u32::MAX as usize
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct I/O write requires 4 KiB-aligned offset, length, and pointer",
        ));
    }
    Ok(())
}

pub(super) fn validate_batch_ops(ops: &[DirectOp<'_>]) -> io::Result<()> {
    if ops.len() > MAX_BATCH_OPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct I/O batch exceeds ring depth",
        ));
    }
    for op in ops {
        match op {
            DirectOp::Read { offset, buf, .. } => {
                if !is_aligned_range(*offset, buf.len())
                    || !is_aligned_ptr(buf.as_ptr())
                    || buf.len() > u32::MAX as usize
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "direct I/O read requires 4 KiB-aligned offset, length, and pointer",
                    ));
                }
            }
            DirectOp::Write { offset, buf, .. } => validate_write(*offset, buf)?,
            DirectOp::Fsync { .. } => {}
        }
    }
    Ok(())
}

/// Deterministic aligned read-modify-write for `FaultAction::Tear`: overwrites only
/// `[..partial.len()]` of the target 4 KiB page while issuing a 4 KiB-aligned `O_DIRECT` write.
pub(crate) fn tear_write(file: &IoFile, offset: u64, partial: &[u8]) -> io::Result<()> {
    if partial.is_empty() {
        return Ok(());
    }
    let aligned_start = offset & !(DIRECT_ALIGN as u64 - 1);
    let lead = (offset - aligned_start) as usize;
    let mut consumed = 0usize;
    let mut page_offset = aligned_start;
    let mut intra = lead;
    while consumed < partial.len() {
        let take = (DIRECT_ALIGN - intra).min(partial.len() - consumed);
        let mut page = AlignedPage::zeroed();
        {
            let mut ops = [DirectOp::Read {
                file,
                offset: page_offset,
                buf: page.as_mut_slice(),
                link: false,
            }];
            let _ = submit_batch(&mut ops)?.result(0)?;
        }
        page[intra..intra + take].copy_from_slice(&partial[consumed..consumed + take]);
        let mut ops = [DirectOp::Write {
            file,
            offset: page_offset,
            buf: page.as_slice(),
            link: false,
        }];
        submit_batch(&mut ops)?.check_exact(0, DIRECT_ALIGN)?;
        consumed += take;
        page_offset += DIRECT_ALIGN as u64;
        intra = 0;
    }
    Ok(())
}
