//! Minimal non-Linux fallback (macOS dev/test): sorted/coalesced positional `pread`/`pwrite`/`fsync`.
#![forbid(unsafe_code)]

use super::super::IoFile;
use super::{
    MAX_BATCH_OPS,
    ops::{BatchResults, DirectOp, validate_batch_ops},
};
use crate::Result;
#[cfg(unix)]
use std::os::unix::{fs::FileExt, io::AsRawFd};
use std::{
    fs::{File, OpenOptions},
    io,
    path::Path,
};

const MAX_COALESCED_READ_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
struct ReadEntry {
    run_idx: usize,
    fd: i32,
    offset: u64,
    len: usize,
    max_transfer: usize,
}

pub(super) const BATCH_SUBMIT_ENTRY_BYTES: usize = std::mem::size_of::<ReadEntry>();

#[cfg(test)]
static FALLBACK_READ_OPS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn fallback_batch_read_ops() -> usize {
    FALLBACK_READ_OPS.load(std::sync::atomic::Ordering::Relaxed)
}

pub(super) fn verify_io_backend() -> Result<()> {
    Ok(())
}

pub(super) fn open_device_file(path: &Path, open_flags: super::DirectOpenFlags) -> Result<File> {
    let _ = open_flags.block_excl;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(open_flags.writable)
        .create_new(open_flags.create_new);
    #[cfg(unix)]
    if !open_flags.create_new {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    Ok(options.open(path)?)
}

fn errno_code(error: &io::Error) -> i32 {
    error
        .raw_os_error()
        .map_or(-rustix::io::Errno::IO.raw_os_error(), |code| -code)
}

fn pread_full(raw: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0usize;
    let mut pos = offset;
    loop {
        if done == buf.len() {
            return Ok(done);
        }
        match raw.read_at(&mut buf[done..], pos) {
            Ok(0) => return Ok(done),
            Ok(n) => {
                done += n;
                pos += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn pwrite_full(raw: &File, offset: u64, buf: &[u8]) -> io::Result<usize> {
    let mut done = 0usize;
    let mut pos = offset;
    loop {
        if done == buf.len() {
            return Ok(done);
        }
        match raw.write_at(&buf[done..], pos) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                done += n;
                pos += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn execute_coalesced_read_run(run: &mut [DirectOp<'_>], codes: &mut [i32]) -> io::Result<()> {
    let mut entries = Vec::with_capacity(run.len());
    for (run_idx, op) in run.iter().enumerate() {
        if let DirectOp::Read {
            file, offset, buf, ..
        } = op
        {
            let phys_offset = file.translate_range(*offset, buf.len())?;
            entries.push(ReadEntry {
                run_idx,
                fd: file.as_raw_fd(),
                offset: phys_offset,
                len: buf.len(),
                max_transfer: file.max_transfer().min(MAX_COALESCED_READ_BYTES),
            });
        }
    }
    entries.sort_unstable_by_key(|e| (e.fd, e.offset, e.len));

    let mut pos = 0usize;
    let mut scratch = Vec::new();
    while pos < entries.len() {
        let first = entries[pos];
        let span_start = first.offset;
        let mut span_end = first.offset.saturating_add(first.len as u64);
        let max_span = first.max_transfer.max(first.len);
        let mut end_idx = pos + 1;

        while end_idx < entries.len() {
            let next = entries[end_idx];
            if next.fd != first.fd || next.offset > span_end {
                break;
            }
            let cand_end = span_end.max(next.offset.saturating_add(next.len as u64));
            if cand_end - span_start > max_span as u64 {
                break;
            }
            span_end = cand_end;
            end_idx += 1;
        }

        let group = &entries[pos..end_idx];
        #[cfg(test)]
        FALLBACK_READ_OPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        if group.len() == 1 {
            if let DirectOp::Read { file, buf, .. } = &mut run[group[0].run_idx] {
                match pread_full(file, group[0].offset, buf) {
                    Ok(n) => codes[group[0].run_idx] = i32::try_from(n).unwrap_or(i32::MAX),
                    Err(err) => codes[group[0].run_idx] = errno_code(&err),
                }
            }
        } else {
            let span_len = (span_end - span_start) as usize;
            scratch.resize(span_len, 0);
            let read_res = match &run[group[0].run_idx] {
                DirectOp::Read { file, .. } => pread_full(file, span_start, &mut scratch),
                _ => unreachable!("validated read run"),
            };
            match read_res {
                Ok(n) => {
                    for member in group {
                        let rel = (member.offset - span_start) as usize;
                        let avail = n.saturating_sub(rel).min(member.len);
                        if let DirectOp::Read { buf, .. } = &mut run[member.run_idx] {
                            buf[..avail].copy_from_slice(&scratch[rel..rel + avail]);
                        }
                        codes[member.run_idx] = i32::try_from(avail).unwrap_or(i32::MAX);
                    }
                }
                Err(err) => {
                    let code = errno_code(&err);
                    for member in group {
                        codes[member.run_idx] = code;
                    }
                }
            }
        }
        pos = end_idx;
    }
    Ok(())
}

pub(super) fn submit_batch(ops: &mut [DirectOp<'_>]) -> io::Result<BatchResults> {
    validate_batch_ops(ops)?;
    let mut codes = [0i32; MAX_BATCH_OPS];
    let mut canceled = false;
    let canceled_code = -rustix::io::Errno::CANCELED.raw_os_error();

    let mut idx = 0usize;
    while idx < ops.len() {
        if !canceled && matches!(ops[idx], DirectOp::Read { link: false, .. }) {
            let mut run_end = idx + 1;
            while run_end < ops.len() && matches!(ops[run_end], DirectOp::Read { link: false, .. })
            {
                run_end += 1;
            }
            if run_end - idx > 1 {
                execute_coalesced_read_run(&mut ops[idx..run_end], &mut codes[idx..run_end])?;
                idx = run_end;
                continue;
            }
        }

        let op = &mut ops[idx];
        let link = match op {
            DirectOp::Read { link, .. }
            | DirectOp::Write { link, .. }
            | DirectOp::DurableWrite { link, .. }
            | DirectOp::Fsync { link, .. } => *link,
        };
        if canceled {
            codes[idx] = canceled_code;
            if !link {
                canceled = false;
            }
            idx += 1;
            continue;
        }
        let res: io::Result<usize> = match op {
            DirectOp::Read {
                file, offset, buf, ..
            } => {
                let phys = file.translate_range(*offset, buf.len())?;
                pread_full(file, phys, buf)
            }
            DirectOp::Write {
                file, offset, buf, ..
            } => {
                let phys = file.translate_range(*offset, buf.len())?;
                pwrite_full(file, phys, buf)
            }
            DirectOp::DurableWrite {
                file, offset, buf, ..
            } => {
                let phys = file.translate_range(*offset, buf.len())?;
                pwrite_full(file, phys, buf).and_then(|n| super::sync_file(file, true).map(|()| n))
            }
            DirectOp::Fsync { file, datasync, .. } => super::sync_file(file, *datasync).map(|()| 0),
        };
        match res {
            Ok(n) => {
                codes[idx] = i32::try_from(n).unwrap_or(i32::MAX);
                if link
                    && matches!(op, DirectOp::Write { buf, .. } | DirectOp::DurableWrite { buf, .. } if n != buf.len())
                {
                    canceled = true;
                }
            }
            Err(error) => {
                codes[idx] = errno_code(&error);
                if link {
                    canceled = true;
                }
            }
        }
        idx += 1;
    }
    Ok(BatchResults::new(codes, ops.len()))
}

pub(super) fn read_at(file: &IoFile, offset: u64, output: &mut [u8]) -> io::Result<usize> {
    let raw: &File = file;
    let len = output.len().min(file.max_transfer());
    let phys = file.translate_range(offset, len)?;
    raw.read_at(&mut output[..len], phys)
}

pub(super) fn write_at(file: &IoFile, offset: u64, input: &[u8]) -> io::Result<usize> {
    let raw: &File = file;
    let len = input.len().min(file.max_transfer());
    let phys = file.translate_range(offset, len)?;
    raw.write_at(&input[..len], phys)
}

pub(super) fn sync_file(file: &IoFile, datasync: bool) -> io::Result<()> {
    let raw: &File = file;
    if datasync {
        raw.sync_data()
    } else {
        raw.sync_all()
    }
}
