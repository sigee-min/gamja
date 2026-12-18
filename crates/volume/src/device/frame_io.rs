//! Vectored frame writer: Linux uses 4 KiB-aligned `O_DIRECT` + `io_uring` batches;
//! non-Linux uses minimal positional `pwritev` + `sync_data`.
use crate::device::{IoFile, IoOp};
use std::io;

pub(crate) fn write<'a>(
    file: &IoFile,
    at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
) -> io::Result<()> {
    write_parts(file, at, parts, false)
}

pub(crate) fn write_durable<'a>(
    file: &IoFile,
    at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
) -> io::Result<()> {
    write_parts(file, at, parts, true)
}

#[cfg(target_os = "linux")]
const MAX_STAGING_CHUNK_BYTES: usize = 1024 * 1024;

/// SSOT guard binding a staged [`AlignedBuf`] to its queue [`StagingReservation`].
///
/// Field declaration order ensures `buf` is dropped and deallocated before `_reservation`
/// releases the queue staging byte counter.
#[cfg(target_os = "linux")]
struct StagedFrameBuf<'a> {
    buf: crate::device::direct_io::AlignedBuf,
    _reservation: crate::device::queue::StagingReservation<'a>,
}

#[cfg(target_os = "linux")]
impl<'a> StagedFrameBuf<'a> {
    fn new(
        file: &'a IoFile,
        len: usize,
        fill: impl FnOnce(&mut crate::device::direct_io::StagingWriter<'_>),
    ) -> io::Result<Self> {
        let reservation = file.reserve_staging(len);
        let buf = crate::device::direct_io::AlignedBuf::new_staged(len, None, fill)
            .map_err(|error| io::Error::other(error.to_string()))?;
        Ok(Self {
            buf,
            _reservation: reservation,
        })
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.as_slice()
    }
}

#[cfg(target_os = "linux")]
fn write_parts<'a>(
    file: &IoFile,
    at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    write_parts_staged(file, at, parts, durable)
}

#[cfg(target_os = "linux")]
fn write_parts_staged<'a>(
    file: &IoFile,
    mut at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    use crate::device::direct_io::{self, DIRECT_ALIGN, DirectOp};

    #[cfg(test)]
    let _alloc_scope = file.staged_alloc_observer().enter();

    let slices: Vec<&'a [u8]> = parts.filter(|bytes| !bytes.is_empty()).collect();
    let total: usize = slices.iter().map(|s| s.len()).sum();
    if total == 0 {
        return if durable { file.sync_data() } else { Ok(()) };
    }
    if !direct_io::is_aligned_range(at, total) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Linux O_DIRECT frame write requires 4 KiB-aligned offset and total length",
        ));
    }
    let max_transfer = file.max_transfer();
    let chunk_cap =
        (max_transfer.min(MAX_STAGING_CHUNK_BYTES) / DIRECT_ALIGN * DIRECT_ALIGN).max(DIRECT_ALIGN);

    // Single-chunk write: acquire queue admission BEFORE allocating the staging buffer.
    if total <= chunk_cap && total <= max_transfer {
        let op = if durable {
            IoOp::DurableWrite
        } else {
            IoOp::Write
        };
        return file
            .queued(op, total, || {
                let buf = StagedFrameBuf::new(file, total, |writer| {
                    for slice in &slices {
                        writer.write_slice(slice);
                    }
                    debug_assert_eq!(writer.written(), total);
                })?;
                if durable {
                    let mut ops = [
                        DirectOp::Write {
                            file,
                            offset: at,
                            buf: buf.as_slice(),
                            link: true,
                        },
                        DirectOp::Fsync {
                            file,
                            datasync: true,
                            link: false,
                        },
                    ];
                    let res = direct_io::submit_batch(&mut ops)?;
                    res.check_exact(0, total)?;
                    res.result(1)?;
                } else {
                    let mut ops = [DirectOp::Write {
                        file,
                        offset: at,
                        buf: buf.as_slice(),
                        link: false,
                    }];
                    direct_io::submit_batch(&mut ops)?.check_exact(0, total)?;
                }
                Ok(total)
            })
            .map(|_| ());
    }

    // Multi-chunk streaming: acquire queue admission per chunk BEFORE allocating staging storage.
    let mut slice_idx = 0usize;
    let mut slice_offset = 0usize;
    let mut remaining = total;
    while remaining > 0 {
        let chunk_len = remaining.min(chunk_cap);
        debug_assert!(direct_io::is_aligned_range(at, chunk_len));
        let start_idx = slice_idx;
        let start_offset = slice_offset;
        file.queued(IoOp::Write, chunk_len, || {
            let buf = StagedFrameBuf::new(file, chunk_len, |writer| {
                copy_chunk_from_slices(&slices, start_idx, start_offset, chunk_len, writer);
                debug_assert_eq!(writer.written(), chunk_len);
            })?;
            let mut ops = [DirectOp::Write {
                file,
                offset: at,
                buf: buf.as_slice(),
                link: false,
            }];
            direct_io::submit_batch(&mut ops)?.check_exact(0, chunk_len)?;
            Ok(chunk_len)
        })?;
        advance_slice_cursor(&slices, &mut slice_idx, &mut slice_offset, chunk_len);
        at += chunk_len as u64;
        remaining -= chunk_len;
    }
    if durable { file.sync_data() } else { Ok(()) }
}

#[cfg(target_os = "linux")]
fn copy_chunk_from_slices(
    slices: &[&[u8]],
    mut idx: usize,
    mut offset: usize,
    mut remaining: usize,
    writer: &mut crate::device::direct_io::StagingWriter<'_>,
) {
    while remaining > 0 {
        let slice = &slices[idx][offset..];
        let take = slice.len().min(remaining);
        writer.write_slice(&slice[..take]);
        remaining -= take;
        if take == slice.len() {
            idx += 1;
            offset = 0;
        } else {
            offset += take;
        }
    }
}

#[cfg(target_os = "linux")]
fn advance_slice_cursor(
    slices: &[&[u8]],
    idx: &mut usize,
    offset: &mut usize,
    mut remaining: usize,
) {
    while remaining > 0 {
        let avail = slices[*idx].len() - *offset;
        let take = avail.min(remaining);
        remaining -= take;
        if take == avail {
            *idx += 1;
            *offset = 0;
        } else {
            *offset += take;
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn write_parts<'a>(
    file: &IoFile,
    mut at: u64,
    parts: impl Iterator<Item = &'a [u8]>,
    durable: bool,
) -> io::Result<()> {
    use std::io::IoSlice;

    let mut parts = parts.filter(|bytes| !bytes.is_empty());
    let maximum = file.max_transfer();
    let mut rest = None;
    let mut batch = [IoSlice::new(&[]); 64];
    loop {
        let mut count = 0;
        let mut bytes = 0;
        while count < batch.len() && bytes < maximum {
            let Some(part) = rest.take().or_else(|| parts.next()) else {
                break;
            };
            let (part, remaining) = part.split_at(part.len().min(maximum - bytes));
            batch[count] = IoSlice::new(part);
            count += 1;
            bytes += part.len();
            rest = (!remaining.is_empty()).then_some(remaining);
        }
        if count == 0 {
            return if durable { file.sync_data() } else { Ok(()) };
        }

        let mut pending = &mut batch[..count];
        while !pending.is_empty() {
            let phys_at = file.translate_range(at, bytes)?;
            let written = file.queued(IoOp::Write, bytes, || {
                rustix::io::pwritev(&**file, pending, phys_at).map_err(io::Error::from)
            });
            match written {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => {
                    IoSlice::advance_slices(&mut pending, written);
                    at += written as u64;
                    bytes -= written;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}
