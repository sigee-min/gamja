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

#[cfg(any(target_os = "linux", test))]
const MAX_STAGING_CHUNK_BYTES: usize = 1024 * 1024;

/// SSOT guard binding a staged [`AlignedBuf`] to its queue [`StagingReservation`].
///
/// Field declaration order ensures `buf` is dropped and deallocated before `_reservation`
/// releases the queue staging byte counter.
#[cfg(any(target_os = "linux", test))]
struct StagedFrameBuf<'a> {
    buf: crate::device::direct_io::AlignedBuf,
    _reservation: crate::device::queue::StagingReservation<'a>,
}

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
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

#[cfg(any(target_os = "linux", test))]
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

#[cfg(test)]
mod tests {
    use super::*;

    use std::{fs::OpenOptions, sync::Arc};

    fn isolated_file(depth: usize, transfer: usize) -> (tempfile::TempDir, Arc<IoFile>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("frames.bin");
        let raw = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let mut io_file = IoFile::new(raw);
        io_file
            .isolate_queue_with_depth_for_test(depth, transfer)
            .unwrap();
        (dir, Arc::new(io_file))
    }

    #[test]
    fn staged_frame_write_single_and_multi_chunk_preserve_data_and_bound_chunk_staging() {
        let transfer = 8 * 1024;
        let (_dir, file) = isolated_file(2, transfer);
        let observer = file.staged_alloc_observer();

        // Single-chunk fragmented slices (unaligned individual pieces summing to 8 KiB).
        let part_a = vec![0x11u8; 1500];
        let part_b = vec![0x22u8; 3000];
        let part_c = vec![0x33u8; transfer - 4500];
        write_parts_staged(
            &file,
            0,
            [part_a.as_slice(), part_b.as_slice(), part_c.as_slice()].into_iter(),
            true,
        )
        .unwrap();
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), transfer);
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(file.peak_staging_bytes(), transfer);

        let mut expected_single = Vec::with_capacity(transfer);
        expected_single.extend_from_slice(&part_a);
        expected_single.extend_from_slice(&part_b);
        expected_single.extend_from_slice(&part_c);
        let mut read_single = vec![0u8; transfer];
        file.read_exact_at(&mut read_single, 0).unwrap();
        assert_eq!(read_single, expected_single);

        // Multi-chunk streaming (24 KiB across 8 KiB transfer cap with awkward slice splits).
        let total = 3 * transfer;
        let s1 = vec![0x41u8; 3333];
        let s2 = vec![0x42u8; 9001];
        let s3 = vec![0x43u8; 7000];
        let s4 = vec![0x44u8; total - (3333 + 9001 + 7000)];
        write_parts_staged(
            &file,
            transfer as u64,
            [s1.as_slice(), s2.as_slice(), s3.as_slice(), s4.as_slice()].into_iter(),
            true,
        )
        .unwrap();
        assert_eq!(observer.live_bytes(), 0);
        assert_eq!(observer.peak_bytes(), transfer);
        assert_eq!(file.staging_bytes(), 0);
        assert_eq!(file.peak_staging_bytes(), transfer);

        let mut expected_multi = Vec::with_capacity(total);
        expected_multi.extend_from_slice(&s1);
        expected_multi.extend_from_slice(&s2);
        expected_multi.extend_from_slice(&s3);
        expected_multi.extend_from_slice(&s4);
        let mut read_multi = vec![0u8; total];
        file.read_exact_at(&mut read_multi, transfer as u64)
            .unwrap();
        assert_eq!(read_multi, expected_multi);
    }
}
