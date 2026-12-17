//! Bounded recovery metadata and record-stream scanning for `telemetry.ring`.

use super::{
    RingRecoveryStats,
    codec::{
        ParsedRecordHeader, RECORD_SCAN_OVERLAP_BYTES, RING_HEADER_BYTES, RecordRead, RecordReader,
        find_record_start,
    },
};
use model::Result;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const SCAN_CHUNK_BYTES: usize = 64 * 1024;

#[cfg(test)]
thread_local! {
    pub(super) static SCAN_WINDOW_BYTES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

pub(super) fn scan_ring_metadata(
    file: &mut File,
    file_len: u64,
    capacity_bytes: u64,
) -> Result<(RingRecoveryStats, u64, Option<u64>)> {
    let effective_len = file_len.min(capacity_bytes);
    let mut stats = RingRecoveryStats::default();
    let mut max_seq = 0u64;
    let mut max_end_abs: Option<u64> = None;
    let mut last_valid_end = RING_HEADER_BYTES as u64;

    scan_ring_records(
        file,
        effective_len,
        || stats.corrupted_tails_skipped += 1,
        |end_abs, parsed, _| {
            stats.recovered_records += 1;
            last_valid_end = last_valid_end.max(end_abs);
            if parsed.seq > max_seq {
                max_seq = parsed.seq;
                max_end_abs = Some(end_abs);
            }
            Ok(())
        },
    )?;

    if max_end_abs.is_some() && last_valid_end < effective_len && stats.corrupted_tails_skipped == 0
    {
        let tail_len = (effective_len - last_valid_end).min(4096) as usize;
        if tail_len > 0 {
            let mut tail = vec![0u8; tail_len];
            file.seek(SeekFrom::Start(last_valid_end))?;
            file.read_exact(&mut tail)?;
            if tail.iter().any(|&b| b != 0) {
                stats.corrupted_tails_skipped += 1;
            }
        }
    }

    Ok((stats, max_seq, max_end_abs))
}

/// Visit valid records in physical order, passing the validated absolute frame end.
pub(super) fn scan_ring_records(
    file: &mut File,
    effective_len: u64,
    mut on_corrupt: impl FnMut(),
    mut on_valid: impl FnMut(u64, ParsedRecordHeader, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut pos = RING_HEADER_BYTES as u64;
    let mut buf = vec![0u8; SCAN_CHUNK_BYTES];
    let mut reader = RecordReader::new();

    while effective_len.saturating_sub(pos) > RECORD_SCAN_OVERLAP_BYTES as u64 {
        let to_read = (effective_len - pos).min(buf.len() as u64) as usize;
        file.seek(SeekFrom::Start(pos))?;
        file.read_exact(&mut buf[..to_read])?;

        #[cfg(test)]
        SCAN_WINDOW_BYTES_READ.with(|bytes| bytes.set(bytes.get() + to_read as u64));

        let window_end = pos + to_read as u64;
        let mut cursor = pos;
        // Keep searching the same window after a validated frame. Only the
        // codec reads candidate frames; the magic search never rereads a
        // whole window for each record, and the cursor skips valid payloads.
        while cursor < window_end {
            let idx = (cursor - pos) as usize;
            let Some(offset) = find_record_start(&buf[idx..to_read]) else {
                break;
            };
            let rec_abs = cursor + offset as u64;
            match reader.read_at(file, rec_abs, effective_len)? {
                RecordRead::Valid(frame) => {
                    on_valid(frame.end_abs, frame.header, frame.payload)?;
                    cursor = frame.end_abs;
                }
                RecordRead::Corrupt => {
                    on_corrupt();
                    cursor = rec_abs + 1;
                }
                RecordRead::TruncatedHeader => {
                    on_corrupt();
                    return Ok(());
                }
            }
        }
        // Carry split magic bytes into the next window, but never rewind
        // into a validated frame (including frames crossing this window).
        pos = cursor.max(window_end - RECORD_SCAN_OVERLAP_BYTES as u64);
    }
    Ok(())
}

