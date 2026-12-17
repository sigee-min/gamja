#![forbid(unsafe_code)]
//! `O(log chunks)` seek and direct zero-copy range streaming over [`ProjectedChunkSpan`]s.

use contracts::{
    BlobPort,
    frames::{Bytes, CopyWriter, FrameCredit, FrameSink},
    unified_view::ProjectedChunkSpan,
};
use model::{Error, Result};
use std::io::Write;

const FRAME_BYTES: usize = 64 * 1024;
const ZERO_BUF_BYTES: usize = 64 * 1024;

struct WriteFrameSink<'a> {
    output: &'a mut dyn Write,
}

impl FrameSink for WriteFrameSink<'_> {
    fn frame_bytes(&self) -> usize {
        FRAME_BYTES
    }

    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }

    fn push(&mut self, _credit: FrameCredit, bytes: Bytes) -> Result<()> {
        self.output.write_all(&bytes)?;
        Ok(())
    }

    fn push_copy(&mut self, _credit: FrameCredit, bytes: &[u8]) -> Result<()> {
        self.output.write_all(bytes)?;
        Ok(())
    }
}

enum RangeOutput<'a> {
    Writer(&'a mut dyn Write),
    Frames(&'a mut dyn FrameSink),
}

impl RangeOutput<'_> {
    fn with_writer(&mut self, write: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
        match self {
            Self::Writer(output) => write(*output),
            Self::Frames(sink) => write(&mut CopyWriter(*sink)),
        }
    }
}

/// Stream a clamped range into a writer, reading only intersecting chunks.
pub(super) fn read_spans_range(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    output: &mut dyn Write,
) -> Result<u64> {
    read_spans(
        blob,
        spans,
        file_size,
        offset,
        length,
        RangeOutput::Writer(output),
    )
}

/// Stream a clamped range into a frame sink, retaining ownership of verified frames.
pub(super) fn read_spans_frames(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    sink: &mut dyn FrameSink,
) -> Result<u64> {
    read_spans(
        blob,
        spans,
        file_size,
        offset,
        length,
        RangeOutput::Frames(sink),
    )
}

fn read_spans(
    blob: &dyn BlobPort,
    spans: &[ProjectedChunkSpan],
    file_size: u64,
    offset: u64,
    length: u64,
    mut output: RangeOutput<'_>,
) -> Result<u64> {
    if offset >= file_size || length == 0 {
        return Ok(0);
    }
    let take_total = length.min(file_size - offset);
    let req_end = offset + take_total;

    // Seek to the first span ending strictly after the offset in O(log chunks).
    let first =
        spans.partition_point(|span| span.logical_offset.saturating_add(span.length) <= offset);
    let mut cursor = offset;

    for span in &spans[first..] {
        if cursor >= req_end || span.logical_offset >= req_end {
            break;
        }
        if cursor < span.logical_offset {
            output.with_writer(|writer| write_zeros(writer, span.logical_offset - cursor))?;
            cursor = span.logical_offset;
        }

        let span_end = span
            .logical_offset
            .checked_add(span.length)
            .ok_or_else(|| Error::Corruption("projected span offset overflow".into()))?;
        if span_end <= cursor {
            continue;
        }
        let read_end = req_end.min(span_end);
        let read_len = read_end - cursor;
        let (receipt, receipt_offset) = span.decode_receipt()?;
        let blob_offset = receipt_offset
            .checked_add(cursor - span.logical_offset)
            .ok_or_else(|| Error::Corruption("projected receipt offset overflow".into()))?;

        if let Some(verified) = blob.verified_frames() {
            let mut adapter;
            let sink: &mut dyn FrameSink = match &mut output {
                RangeOutput::Writer(writer) => {
                    adapter = WriteFrameSink { output: *writer };
                    &mut adapter
                }
                RangeOutput::Frames(sink) => *sink,
            };
            verified.read_range_frames(&receipt, blob_offset, read_len, sink)?;
        } else {
            output
                .with_writer(|writer| blob.read_range(&receipt, blob_offset, read_len, writer))?;
        }
        cursor = read_end;
    }

    if cursor < req_end {
        output.with_writer(|writer| write_zeros(writer, req_end - cursor))?;
    }
    Ok(take_total)
}

fn write_zeros(output: &mut dyn Write, mut remaining: u64) -> Result<()> {
    static ZEROS: [u8; ZERO_BUF_BYTES] = [0u8; ZERO_BUF_BYTES];
    while remaining > 0 {
        let chunk = remaining.min(ZERO_BUF_BYTES as u64) as usize;
        output.write_all(&ZEROS[..chunk])?;
        remaining -= chunk as u64;
    }
    Ok(())
}

