//! Bounded multi-source streaming reader over [`ObjectService`] byte ranges.
#![forbid(unsafe_code)]

use contracts::ObjectService;
use model::ObjectInfo;
use std::io::{Read, Write};

const WINDOW_BYTES: usize = 1024 * 1024;

/// Bounded single-buffer sink that discards unpublished bytes on any error or unwind.
struct WindowWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflowed: bool,
    published: bool,
}

impl Write for WindowWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.overflowed || data.len() > self.limit.saturating_sub(self.buf.len()) {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "range response exceeded requested window",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for WindowWriter<'_> {
    fn drop(&mut self) {
        if !self.published {
            self.buf.clear();
        }
    }
}

/// Bounded streaming `Read` adapter over one or more `ObjectService` source ranges.
/// Holds at most [`WINDOW_BYTES`] in memory regardless of total object/part size.
pub(crate) struct BoundedSourcesReader<'a> {
    svc: &'a dyn ObjectService,
    sources: &'a [ObjectInfo],
    source_idx: usize,
    source_offset: u64,
    buf: Vec<u8>,
    buf_pos: usize,
}

impl<'a> BoundedSourcesReader<'a> {
    pub(crate) fn new(svc: &'a dyn ObjectService, sources: &'a [ObjectInfo]) -> Self {
        Self {
            svc,
            sources,
            source_idx: 0,
            source_offset: 0,
            buf: Vec::new(),
            buf_pos: 0,
        }
    }

    fn refill(&mut self) -> std::io::Result<usize> {
        self.buf.clear();
        self.buf_pos = 0;
        while self.source_idx < self.sources.len() {
            let src = &self.sources[self.source_idx];
            let remaining = src.size.saturating_sub(self.source_offset);
            if remaining == 0 {
                self.source_idx += 1;
                self.source_offset = 0;
                continue;
            }
            let chunk_len = remaining.min(WINDOW_BYTES as u64);
            let limit = chunk_len as usize;
            self.buf.reserve(limit);
            let mut writer = WindowWriter {
                buf: &mut self.buf,
                limit,
                overflowed: false,
                published: false,
            };
            let res = self
                .svc
                .get_range(src, self.source_offset, chunk_len, &mut writer)
                .map_err(std::io::Error::other);
            let (overflowed, written) = (writer.overflowed, writer.buf.len());
            if overflowed {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "range response exceeded requested window",
                ));
            }
            res?;
            if written == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "range response returned zero bytes before source end",
                ));
            }
            writer.published = true;
            drop(writer);
            self.source_offset = self.source_offset.saturating_add(written as u64);
            return Ok(written);
        }
        Ok(0)
    }
}

impl Read for BoundedSourcesReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf_pos >= self.buf.len() && self.refill()? == 0 {
            return Ok(0);
        }
        let n = (self.buf.len() - self.buf_pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
        self.buf_pos += n;
        Ok(n)
    }
}
