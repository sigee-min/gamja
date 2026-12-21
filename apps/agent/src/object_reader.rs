//! Bounded multi-source streaming reader over [`ObjectService`] byte ranges.
#![forbid(unsafe_code)]

use contracts::ObjectService;
use model::ObjectInfo;
use std::io::Read;

const WINDOW_BYTES: usize = 1024 * 1024;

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
            self.buf.reserve(chunk_len as usize);
            self.svc
                .get_range(src, self.source_offset, chunk_len, &mut self.buf)
                .map_err(std::io::Error::other)?;
            self.source_offset = self.source_offset.saturating_add(self.buf.len() as u64);
            return Ok(self.buf.len());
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
