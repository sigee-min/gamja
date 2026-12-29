use md5::{Digest, Md5};
use s3s::dto::CompletedPart;
use std::{
    io::{self, Read, Write},
    sync::Arc,
};

use super::*;

/// Bounded per-reader read-ahead chunk size (2 MiB) for multipart part assembly.
pub(crate) const PARTS_READ_CHUNK_BYTES: usize = 2 * 1024 * 1024;

struct Current {
    record: PartRecord,
    object: model::ObjectInfo,
    offset: u64,
    hash: Md5,
}

struct LimitedVecWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
}

impl Write for LimitedVecWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.buf.len());
        if bytes.len() > remaining {
            return Err(io::Error::other("storage exceeded requested range"));
        }
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// At most one part descriptor and one bounded 2 MiB reusable read-ahead buffer,
/// never all part bodies/descriptors.
pub(super) struct PartsReader {
    state: Arc<crate::server::State>,
    upload: String,
    dataset: u64,
    selected: Arc<Vec<CompletedPart>>,
    index: usize,
    current: Option<Current>,
    buffer: Vec<u8>,
    buf_pos: usize,
}

impl PartsReader {
    pub(super) fn new(
        state: Arc<crate::server::State>,
        upload: String,
        dataset: u64,
        selected: Arc<Vec<CompletedPart>>,
    ) -> Self {
        Self {
            state,
            upload,
            dataset,
            selected,
            index: 0,
            current: None,
            buffer: Vec::new(),
            buf_pos: 0,
        }
    }

    fn load_next_part(&mut self) -> io::Result<bool> {
        let Some(selected) = self.selected.get(self.index) else {
            return Ok(false);
        };
        self.index += 1;
        let number = selected
            .part_number
            .ok_or_else(|| io_error("missing part number"))?;
        let record = super::records::load_part_by_number(&self.state, &self.upload, number)
            .map_err(io_error)?
            .ok_or_else(|| io_error("missing part"))?
            .value;
        if record.dataset != self.dataset
            || record.part.number != number
            || record.part.version != 1
            || record.part.bytes > self.state.config.limits.max_object_bytes
            || selected.e_tag.as_ref().and_then(s3s::dto::ETag::as_strong)
                != Some(record.part.etag.as_str())
        {
            return Err(io_error("part identity mismatch"));
        }
        crate::server::safe_id(&record.part.data).map_err(io_error)?;
        let object = self
            .state
            .config
            .multipart
            .persistent_state
            .parts
            .head_object(
                model::DatasetId(record.dataset),
                &data_key(&self.upload, &record.part.data),
            )
            .map_err(io_error)?;
        if object.size != record.part.bytes {
            return Err(io_error("part size mismatch"));
        }
        self.current = Some(Current {
            record,
            object,
            offset: 0,
            hash: Md5::new(),
        });
        Ok(true)
    }

    fn refill_buffer(&mut self) -> io::Result<bool> {
        loop {
            if self.current.is_none() && !self.load_next_part()? {
                return Ok(false);
            }
            let remaining = self
                .current
                .as_ref()
                .map_or(0, |part| part.record.part.bytes - part.offset);
            if remaining == 0 {
                if let Some(part) = self.current.take()
                    && model::hex::encode(&part.hash.finalize()) != part.record.part.etag
                {
                    return Err(io_error("checksum mismatch"));
                }
                continue;
            }
            let fetch_len = remaining.min(PARTS_READ_CHUNK_BYTES as u64) as usize;
            self.buffer.clear();
            self.buf_pos = 0;
            self.buffer.reserve_exact(fetch_len);
            let finished = {
                let current = self
                    .current
                    .as_mut()
                    .ok_or_else(|| io_error("missing current part"))?;
                let mut writer = LimitedVecWriter {
                    buf: &mut self.buffer,
                    limit: fetch_len,
                };
                if let Err(err) = self
                    .state
                    .config
                    .multipart
                    .persistent_state
                    .parts
                    .get_range(
                        &current.object,
                        current.offset,
                        fetch_len as u64,
                        &mut writer,
                    )
                {
                    self.buffer.clear();
                    self.buf_pos = 0;
                    return Err(io_error(err));
                }
                if self.buffer.len() != fetch_len {
                    self.buffer.clear();
                    self.buf_pos = 0;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Truncated private multipart body",
                    ));
                }
                current.hash.update(&self.buffer);
                current.offset += fetch_len as u64;
                current.offset == current.record.part.bytes
            };
            if finished
                && let Some(part) = self.current.take()
                && model::hex::encode(&part.hash.finalize()) != part.record.part.etag
            {
                self.buffer.clear();
                self.buf_pos = 0;
                return Err(io_error("checksum mismatch"));
            }
            return Ok(true);
        }
    }
}

fn io_error(_error: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid persisted multipart data",
    )
}

impl Read for PartsReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.buf_pos == self.buffer.len() && !self.refill_buffer()? {
            return Ok(0);
        }
        let available = &self.buffer[self.buf_pos..];
        let count = available.len().min(output.len());
        output[..count].copy_from_slice(&available[..count]);
        self.buf_pos += count;
        Ok(count)
    }
}
