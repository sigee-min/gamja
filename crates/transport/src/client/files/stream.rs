//! Streaming helpers for `FilesClient::read_stream` and `FilesClient::write_group_slices`.

use crate::{
    client::Connection,
    wire::{self, files as files_wire},
};
use contracts::files::{FilesError, FilesResult, WriteSlice};
use model::{Error, binary::read_u32_le};
use std::io::{self, Read, Write};

pub(super) fn read_files_stream(
    connection: &Connection,
    inode: u64,
    version: Option<(u64, u64)>,
    offset: u64,
    length: u64,
    output: &mut dyn Write,
) -> FilesResult<u64> {
    if length > connection.max_stream_bytes() || offset.checked_add(length).is_none() {
        return Err(FilesError::invalid("invalid files read range"));
    }
    let enc = wire::Encoder::json_request(
        files_wire::CMD_READ,
        &files_wire::ReadReq {
            inode,
            version,
            offset,
            length,
        },
    )
    .map_err(FilesError::from)?;
    let body = enc.finish().map_err(FilesError::from)?;
    let response = connection
        .post(files_wire::PATH_READ, body)
        .map_err(FilesError::from)?;
    if !response.is_success() {
        return connection
            .decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected files read error reply".into(),
                ))
            })
            .map_err(FilesError::from);
    }

    let max_bytes = length.saturating_add(files_wire::MAX_FILES_STREAM_ERROR_FRAME as u64 + 16);
    let mut tag: Option<u8> = None;
    let mut copied = 0u64;
    let mut err_buf = Vec::new();
    wire::stream::decode_bounded(&mut response.into_reader(), max_bytes, |mut chunk| {
        if tag.is_none() {
            if chunk.is_empty() {
                return Ok(());
            }
            tag = Some(chunk[0]);
            chunk = &chunk[1..];
            if !matches!(tag, Some(0 | 1)) {
                return Err(Error::Corruption("invalid files read stream tag".into()));
            }
        }
        if tag == Some(0) {
            if !chunk.is_empty() {
                let next = copied
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| Error::Corruption("files read length overflow".into()))?;
                if next > length {
                    return Err(Error::Corruption(
                        "files read stream exceeded requested length".into(),
                    ));
                }
                output.write_all(chunk)?;
                copied = next;
            }
        } else {
            if err_buf.len() + chunk.len() > 4 + files_wire::MAX_FILES_STREAM_ERROR_FRAME {
                return Err(Error::Corruption("files read error exceeds bound".into()));
            }
            err_buf.extend_from_slice(chunk);
        }
        Ok(())
    })
    .map_err(FilesError::from)?;

    match tag {
        Some(0) => Ok(copied),
        Some(1) => {
            if err_buf.len() < 4 {
                return Err(FilesError::io("truncated remote files read error"));
            }
            let elen = read_u32_le(&err_buf[..4]).map_err(FilesError::from)? as usize;
            if err_buf.len() != 4 + elen {
                return Err(FilesError::io("malformed remote files read error length"));
            }
            let err = files_wire::decode_files_stream_error(&err_buf[4..])
                .map_err(|_| FilesError::io("malformed remote files read error frame"))?;
            Err(err)
        }
        _ => Err(FilesError::io("empty files read stream")),
    }
}

pub(super) struct WriteGroupPayloadReader<'a, 'b> {
    pub(super) ops: &'a [WriteSlice<'b>],
    pub(super) index: usize,
    pub(super) offset: usize,
}

impl Read for WriteGroupPayloadReader<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        while written < buf.len() && self.index < self.ops.len() {
            let data = &self.ops[self.index].data[self.offset..];
            if data.is_empty() {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let n = data.len().min(buf.len() - written);
            buf[written..written + n].copy_from_slice(&data[..n]);
            self.offset += n;
            written += n;
            if self.offset == self.ops[self.index].data.len() {
                self.index += 1;
                self.offset = 0;
            }
        }
        Ok(written)
    }
}
