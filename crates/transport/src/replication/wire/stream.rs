//! Bounded streaming decoder for `GJRPCSTM`-framed `FetchLogReply` responses.

use super::{FETCH_LOG_REPLY_HEADER_BYTES, read_batch_body};
use crate::wire::{Decoder, VERSION};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, MAX_FETCH_LOG_BYTES, MAX_FETCH_LOG_ENTRIES,
};
use model::{
    Error, Result,
    binary::{ByteCursor, read_u16_le, read_u32_le},
};
use std::io::{self, BufReader, Read};

/// Stream-decode one `GJRPCSTM`-framed `FetchLogReply` directly from `reader` in one pass,
/// enforcing per-frame (`1..=FRAME_BYTES`) and total wire/payload ceilings without buffering
/// the entire response in an intermediate `Vec<u8>`.
pub(crate) fn read_fetch_log_reply_stream<R: Read>(
    reader: R,
    max_wire_bytes: u64,
) -> Result<FetchLogReply> {
    let mut stream = BoundedStreamReader::new(reader, max_wire_bytes);
    match read_fetch_log_reply_from_reader(&mut stream) {
        Ok(reply) => {
            stream.finish()?;
            Ok(reply)
        }
        Err(err) => {
            if let Some(stream_err) = stream.error.take() {
                return Err(stream_err);
            }
            if matches!(
                err,
                Error::Io(ref io_err) if io_err.kind() == io::ErrorKind::UnexpectedEof
            ) {
                return Err(Error::Corruption("truncated FetchLog reply".into()));
            }
            Err(err)
        }
    }
}

fn read_fetch_log_reply_from_reader(reader: &mut dyn Read) -> Result<FetchLogReply> {
    let mut header = [0u8; FETCH_LOG_REPLY_HEADER_BYTES];
    reader
        .read_exact(&mut header)
        .map_err(|_| Error::Corruption("truncated FetchLog reply header".into()))?;
    let mut cur = ByteCursor::new(&header);
    let term = AuthorityTerm(cur.read_u64_le()?);
    let leader_commit = cur.read_u64_le()?;
    let earliest_retained_order = cur.read_u64_le()?;
    let has_more = match cur.read_u8()? {
        0 => false,
        1 => true,
        _ => {
            return Err(Error::Corruption(
                "invalid FetchLog reply has_more flag".into(),
            ));
        }
    };
    let batch_count = cur.read_u32_le()? as usize;
    if batch_count > MAX_FETCH_LOG_ENTRIES {
        return Err(Error::Corruption(
            "FetchLog reply batch count exceeds bound".into(),
        ));
    }
    let mut batches = Vec::with_capacity(batch_count);
    let mut total_payload = 0u64;
    let mut unused_leases = Vec::new();
    for _ in 0..batch_count {
        let remaining = (MAX_FETCH_LOG_BYTES as u64).saturating_sub(total_payload);
        let batch = read_batch_body(reader, remaining, None, &mut unused_leases)?;
        total_payload += batch.total_payload_bytes() as u64;
        batches.push(batch);
    }
    Ok(FetchLogReply {
        source_store: model::binary::read_bytes(&header[29..])?,
        term,
        leader_commit,
        earliest_retained_order,
        batches,
        has_more,
    })
}

struct BoundedStreamReader<R> {
    inner: BufReader<R>,
    max_wire_bytes: u64,
    received: u64,
    frame_remaining: usize,
    header_verified: bool,
    eof: bool,
    error: Option<Error>,
}

impl<R: Read> BoundedStreamReader<R> {
    fn new(reader: R, max_wire_bytes: u64) -> Self {
        Self {
            inner: BufReader::new(reader),
            max_wire_bytes,
            received: 0,
            frame_remaining: 0,
            header_verified: false,
            eof: false,
            error: None,
        }
    }

    fn verify_header(&mut self) -> Result<()> {
        let mut header = [0u8; 10];
        self.inner.read_exact(&mut header).map_err(|err| {
            Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()).into())
        })?;
        if &header[..8] != crate::wire::STREAM_MAGIC || read_u16_le(&header[8..10])? != VERSION {
            return Err(Error::Corruption("unsupported RPC stream version".into()));
        }
        Ok(())
    }

    fn next_frame(&mut self) -> Result<bool> {
        let mut frame = [0u8; 5];
        self.inner.read_exact(&mut frame).map_err(|err| {
            Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()).into())
        })?;
        let length = read_u32_le(&frame[1..])? as usize;
        match frame[0] {
            0 if length == 0 => {
                let mut extra = [0u8; 1];
                let extra_bytes = self.inner.read(&mut extra).map_err(|err| {
                    Error::OutcomeUnknown(format!("RPC stream incomplete: {}", err.kind()).into())
                })?;
                if extra_bytes != 0 {
                    return Err(Error::Corruption("trailing RPC stream bytes".into()));
                }
                self.eof = true;
                Ok(false)
            }
            1 if length > 0 && length <= crate::wire::FRAME_BYTES => {
                let next = self
                    .received
                    .checked_add(length as u64)
                    .ok_or_else(|| Error::Corruption("RPC stream length overflow".into()))?;
                if next > self.max_wire_bytes {
                    return Err(Error::Corruption(
                        "RPC stream exceeds allowed byte bound".into(),
                    ));
                }
                self.received = next;
                self.frame_remaining = length;
                Ok(true)
            }
            2 if length <= crate::wire::MAX_ERROR + 8 => {
                let mut err_buf = [0u8; crate::wire::MAX_ERROR + 8];
                self.inner
                    .read_exact(&mut err_buf[..length])
                    .map_err(|err| {
                        Error::OutcomeUnknown(
                            format!("RPC stream incomplete: {}", err.kind()).into(),
                        )
                    })?;
                let mut d = Decoder::raw(&err_buf[..length])?;
                let remote_err = d.remote_error()?;
                d.finish()?;
                Err(remote_err)
            }
            _ => Err(Error::Corruption("invalid RPC stream frame".into())),
        }
    }

    fn finish(mut self) -> Result<()> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        if !self.header_verified {
            self.verify_header()?;
            self.header_verified = true;
        }
        if self.frame_remaining > 0 {
            return Err(Error::Corruption("trailing bytes in FetchLog reply".into()));
        }
        if !self.eof && self.next_frame()? {
            return Err(Error::Corruption("trailing bytes in FetchLog reply".into()));
        }
        Ok(())
    }
}

impl<R: Read> Read for BoundedStreamReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.eof || buf.is_empty() {
            return Ok(0);
        }
        if let Some(err) = self.error.as_ref() {
            return Err(io::Error::other(err.to_string()));
        }
        if !self.header_verified {
            if let Err(err) = self.verify_header() {
                self.error = Some(err);
                return Err(io::Error::other("RPC stream header failed"));
            }
            self.header_verified = true;
        }
        if self.frame_remaining == 0 {
            match self.next_frame() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(err) => {
                    self.error = Some(err);
                    return Err(io::Error::other("RPC stream frame failed"));
                }
            }
        }
        let to_read = buf.len().min(self.frame_remaining);
        match self.inner.read(&mut buf[..to_read]) {
            Ok(0) => {
                self.error = Some(Error::OutcomeUnknown(
                    "RPC stream incomplete: UnexpectedEof".into(),
                ));
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated RPC stream frame payload",
                ))
            }
            Ok(n) => {
                self.frame_remaining -= n;
                Ok(n)
            }
            Err(err) => {
                self.error = Some(Error::OutcomeUnknown(
                    format!("RPC stream incomplete: {}", err.kind()).into(),
                ));
                Err(err)
            }
        }
    }
}
