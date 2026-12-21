use super::{Encoder, STREAM_MAGIC, VERSION};
#[cfg(any(feature = "object", feature = "block"))]
use super::{Decoder, FRAME_BYTES, MAX_ERROR};
use bytes::Bytes;
#[cfg(any(feature = "object", feature = "block"))]
use model::Error;
use model::Result;
#[cfg(any(feature = "object", feature = "block"))]
use model::io::trace::{read_failure, read_io_failure};
#[cfg(any(feature = "object", feature = "block"))]
use std::io::{Read, Write};

pub(crate) fn prefix() -> Bytes {
    let mut b = Vec::with_capacity(10);
    b.extend_from_slice(STREAM_MAGIC);
    b.extend_from_slice(&VERSION.to_le_bytes());
    Bytes::from(b)
}

pub(crate) fn data(payload: &[u8]) -> Bytes {
    let mut b = Vec::with_capacity(payload.len() + 5);
    b.extend_from_slice(&data_header(payload.len()));
    b.extend_from_slice(payload);
    Bytes::from(b)
}
pub(crate) fn data_header(bytes: usize) -> [u8; 5] {
    let mut header = [1; 5];
    header[1..].copy_from_slice(&(bytes as u32).to_le_bytes());
    header
}

#[cfg(feature = "block")]
pub(crate) fn fill_frame(
    length: usize,
    read: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<Vec<u8>> {
    debug_assert!((1..=FRAME_BYTES).contains(&length));
    let header = data_header(length);
    let mut frame = Vec::with_capacity(length + header.len());
    frame.extend_from_slice(&header);
    frame.resize(length + header.len(), 0);
    read(&mut frame[header.len()..])?;
    Ok(frame)
}

pub(crate) fn terminal(result: Result<()>) -> Bytes {
    let (kind, payload) = match result {
        Ok(()) => (0, Vec::new()),
        Err(error) => {
            let mut e = Encoder::raw();
            e.domain_error(&error);
            (2, e.finish().unwrap_or_default())
        }
    };
    let mut b = Vec::with_capacity(payload.len() + 5);
    b.push(kind);
    b.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    b.extend_from_slice(&payload);
    Bytes::from(b)
}

#[cfg(any(feature = "object", feature = "block"))]
pub(crate) fn decode(reader: &mut dyn Read, expected: u64, output: &mut dyn Write) -> Result<()> {
    decode_frames(reader, expected, true, |chunk| {
        output.write_all(chunk).map_err(Into::into)
    })?;
    Ok(())
}

#[cfg(feature = "files")]
pub(crate) fn decode_bounded(
    reader: &mut dyn Read,
    max_bytes: u64,
    emit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    decode_frames(reader, max_bytes, false, emit)
}

#[cfg(any(feature = "object", feature = "block"))]
fn decode_frames(
    reader: &mut dyn Read,
    limit: u64,
    exact: bool,
    mut emit: impl FnMut(&[u8]) -> Result<()>,
) -> Result<u64> {
    let mut header = [0u8; 10];
    read_stream_exact(reader, &mut header, "rpc_stream_prefix", limit, 0)?;
    if &header[..8] != STREAM_MAGIC || model::binary::read_u16_le(&header[8..])? != VERSION {
        return Err(Error::Corruption("unsupported RPC stream version".into()));
    }
    let mut received = 0u64;
    let mut buffer = None;
    loop {
        let mut frame = [0; 5];
        read_stream_exact(reader, &mut frame, "rpc_frame_header", limit, received)?;
        let length = model::binary::read_u32_le(&frame[1..])? as usize;
        match frame[0] {
            0 if length == 0 => {
                if exact && received != limit {
                    return Err(Error::Corruption("RPC stream ended at wrong length".into()));
                }
                let mut extra = [0; 1];
                let extra_bytes = reader.read(&mut extra).map_err(|error| {
                    read_io_failure("rpc_stream_trailer", limit, received, &error);
                    incomplete(error)
                })?;
                if extra_bytes != 0 {
                    return Err(Error::Corruption("trailing RPC stream bytes".into()));
                }
                return Ok(received);
            }
            1 if length > 0 && length <= FRAME_BYTES => {
                let next = received
                    .checked_add(length as u64)
                    .ok_or_else(|| Error::Corruption("RPC stream length overflow".into()))?;
                if next > limit {
                    return Err(Error::Corruption(
                        if exact {
                            "RPC stream exceeds requested range"
                        } else {
                            "RPC stream exceeds allowed byte bound"
                        }
                        .into(),
                    ));
                }
                let scratch = buffer
                    .get_or_insert_with(|| vec![0; limit.min(FRAME_BYTES as u64) as usize]);
                read_stream_exact(
                    reader,
                    &mut scratch[..length],
                    "rpc_frame_payload",
                    limit,
                    received,
                )?;
                let res = emit(&scratch[..length]);
                if exact && let Err(error) = &res {
                    read_failure("rpc_frame_forward", limit, received, error);
                }
                res?;
                received = next;
            }
            2 if length <= MAX_ERROR + 8 => {
                let mut err_buf = [0; MAX_ERROR + 8];
                read_stream_exact(
                    reader,
                    &mut err_buf[..length],
                    "rpc_terminal_read",
                    limit,
                    received,
                )?;
                let mut d = Decoder::raw(&err_buf[..length])?;
                let error = d.remote_error()?;
                d.finish()?;
                if exact {
                    read_failure("rpc_owner_terminal", limit, received, &error);
                }
                return Err(error);
            }
            _ => return Err(Error::Corruption("invalid RPC stream frame".into())),
        }
    }
}

#[cfg(any(feature = "object", feature = "block"))]
fn read_stream_exact(
    reader: &mut dyn Read,
    buffer: &mut [u8],
    stage: &str,
    expected: u64,
    received: u64,
) -> Result<()> {
    reader.read_exact(buffer).map_err(|error| {
        read_io_failure(stage, expected, received, &error);
        incomplete(error)
    })
}

#[cfg(any(feature = "object", feature = "block"))]
fn incomplete(error: std::io::Error) -> Error {
    Error::OutcomeUnknown(format!("RPC stream incomplete: {}", error.kind()).into())
}
