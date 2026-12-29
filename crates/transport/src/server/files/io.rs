//! Streaming file read (`/v1/files/read`) and write (`/v1/files/write`) RPC handlers.

use crate::{
    server::{MemoryReserve, ResponseBody, ServerState, dispatch::RpcRequest, limits, work},
    wire::{self, Decoder, Encoder, files as files_wire},
};
use contracts::files::{FilesError, FilesPort};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::{
    io::{self, Read, Write},
    sync::Arc,
};

/// Streams file data framed with a leading `[0u8]` (Ok) or `[1u8][u32 len][GJFE01(FilesError)]`
/// so exact [`FilesError`] variants survive over `/v1/files/read` with O(64 KiB) server RAM.
struct FilesReadStreamWriter<'a> {
    inner: &'a mut dyn Write,
    started_data: bool,
}

impl<'a> FilesReadStreamWriter<'a> {
    fn new(inner: &'a mut dyn Write) -> Self {
        Self {
            inner,
            started_data: false,
        }
    }

    fn finish_ok(&mut self) -> io::Result<()> {
        if !self.started_data {
            self.inner.write_all(&[0u8])?;
            self.started_data = true;
        }
        Ok(())
    }

    fn finish_error(&mut self, error: FilesError) -> Result<()> {
        if self.started_data {
            return Err(error.into());
        }
        let frame = files_wire::encode_files_stream_error(&error)?;
        let frame_len = model::binary::checked_u32_len(frame.len(), "files stream error frame")?;
        self.inner.write_all(&[1u8])?;
        self.inner.write_all(&frame_len.to_le_bytes())?;
        self.inner.write_all(&frame)?;
        Ok(())
    }
}

impl Write for FilesReadStreamWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.started_data {
            self.inner.write_all(&[0u8])?;
            self.started_data = true;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(in crate::server) async fn read(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let principal = or_reply!(crate::server::extract_caller_principal(request.headers()));
    let permit = or_reply!(work::admit_class(state, Class::Nfs, 4 * wire::FRAME_BYTES).await);
    let bytes = or_reply!(
        limits::body(
            request.into_body(),
            wire::MAX_MESSAGE,
            state.config.request_timeout,
        )
        .await
    );
    let req = or_reply!((|| {
        let (cmd, mut d) = Decoder::request(&bytes)?;
        if cmd != files_wire::CMD_READ {
            return Err(Error::InvalidArgument("invalid files read command".into()));
        }
        let req: files_wire::ReadReq = d.json_request()?;
        d.finish()?;
        if req.length > state.config.max_stream_bytes
            || req.offset.checked_add(req.length).is_none()
        {
            return Err(Error::InvalidArgument("invalid files read range".into()));
        }
        Ok(req)
    })());
    let max_stream_bytes = req
        .length
        .saturating_add(files_wire::MAX_FILES_STREAM_ERROR_FRAME as u64 + 16)
        .min(u64::MAX - 64);
    work::stream_bounded(permit, max_stream_bytes, move |output| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            let _lease = lease;
            let mut writer = FilesReadStreamWriter::new(output);
            match port.read_stream(req.inode, req.version, req.offset, req.length, &mut writer) {
                Ok(_) => {
                    writer.finish_ok()?;
                    Ok(())
                }
                Err(files_err) => writer.finish_error(files_err),
            }
        })
    })
}

pub(in crate::server) async fn write(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let principal = or_reply!(crate::server::extract_caller_principal(request.headers()));
    let max_stream = state.config.max_stream_bytes;
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_class(
        request.into_body(),
        state,
        Class::Nfs,
        4 + files_wire::MAX_WRITE_HEADER_BYTES,
        move |input| {
            contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
                let _lease = lease;
                handle_files_write(port.as_ref(), input, max_stream, memory_reserve.as_deref())
            })
        },
    )
    .await
}

fn handle_files_write(
    port: &dyn FilesPort,
    input: &mut dyn Read,
    max_stream: u64,
    memory_reserve: Option<&MemoryReserve>,
) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    input.read_exact(&mut len_buf)?;
    let hdr_len = u32::from_le_bytes(len_buf) as usize;
    if hdr_len == 0 || hdr_len > files_wire::MAX_WRITE_HEADER_BYTES {
        return Err(Error::InvalidArgument(
            "oversized files write RPC header".into(),
        ));
    }
    let mut hdr_bytes = vec![0u8; hdr_len];
    input.read_exact(&mut hdr_bytes)?;
    let (cmd, mut d) = Decoder::request(&hdr_bytes)?;
    if cmd != files_wire::CMD_WRITE {
        return Err(Error::InvalidArgument(
            "unknown files write RPC command".into(),
        ));
    }
    let hdr: files_wire::WriteHeader = d.json_request()?;
    d.finish()?;
    handle_write_command(port, hdr, input, max_stream, memory_reserve)
}

type ReservedWritePayload = (Vec<u8>, Option<Box<dyn Send + Sync>>);

fn read_bounded_write_payload(
    input: &mut dyn Read,
    length: usize,
    max_stream: u64,
    memory_reserve: Option<&MemoryReserve>,
    limit_message: &str,
) -> Result<ReservedWritePayload> {
    if length > files_wire::MAX_SINGLE_WRITE_BYTES || length as u64 > max_stream {
        return Err(Error::ResourceExhausted(limit_message.to_owned().into()));
    }
    let mem = if length > 0 {
        memory_reserve.map(|r| r(length)).transpose()?
    } else {
        None
    };
    let mut data = vec![0u8; length];
    if length > 0 {
        input.read_exact(&mut data)?;
    }
    ensure_eof(input)?;
    Ok((data, mem))
}

fn handle_write_command(
    port: &dyn FilesPort,
    hdr: files_wire::WriteHeader,
    input: &mut dyn Read,
    max_stream: u64,
    memory_reserve: Option<&MemoryReserve>,
) -> Result<Vec<u8>> {
    match hdr {
        files_wire::WriteHeader::Write {
            inode,
            offset,
            length,
        } => {
            let (data, _mem) = read_bounded_write_payload(
                input,
                length,
                max_stream,
                memory_reserve,
                "files write exceeds RPC server limit",
            )?;
            let res = port.write(inode, offset, &data).map(|n| n as u64);
            Encoder::json_response(&res)
        }
        files_wire::WriteHeader::WriteChecked {
            inode,
            generation,
            change,
            offset,
            length,
        } => {
            let (data, _mem) = read_bounded_write_payload(
                input,
                length,
                max_stream,
                memory_reserve,
                "files write_checked exceeds RPC server limit",
            )?;
            let res = port
                .write_checked(inode, generation, change, offset, &data)
                .map(|n| n as u64);
            Encoder::json_response(&res)
        }
        files_wire::WriteHeader::ReplaceFile {
            parent,
            name,
            condition,
            application_metadata,
            properties,
        } => {
            files_wire::validate_replace_header(&application_metadata, properties.as_deref())?;
            let mut bounded = wire::input::BoundedInput::new(input, max_stream);
            let res = port.replace_file(
                parent,
                &name,
                condition,
                &application_metadata,
                properties.as_deref(),
                &mut bounded,
            );
            Encoder::json_response(&res)
        }
    }
}

fn ensure_eof(input: &mut dyn Read) -> Result<()> {
    let mut extra = [0u8; 1];
    if input.read(&mut extra)? != 0 {
        return Err(Error::InvalidArgument(
            "trailing bytes in files write RPC".into(),
        ));
    }
    Ok(())
}
