//! Wire framing and single typed metadata contract for `/v1/files*`
//! (`contracts::files::FilesPort`, commands `60..=79`).
//!
//! Metadata operations bind `(cmd, payload, response, handler)` once inside
//! `GJRPCREQ`/`GJRPCRSP` envelopes while preserving exact [`FilesError`] and
//! [`WriteGroupError`] variants. Data transfers stream over `/v1/files/read`
//! (`GJRPCSTM`) and `/v1/files/write` with O(64 KiB) server memory.

use super::{Encoder, MAX_ERROR, MAX_METADATA};
use contracts::files::{
    EntryCondition, FileProperty, FilesError, TreeEditRequest, WritePrecondition,
};
use model::{
    Error, Result,
    binary::{
        BLAKE3_TRAILER_LEN, ByteCursor, Magic, checked_u32_len, seal_blake3_frame_with,
        verify_blake3_frame,
    },
};
use serde::{Deserialize, Serialize};

pub(crate) const PATH: &str = "/v1/files";
pub(crate) const PATH_READ: &str = "/v1/files/read";
pub(crate) const PATH_WRITE: &str = "/v1/files/write";

pub(crate) const CMD_READDIR: u8 = 64;
pub(crate) const CMD_REMOVE: u8 = 66;
pub(crate) const CMD_RENAME: u8 = 67;
pub(crate) const CMD_COMMIT: u8 = 69;
pub(crate) const CMD_READ: u8 = 74;
pub(crate) const CMD_WRITE: u8 = 75;
pub(crate) const CMD_WRITE_GROUP: u8 = 76;
pub(crate) const CMD_TREE_COPY_MOVE: u8 = 79;

/// Maximum serialized header bytes preceding a `/v1/files/write` streaming payload.
pub(crate) const MAX_WRITE_HEADER_BYTES: usize = 64 * 1024;
/// Maximum single in-memory write slice accepted for `write`/`write_checked` (4 MiB).
pub(crate) const MAX_SINGLE_WRITE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum aggregate payload bytes accepted across a `write_group` batch (8 MiB).
pub(crate) const MAX_WRITE_GROUP_BYTES: usize = 8 * 1024 * 1024;

/// Single authority for simple `/v1/files` metadata operations (empty and single-inode `u64` ops).
macro_rules! for_each_files_simple_op {
    ($cb:ident) => {
        $cb! {
            empty 60, CMD_EXPORT_INFO, export_info => contracts::files::FilesExportInfo;
            inode 61, CMD_GETATTR, getattr => contracts::files::FileAttributes;
            inode 63, CMD_PARENT, parent => u64;
            inode 70, CMD_READLINK, readlink => String;
            inode 72, CMD_OPEN, open => ();
            inode 73, CMD_CLOSE, close => ();
            inode 77, CMD_PROPERTIES_GET, properties_get => Vec<contracts::files::FileProperty>;
        }
    };
}
pub(crate) use for_each_files_simple_op;

/// Single authority for JSON-payload `/v1/files` metadata operations with 1:1 trait bindings.
macro_rules! for_each_files_json_op {
    ($cb:ident) => {
        $cb! {
            62, CMD_LOOKUP, lookup, (directory: u64, name: &str)
                => (u64, String) => u64,
                |p, (d, n)| p.lookup(d, &n);
            65, CMD_CREATE, create, (directory: u64, name: &str, kind: contracts::files::FileKind, attributes: &contracts::files::FileSetAttributes, exclusive_verifier: Option<[u8; 8]>)
                => (u64, String, contracts::files::FileKind, contracts::files::FileSetAttributes, Option<[u8; 8]>) => u64,
                |p, (d, n, k, a, v)| p.create(d, &n, k, &a, v);
            68, CMD_SETATTR, setattr, (inode: u64, attributes: &contracts::files::FileSetAttributes)
                => (u64, contracts::files::FileSetAttributes) => (),
                |p, (i, a)| p.setattr(i, &a);
            71, CMD_LINK, link, (inode: u64, directory: u64, name: &str)
                => (u64, u64, String) => (),
                |p, (i, d, n)| p.link(i, d, &n);
            78, CMD_PROPERTIES_PATCH, properties_patch, (parent: u64, name: &str, condition: contracts::files::EntryCondition, changes: &[contracts::files::PropertyChange])
                => (u64, String, contracts::files::EntryCondition, Vec<contracts::files::PropertyChange>) => contracts::files::FileAttributes,
                |p, (par, n, c, ch)| p.properties_patch(par, &n, c, &ch);
        }
    };
}
pub(crate) use for_each_files_json_op;

macro_rules! define_simple_cmds {
    (
        $( empty $e_cmd:literal, $e_const:ident, $e_fn:ident => $e_resp:ty; )*
        $( inode $i_cmd:literal, $i_const:ident, $i_fn:ident => $i_resp:ty; )*
    ) => {
        $( pub(crate) const $e_const: u8 = $e_cmd; )*
        $( pub(crate) const $i_const: u8 = $i_cmd; )*
    };
}
macro_rules! define_json_cmds {
    ( $( $cmd:literal, $const:ident, $fn:ident, ( $( $arg:ident : $arg_ty:ty ),* ) => $wire_ty:ty => $resp:ty, |$p:ident, $pat:pat_param| $body:expr; )* ) => {
        $( pub(crate) const $const: u8 = $cmd; )*
    };
}
for_each_files_simple_op!(define_simple_cmds);
for_each_files_json_op!(define_json_cmds);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReaddirReq {
    pub directory: u64,
    pub after_cookie: Option<u64>,
    pub after_name: Option<String>,
    pub limit: usize,
    pub include_attrs: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadReq {
    pub inode: u64,
    pub version: Option<(u64, u64)>,
    pub offset: u64,
    pub length: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WriteHeader {
    Write {
        inode: u64,
        offset: u64,
        length: usize,
    },
    WriteChecked {
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        length: usize,
    },
    ReplaceFile {
        parent: u64,
        name: String,
        condition: EntryCondition,
        application_metadata: Vec<u8>,
        properties: Option<Vec<FileProperty>>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WriteGroupItemHeader {
    pub inode: u64,
    pub offset: u64,
    pub length: usize,
    pub precondition: Option<WritePrecondition>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum TreeOpReq {
    TreeEpoch,
    TreeEdit(TreeEditRequest),
    MetadataForVersion {
        inode: u64,
        generation: u64,
        change: u64,
    },
}

pub(crate) fn validate_replace_header(
    application_metadata: &[u8],
    properties: Option<&[FileProperty]>,
) -> Result<()> {
    if application_metadata.len() > MAX_METADATA {
        return Err(Error::InvalidArgument(
            "replace_file application metadata exceeds 16 KiB".into(),
        ));
    }
    if let Some(props) = properties
        && props.len() > contracts::files::MAX_PROPERTY_CHANGES
    {
        return Err(Error::InvalidArgument(
            "replace_file properties exceed limit".into(),
        ));
    }
    Ok(())
}

pub(crate) fn write_upload_prefix<T: Serialize>(cmd: u8, header_dto: &T) -> Result<Vec<u8>> {
    let header_bytes = Encoder::json_request(cmd, header_dto)?.finish()?;
    if header_bytes.len() > MAX_WRITE_HEADER_BYTES {
        return Err(Error::InvalidArgument(
            "files write header exceeds limit".into(),
        ));
    }
    let header_len = checked_u32_len(header_bytes.len(), "files write header")?;
    let mut prefix = Vec::with_capacity(4 + header_bytes.len());
    prefix.extend_from_slice(&header_len.to_le_bytes());
    prefix.extend_from_slice(&header_bytes);
    Ok(prefix)
}

/// Maximum byte length of a sealed `:7000` binary `FilesError` stream trailer frame.
pub(crate) const MAX_FILES_STREAM_ERROR_FRAME: usize =
    Magic::FilesStreamError.len() + 1 + 4 + MAX_ERROR + BLAKE3_TRAILER_LEN;

const ERR_TAG_NOT_FOUND: u8 = 1;
const ERR_TAG_EXISTS: u8 = 2;
const ERR_TAG_NOT_DIRECTORY: u8 = 3;
const ERR_TAG_IS_DIRECTORY: u8 = 4;
const ERR_TAG_NOT_EMPTY: u8 = 5;
const ERR_TAG_INVALID: u8 = 6;
const ERR_TAG_STALE: u8 = 7;
const ERR_TAG_PERMISSION: u8 = 8;
const ERR_TAG_ACCESS: u8 = 9;
const ERR_TAG_READ_ONLY: u8 = 10;
const ERR_TAG_NO_SPACE: u8 = 11;
const ERR_TAG_RESOURCE: u8 = 12;
const ERR_TAG_CONFLICT: u8 = 13;
const ERR_TAG_IO: u8 = 14;

/// Encode a [`FilesError`] into a compact BLAKE3-sealed `GJFE01` binary trailer frame
/// (`magic(6) || tag(1) || [msg_len(4) || utf8_msg] || blake3(32)`) for `:7000` streaming.
pub(crate) fn encode_files_stream_error(error: &FilesError) -> Result<Vec<u8>> {
    let (tag, message): (u8, Option<&str>) = match error {
        FilesError::NotFound => (ERR_TAG_NOT_FOUND, None),
        FilesError::Exists => (ERR_TAG_EXISTS, None),
        FilesError::NotDirectory => (ERR_TAG_NOT_DIRECTORY, None),
        FilesError::IsDirectory => (ERR_TAG_IS_DIRECTORY, None),
        FilesError::NotEmpty => (ERR_TAG_NOT_EMPTY, None),
        FilesError::Invalid { message } => (ERR_TAG_INVALID, Some(message.as_str())),
        FilesError::Stale => (ERR_TAG_STALE, None),
        FilesError::Permission => (ERR_TAG_PERMISSION, None),
        FilesError::Access => (ERR_TAG_ACCESS, None),
        FilesError::ReadOnly => (ERR_TAG_READ_ONLY, None),
        FilesError::NoSpace => (ERR_TAG_NO_SPACE, None),
        FilesError::Resource { message } => (ERR_TAG_RESOURCE, Some(message.as_str())),
        FilesError::Conflict { message } => (ERR_TAG_CONFLICT, Some(message.as_str())),
        FilesError::Io { message } => (ERR_TAG_IO, Some(message.as_str())),
    };
    let bounded_msg = message.map(|m| model::text::truncate_utf8(m, MAX_ERROR));
    let body_hint = 1 + bounded_msg.map_or(0, |m| 4 + m.len());
    seal_blake3_frame_with(Magic::FilesStreamError.as_bytes(), body_hint, |out| {
        out.push(tag);
        if let Some(msg) = bounded_msg {
            let msg_len = checked_u32_len(msg.len(), "files stream error message")?;
            out.extend_from_slice(&msg_len.to_le_bytes());
            out.extend_from_slice(msg.as_bytes());
        }
        Ok(())
    })
}

/// Decode and BLAKE3-verify a compact `GJFE01` binary [`FilesError`] stream trailer frame.
pub(crate) fn decode_files_stream_error(frame: &[u8]) -> Result<FilesError> {
    if frame.len() > MAX_FILES_STREAM_ERROR_FRAME {
        return Err(Error::corruption("files stream error frame exceeds bound"));
    }
    let body = verify_blake3_frame(frame, Magic::FilesStreamError.as_bytes(), 1)?;
    let mut cursor = ByteCursor::new(body);
    let tag = cursor.read_u8()?;
    let read_msg = |c: &mut ByteCursor<'_>| -> Result<String> {
        let len = c
            .read_u32_le()
            .map_err(|_| Error::corruption("truncated files stream error message length"))?
            as usize;
        if len > MAX_ERROR {
            return Err(Error::corruption(
                "files stream error message exceeds bound",
            ));
        }
        let raw = c
            .read_slice(len)
            .map_err(|_| Error::corruption("truncated files stream error message"))?;
        let text = std::str::from_utf8(raw)
            .map_err(|_| Error::corruption("invalid UTF-8 in files stream error message"))?;
        Ok(text.to_owned())
    };
    let error = match tag {
        ERR_TAG_NOT_FOUND => FilesError::NotFound,
        ERR_TAG_EXISTS => FilesError::Exists,
        ERR_TAG_NOT_DIRECTORY => FilesError::NotDirectory,
        ERR_TAG_IS_DIRECTORY => FilesError::IsDirectory,
        ERR_TAG_NOT_EMPTY => FilesError::NotEmpty,
        ERR_TAG_INVALID => FilesError::Invalid {
            message: read_msg(&mut cursor)?,
        },
        ERR_TAG_STALE => FilesError::Stale,
        ERR_TAG_PERMISSION => FilesError::Permission,
        ERR_TAG_ACCESS => FilesError::Access,
        ERR_TAG_READ_ONLY => FilesError::ReadOnly,
        ERR_TAG_NO_SPACE => FilesError::NoSpace,
        ERR_TAG_RESOURCE => FilesError::Resource {
            message: read_msg(&mut cursor)?,
        },
        ERR_TAG_CONFLICT => FilesError::Conflict {
            message: read_msg(&mut cursor)?,
        },
        ERR_TAG_IO => FilesError::Io {
            message: read_msg(&mut cursor)?,
        },
        _ => {
            return Err(Error::corruption("unknown files stream error discriminant"));
        }
    };
    if !cursor.is_empty() {
        return Err(Error::corruption(
            "trailing bytes in files stream error frame",
        ));
    }
    Ok(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn files_stream_error_binary_codec_contract() {
        let samples = [
            FilesError::NotFound,
            FilesError::Exists,
            FilesError::NotDirectory,
            FilesError::IsDirectory,
            FilesError::NotEmpty,
            FilesError::invalid("bad range"),
            FilesError::Stale,
            FilesError::Permission,
            FilesError::Access,
            FilesError::ReadOnly,
            FilesError::NoSpace,
            FilesError::resource("quota exceeded"),
            FilesError::conflict("etag mismatch"),
            FilesError::io("disk read failed"),
            FilesError::io(""),
        ];
        for sample in &samples {
            assert_codec_contract(sample, encode_files_stream_error, decode_files_stream_error);
        }
        assert_rejects_legacy_json(decode_files_stream_error);
        let huge = FilesError::io("가".repeat(MAX_ERROR));
        let encoded = encode_files_stream_error(&huge).unwrap();
        assert!(encoded.len() <= MAX_FILES_STREAM_ERROR_FRAME);
        let decoded = decode_files_stream_error(&encoded).unwrap();
        match decoded {
            FilesError::Io { message } => assert!(message.len() <= MAX_ERROR),
            other => panic!("unexpected decoded variant: {other:?}"),
        }
    }
}
