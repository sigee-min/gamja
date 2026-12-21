//! PostgreSQL v3 wire protocol (`:5432`) frame reader and writer.

use super::preauth::{
    MAX_AUTH_FRAME_BYTES, MAX_STARTUP_PACKET_BYTES, PreAuthBytes, PreAuthLease,
    PreAuthMemoryBudget, STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES, read_bounded_preauth_body,
    startup_param_entry_bytes,
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const PG_PROTOCOL_V3: i32 = 196_608;
pub const PG_SSL_REQUEST: i32 = 80_877_103;
pub const PG_CANCEL_REQUEST: i32 = 80_877_102;
/// Minimum configurable post-auth pgwire frontend frame ceiling (`64 KiB`).
pub const MIN_PG_FRAME_BYTES: usize = 64 * 1024;
/// Default post-auth pgwire frontend frame ceiling (`4 MiB`).
pub const DEFAULT_MAX_PG_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum configurable post-auth pgwire frontend frame ceiling (`8 MiB`).
pub const MAX_PG_FRAME_BYTES_CEILING: usize = 8 * 1024 * 1024;
/// Default node-wide shared memory admission budget across active pgwire frames (`32 MiB`).
pub const DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES: usize = 32 * 1024 * 1024;
/// Maximum scratch buffer capacity retained per idle pgwire connection (`64 KiB`).
pub const PG_FRAME_IDLE_RETAIN_BYTES: usize = 64 * 1024;
/// Default deadline to finish receiving an in-progress post-auth pgwire frame once its
/// first byte has arrived (`30s`).
pub const DEFAULT_PG_FRAME_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Clamp a configured pgwire frame ceiling into `[MIN_PG_FRAME_BYTES, MAX_PG_FRAME_BYTES_CEILING]`.
pub const fn clamp_max_pg_frame_bytes(bytes: usize) -> usize {
    if bytes < MIN_PG_FRAME_BYTES {
        MIN_PG_FRAME_BYTES
    } else if bytes > MAX_PG_FRAME_BYTES_CEILING {
        MAX_PG_FRAME_BYTES_CEILING
    } else {
        bytes
    }
}

/// Initial untagged packet sent by a PostgreSQL client upon TCP connect.
#[derive(Debug)]
pub enum StartupPacket {
    SslRequest,
    CancelRequest {
        pid: i32,
        secret: i32,
    },
    Startup {
        params: BTreeMap<String, String>,
        lease: PreAuthLease,
    },
}

/// Tagged frontend message sent after startup completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontendMessage {
    Password(Vec<u8>),
    Query(String),
    Parse {
        name: String,
        sql: String,
        param_oids: Vec<u32>,
    },
    Bind {
        portal: String,
        statement: String,
        param_formats: Vec<i16>,
        params: Vec<Option<Vec<u8>>>,
        result_formats: Vec<i16>,
    },
    Describe {
        kind: u8,
        name: String,
    },
    Execute {
        portal: String,
        max_rows: i32,
    },
    Close {
        kind: u8,
        name: String,
    },
    Flush,
    Sync,
    CopyData(Vec<u8>),
    CopyDone,
    CopyFail(String),
    Terminate,
}

/// Read the untagged startup packet (`SSLRequest`, `CancelRequest`, or `StartupMessage`).
///
/// Validates the packet code and exact/bounded length before allocating any payload buffer,
/// accounts both raw input and owned parsed parameters against `budget`, and keeps the
/// parameter lease attached to `StartupPacket::Startup`.
pub async fn read_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    budget: &Arc<PreAuthMemoryBudget>,
) -> RdbResult<StartupPacket> {
    let len = reader
        .read_i32()
        .await
        .map_err(|e| RdbError::internal(format!("failed reading PG startup length: {e}")))?;
    if len < 8 {
        return Err(RdbError::syntax("invalid PostgreSQL startup packet length"));
    }
    let code = reader
        .read_i32()
        .await
        .map_err(|e| RdbError::internal(format!("failed reading PG startup code: {e}")))?;
    match code {
        PG_SSL_REQUEST => {
            if len != 8 {
                return Err(RdbError::syntax("malformed SSLRequest packet length"));
            }
            Ok(StartupPacket::SslRequest)
        }
        PG_CANCEL_REQUEST => {
            if len != 16 {
                return Err(RdbError::syntax("malformed CancelRequest packet length"));
            }
            let mut body = [0u8; 8];
            reader.read_exact(&mut body).await.map_err(|e| {
                RdbError::internal(format!("failed reading PG CancelRequest payload: {e}"))
            })?;
            let pid = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let secret = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            Ok(StartupPacket::CancelRequest { pid, secret })
        }
        PG_PROTOCOL_V3 => {
            let total_len = len as usize;
            if total_len > MAX_STARTUP_PACKET_BYTES {
                return Err(RdbError::syntax(
                    "PostgreSQL startup packet exceeds maximum length",
                ));
            }
            let body = read_bounded_preauth_body(
                reader,
                total_len - 8,
                budget,
                "failed reading PG startup payload",
            )
            .await?;
            let mut params = BTreeMap::new();
            let mut params_lease = budget.lease();
            let mut pos = 0;
            while pos < body.len() && body[pos] != 0 {
                let (k, next) = read_cstr_slice(&body, pos)?;
                let (v, after) = read_cstr_slice(&body, next)?;
                let base_overhead =
                    usize::from(params.is_empty()) * STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES;
                let entry_bytes =
                    base_overhead.saturating_add(startup_param_entry_bytes(k.len(), v.len()));
                if !params_lease.try_reserve(entry_bytes) {
                    return Err(RdbError::internal("pgwire pre-auth memory budget exceeded"));
                }
                let (key, val) = (k.to_owned(), v.to_owned());
                let extra_cap =
                    key.capacity().saturating_sub(k.len()) + val.capacity().saturating_sub(v.len());
                if extra_cap > 0 && !params_lease.try_reserve(extra_cap) {
                    return Err(RdbError::internal("pgwire pre-auth memory budget exceeded"));
                }
                let key_cap = key.capacity();
                if let Some(prev) = params.insert(key, val) {
                    params_lease.release(startup_param_entry_bytes(key_cap, prev.capacity()));
                }
                pos = after;
            }
            drop(body);
            Ok(StartupPacket::Startup {
                params,
                lease: params_lease,
            })
        }
        other => Err(RdbError::feature_not_supported(format!(
            "unsupported PostgreSQL protocol version {other}"
        ))),
    }
}

/// Read an unauthenticated password/SASL (`'p'`) message with strict frame and budget bounds,
/// returning owned bytes paired with their live [`PreAuthLease`].
pub async fn read_auth_password_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    budget: &Arc<PreAuthMemoryBudget>,
    expected_label: &str,
) -> RdbResult<PreAuthBytes> {
    let mut tag_buf = [0u8; 1];
    match reader.read(&mut tag_buf).await {
        Ok(0) => {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                format!("missing {expected_label}"),
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(RdbError::internal(format!("PG auth read error: {e}"))),
    }
    if tag_buf[0] != b'p' {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            format!("expected {expected_label}"),
        ));
    }
    let len = reader
        .read_i32()
        .await
        .map_err(|e| RdbError::internal(format!("PG auth length read error: {e}")))?;
    if len < 4 || (len as usize) > MAX_AUTH_FRAME_BYTES {
        return Err(RdbError::syntax(
            "invalid PostgreSQL authentication message length",
        ));
    }
    read_bounded_preauth_body(
        reader,
        (len as usize) - 4,
        budget,
        "PG auth payload read error",
    )
    .await
}

pub use super::frame_reader::{PgFrame, PgFrameReader};

pub(super) fn parse_frontend_message(tag: u8, body: &[u8]) -> RdbResult<FrontendMessage> {
    parse_frontend_message_with_budget(tag, body, |_| Ok(())).map(|(msg, ())| msg)
}

/// Validate `body`, compute the exact decoded heap storage required, invoke `reserve`
/// before allocating any owned message buffers, and then materialize the message.
pub(super) fn parse_frontend_message_with_budget<G, F>(
    tag: u8,
    body: &[u8],
    reserve: F,
) -> RdbResult<(FrontendMessage, G)>
where
    F: FnOnce(usize) -> RdbResult<G>,
{
    if matches!(tag, b'p' | b'd') {
        let guard = reserve(body.len())?;
        let msg = if tag == b'p' {
            FrontendMessage::Password(body.to_vec())
        } else {
            FrontendMessage::CopyData(body.to_vec())
        };
        return Ok((msg, guard));
    }
    let exact = |end: usize, heap_bytes: usize| reserve_exact(end, body.len(), heap_bytes, reserve);
    match tag {
        b'Q' | b'f' => {
            let (text, pos) = read_cstr_slice(body, 0)?;
            let guard = exact(pos, text.len())?;
            let text = text.to_owned();
            let msg = if tag == b'Q' {
                FrontendMessage::Query(text)
            } else {
                FrontendMessage::CopyFail(text)
            };
            Ok((msg, guard))
        }
        b'P' => parse_parse_message_with_budget(body, exact),
        b'B' => parse_bind_message_with_budget(body, exact),
        b'D' | b'C' => {
            let label = if tag == b'D' { "Describe" } else { "Close" };
            let kind = *body
                .first()
                .ok_or_else(|| RdbError::syntax(format!("empty {label} message")))?;
            let (name, pos) = read_cstr_slice(body, 1)?;
            let guard = exact(pos, name.len())?;
            let name = name.to_owned();
            let msg = if tag == b'D' {
                FrontendMessage::Describe { kind, name }
            } else {
                FrontendMessage::Close { kind, name }
            };
            Ok((msg, guard))
        }
        b'E' => {
            let (portal, mut pos) = read_cstr_slice(body, 0)?;
            let max_rows = read_i32(body, &mut pos)?;
            let guard = exact(pos, portal.len())?;
            Ok((
                FrontendMessage::Execute {
                    portal: portal.to_owned(),
                    max_rows,
                },
                guard,
            ))
        }
        b'H' => Ok((FrontendMessage::Flush, exact(0, 0)?)),
        b'S' => Ok((FrontendMessage::Sync, exact(0, 0)?)),
        b'c' => Ok((FrontendMessage::CopyDone, exact(0, 0)?)),
        b'X' => Ok((FrontendMessage::Terminate, exact(0, 0)?)),
        other => Err(RdbError::feature_not_supported(format!(
            "unsupported PostgreSQL frontend message tag 0x{other:02x}"
        ))),
    }
}

fn parse_parse_message_with_budget<G, F>(body: &[u8], reserve: F) -> RdbResult<(FrontendMessage, G)>
where
    F: FnOnce(usize, usize) -> RdbResult<G>,
{
    let (name, pos) = read_cstr_slice(body, 0)?;
    let (sql, mut pos) = read_cstr_slice(body, pos)?;
    let nparams = read_nonneg_count(body, &mut pos, 4, "Parse parameter")?;
    let oids_bytes = take_slice(
        body,
        &mut pos,
        nparams * 4,
        "truncated Parse parameter OIDs",
    )?;
    let heap_bytes = name
        .len()
        .saturating_add(sql.len())
        .saturating_add(nparams.saturating_mul(std::mem::size_of::<u32>()));
    let guard = reserve(pos, heap_bytes)?;
    let mut param_oids = Vec::with_capacity(nparams);
    for &chunk in oids_bytes.as_chunks::<4>().0 {
        param_oids.push(u32::from_be_bytes(chunk));
    }
    Ok((
        FrontendMessage::Parse {
            name: name.to_owned(),
            sql: sql.to_owned(),
            param_oids,
        },
        guard,
    ))
}

fn parse_bind_message_with_budget<G, F>(body: &[u8], reserve: F) -> RdbResult<(FrontendMessage, G)>
where
    F: FnOnce(usize, usize) -> RdbResult<G>,
{
    let (portal, pos) = read_cstr_slice(body, 0)?;
    let (statement, mut pos) = read_cstr_slice(body, pos)?;
    let nfmt = read_nonneg_count(body, &mut pos, 2, "Bind format")?;
    let fmt_bytes = take_slice(body, &mut pos, nfmt * 2, "truncated Bind format codes")?;
    validate_format_codes(fmt_bytes, "Bind format")?;
    let nparams = read_nonneg_count(body, &mut pos, 4, "Bind parameter")?;
    if !format_arity_matches(nfmt, nparams) {
        return Err(RdbError::syntax(
            "Bind format code count must be 0, 1, or parameter count",
        ));
    }
    let params_start = pos;
    let mut param_payload_bytes = 0usize;
    for _ in 0..nparams {
        let len = read_i32(body, &mut pos)?;
        if len == -1 {
            continue;
        }
        let len =
            usize::try_from(len).map_err(|_| RdbError::syntax("invalid Bind parameter length"))?;
        let end = pos
            .checked_add(len)
            .ok_or_else(|| RdbError::syntax("truncated Bind parameter value"))?;
        if end > body.len() {
            return Err(RdbError::syntax("truncated Bind parameter value"));
        }
        param_payload_bytes = param_payload_bytes.saturating_add(len);
        pos = end;
    }
    let nres = read_nonneg_count(body, &mut pos, 2, "Bind result format")?;
    let res_bytes = take_slice(
        body,
        &mut pos,
        nres * 2,
        "truncated Bind result format codes",
    )?;
    validate_format_codes(res_bytes, "Bind result format")?;

    let heap_bytes = portal
        .len()
        .saturating_add(statement.len())
        .saturating_add(nfmt.saturating_mul(std::mem::size_of::<i16>()))
        .saturating_add(nparams.saturating_mul(std::mem::size_of::<Option<Vec<u8>>>()))
        .saturating_add(param_payload_bytes)
        .saturating_add(nres.saturating_mul(std::mem::size_of::<i16>()));
    let guard = reserve(pos, heap_bytes)?;

    let mut param_formats = Vec::with_capacity(nfmt);
    for &chunk in fmt_bytes.as_chunks::<2>().0 {
        param_formats.push(i16::from_be_bytes(chunk));
    }
    let mut params = Vec::with_capacity(nparams);
    let mut param_pos = params_start;
    for _ in 0..nparams {
        let len = read_i32(body, &mut param_pos)?;
        if len == -1 {
            params.push(None);
        } else {
            let end = param_pos + len as usize;
            params.push(Some(body[param_pos..end].to_vec()));
            param_pos = end;
        }
    }
    let mut result_formats = Vec::with_capacity(nres);
    for &chunk in res_bytes.as_chunks::<2>().0 {
        result_formats.push(i16::from_be_bytes(chunk));
    }
    Ok((
        FrontendMessage::Bind {
            portal: portal.to_owned(),
            statement: statement.to_owned(),
            param_formats,
            params,
            result_formats,
        },
        guard,
    ))
}

/// Parse a `SASLInitialResponse` body (`'p'` payload): `(mechanism, client_first_bytes)`.
pub fn parse_sasl_initial_response(body: &[u8]) -> RdbResult<(&str, &[u8])> {
    let (mech, mut pos) = read_cstr_slice(body, 0)?;
    let len = read_i32(body, &mut pos)?;
    if len < 0 {
        return Ok((mech, &[]));
    }
    let end = pos.saturating_add(len as usize);
    if end > body.len() {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "truncated SASLInitialResponse",
        ));
    }
    Ok((mech, &body[pos..end]))
}

/// Extract a C-string password from a `PasswordMessage` (`'p'`) body.
pub fn parse_cleartext_password(body: &[u8]) -> RdbResult<&str> {
    let (pw, _) = read_cstr_slice(body, 0)?;
    Ok(pw)
}

pub(super) fn reserve_exact<G>(
    end: usize,
    body_len: usize,
    heap_bytes: usize,
    reserve: impl FnOnce(usize) -> RdbResult<G>,
) -> RdbResult<G> {
    if end != body_len {
        return Err(RdbError::syntax("trailing bytes in PostgreSQL message"));
    }
    reserve(heap_bytes)
}

/// Validate a NUL-terminated UTF-8 payload consuming all bytes of `buf`, then convert
/// in place without copying (`unsafe_code` is forbidden).
pub(super) fn parse_owned_cstr(mut buf: Vec<u8>) -> RdbResult<String> {
    let (text, pos) = read_cstr_slice(&buf, 0)?;
    let len = text.len();
    reserve_exact(pos, buf.len(), len, |_| Ok(()))?;
    buf.truncate(len);
    String::from_utf8(buf)
        .map_err(|_| RdbError::invalid_text_rep("invalid UTF-8 in PostgreSQL message"))
}

fn read_cstr_slice(buf: &[u8], start: usize) -> RdbResult<(&str, usize)> {
    if start > buf.len() {
        return Err(RdbError::syntax("truncated PostgreSQL string"));
    }
    let rel = buf[start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| RdbError::syntax("unterminated PostgreSQL C-string"))?;
    let s = std::str::from_utf8(&buf[start..start + rel])
        .map_err(|_| RdbError::invalid_text_rep("invalid UTF-8 in PostgreSQL message"))?;
    Ok((s, start + rel + 1))
}

fn read_nonneg_count(
    buf: &[u8],
    pos: &mut usize,
    item_wire_bytes: usize,
    label: &str,
) -> RdbResult<usize> {
    let count = read_i16(buf, pos)?;
    if count < 0 {
        return Err(RdbError::syntax(format!("negative {label} count")));
    }
    let count = count as usize;
    let remaining = buf.len().saturating_sub(*pos);
    if count.saturating_mul(item_wire_bytes) > remaining {
        return Err(RdbError::syntax(format!("truncated {label} list")));
    }
    Ok(count)
}

fn validate_format_codes(bytes: &[u8], label: &str) -> RdbResult<()> {
    for &chunk in bytes.as_chunks::<2>().0 {
        if !matches!(i16::from_be_bytes(chunk), 0 | 1) {
            return Err(RdbError::syntax(format!("invalid {label} code")));
        }
    }
    Ok(())
}

fn take_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    len: usize,
    err_msg: &'static str,
) -> RdbResult<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| RdbError::syntax(err_msg))?;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_i16(buf: &[u8], pos: &mut usize) -> RdbResult<i16> {
    let end = pos.saturating_add(2);
    if end > buf.len() {
        return Err(RdbError::syntax("truncated i16 in PostgreSQL message"));
    }
    let val = i16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos = end;
    Ok(val)
}

fn read_i32(buf: &[u8], pos: &mut usize) -> RdbResult<i32> {
    let end = pos.saturating_add(4);
    if end > buf.len() {
        return Err(RdbError::syntax("truncated i32 in PostgreSQL message"));
    }
    let val = i32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos = end;
    Ok(val)
}

pub use super::backend_buf::{
    BackendBuf, DEFAULT_MAX_PENDING_OUTPUT_BYTES, FLUSH_HIGH_WATER_BYTES,
};

/// Canonical PostgreSQL Bind format arity rule: `0` (default text), `1` (broadcast),
/// or exactly `expected` codes.
pub(super) const fn format_arity_matches(format_count: usize, expected: usize) -> bool {
    format_count <= 1 || format_count == expected
}

/// Validated format codes for a known parameter or output column count.
#[derive(Clone, Copy)]
pub(super) enum FormatCodes<'a> {
    Broadcast(i16),
    PerItem(&'a [i16]),
}

impl<'a> FormatCodes<'a> {
    pub(super) fn resolve(formats: &'a [i16], expected: usize) -> Option<Self> {
        if !format_arity_matches(formats.len(), expected) {
            return None;
        }
        match formats {
            [] => Some(Self::Broadcast(0)),
            [single] => Some(Self::Broadcast(*single)),
            many => Some(Self::PerItem(many)),
        }
    }
}
