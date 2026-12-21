//! PostgreSQL v3 wire protocol (`:5432`) frame reader and writer.

mod extended_query;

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
        b'P' => extended_query::parse_parse_message_with_budget(body, exact),
        b'B' => extended_query::parse_bind_message_with_budget(body, exact),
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
pub(super) struct FormatCodes<'a> {
    formats: &'a [i16],
    remaining: usize,
}

impl<'a> FormatCodes<'a> {
    pub(super) fn resolve(formats: &'a [i16], expected: usize) -> Option<Self> {
        format_arity_matches(formats.len(), expected).then_some(Self {
            formats,
            remaining: expected,
        })
    }
}

impl Iterator for FormatCodes<'_> {
    type Item = i16;

    fn next(&mut self) -> Option<i16> {
        self.remaining = self.remaining.checked_sub(1)?;
        Some(match self.formats {
            [] => 0,
            [single] => *single,
            [first, rest @ ..] => {
                self.formats = rest;
                *first
            }
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for FormatCodes<'_> {}
