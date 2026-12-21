//! Bounded PostgreSQL v3 backend message encoder.

use super::codec::FormatCodes;
use bytes::{BufMut, BytesMut};
use contracts::rdb::{RdbColumnMeta, RdbError, RdbErrorCode, RdbResult};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Hard per-session cap on buffered pending outbound pgwire bytes before failing closed.
pub const DEFAULT_MAX_PENDING_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// High-water mark for streaming flushes during multi-row result emission.
pub const FLUSH_HIGH_WATER_BYTES: usize = 256 * 1024;
/// Shrink retained buffer capacity after a flush if it grew past this threshold.
const SHRINK_CAPACITY_THRESHOLD_BYTES: usize = 1024 * 1024;
const INITIAL_CAPACITY_BYTES: usize = 1024;

/// Buffered PostgreSQL backend message encoder with deterministic pending-byte cap.
pub struct BackendBuf {
    buf: BytesMut,
    max_pending_bytes: usize,
    overflowed: bool,
}

impl Default for BackendBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendBuf {
    pub fn new() -> Self {
        Self::with_max_pending_bytes(DEFAULT_MAX_PENDING_OUTPUT_BYTES)
    }

    pub fn with_max_pending_bytes(max_pending_bytes: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(INITIAL_CAPACITY_BYTES.min(max_pending_bytes.max(64))),
            max_pending_bytes,
            overflowed: false,
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn max_pending_bytes(&self) -> usize {
        self.max_pending_bytes
    }

    pub fn should_flush(&self) -> bool {
        self.buf.len() >= FLUSH_HIGH_WATER_BYTES.min(self.max_pending_bytes)
    }

    pub fn check_overflow(&self) -> RdbResult<()> {
        if self.overflowed {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!(
                    "pgwire pending outbound buffer exceeded limit ({} bytes)",
                    self.max_pending_bytes
                ),
            ));
        }
        Ok(())
    }

    /// Clear any pending bytes and encode a single terminal protocol error frame.
    pub fn reset_for_fatal_error(&mut self, err: &RdbError) {
        self.buf.clear();
        self.overflowed = false;
        self.write_frame_unbounded(b'E', |b| {
            write_error_fields(
                b,
                err.sqlstate(),
                &err.message,
                err.detail.as_deref(),
                err.hint.as_deref(),
            );
        });
    }

    pub async fn flush_to<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> RdbResult<()> {
        if !self.buf.is_empty() {
            w.write_all(&self.buf)
                .await
                .map_err(|e| RdbError::internal(format!("PG write error: {e}")))?;
            self.buf.clear();
            if self.buf.capacity() > SHRINK_CAPACITY_THRESHOLD_BYTES {
                self.buf = BytesMut::with_capacity(INITIAL_CAPACITY_BYTES);
            }
        }
        w.flush()
            .await
            .map_err(|e| RdbError::internal(format!("PG flush error: {e}")))?;
        Ok(())
    }

    pub async fn flush_if_high_water<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> RdbResult<()> {
        if self.should_flush() && !self.overflowed {
            self.flush_to(w).await?;
        }
        Ok(())
    }

    fn write_frame(
        &mut self,
        tag: u8,
        payload_len: Option<usize>,
        payload: impl FnOnce(&mut BytesMut),
    ) {
        if self.overflowed {
            return;
        }
        let Some(frame_len_usize) = payload_len.and_then(|n| n.checked_add(4)) else {
            self.overflowed = true;
            return;
        };
        let Ok(frame_len) = i32::try_from(frame_len_usize) else {
            self.overflowed = true;
            return;
        };
        let Some(total_wire_len) = frame_len_usize.checked_add(1) else {
            self.overflowed = true;
            return;
        };
        let Some(new_len) = self.buf.len().checked_add(total_wire_len) else {
            self.overflowed = true;
            return;
        };
        if new_len > self.max_pending_bytes {
            self.overflowed = true;
            return;
        }
        let start = self.buf.len();
        self.buf.reserve(total_wire_len);
        self.buf.put_u8(tag);
        self.buf.put_i32(frame_len);
        payload(&mut self.buf);
        debug_assert_eq!(self.buf.len() - start, total_wire_len);
    }

    fn write_frame_unbounded(&mut self, tag: u8, payload: impl FnOnce(&mut BytesMut)) {
        self.buf.put_u8(tag);
        let len_pos = self.buf.len();
        self.buf.put_i32(0);
        payload(&mut self.buf);
        let frame_len = (self.buf.len() - len_pos) as i32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&frame_len.to_be_bytes());
    }

    pub fn auth_ok(&mut self) {
        self.write_frame(b'R', Some(4), |b| b.put_i32(0));
    }

    pub fn auth_cleartext(&mut self) {
        self.write_frame(b'R', Some(4), |b| b.put_i32(3));
    }

    pub fn auth_sasl_scram(&mut self) {
        const MECH: &[u8] = b"SCRAM-SHA-256\0\0";
        self.write_frame(b'R', Some(4 + MECH.len()), |b| {
            b.put_i32(10);
            b.put_slice(MECH);
        });
    }

    pub fn auth_sasl_continue(&mut self, data: &str) {
        self.write_frame(b'R', data.len().checked_add(4), |b| {
            b.put_i32(11);
            b.put_slice(data.as_bytes());
        });
    }

    pub fn auth_sasl_final(&mut self, data: &str) {
        self.write_frame(b'R', data.len().checked_add(4), |b| {
            b.put_i32(12);
            b.put_slice(data.as_bytes());
        });
    }

    pub fn parameter_status(&mut self, key: &str, value: &str) {
        let len = key
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(value.len()))
            .and_then(|n| n.checked_add(1));
        self.write_frame(b'S', len, |b| {
            b.put_slice(key.as_bytes());
            b.put_u8(0);
            b.put_slice(value.as_bytes());
            b.put_u8(0);
        });
    }

    pub fn backend_key_data(&mut self, pid: i32, secret: i32) {
        self.write_frame(b'K', Some(8), |b| {
            b.put_i32(pid);
            b.put_i32(secret);
        });
    }

    pub fn ready_for_query(&mut self, tx_status: u8) {
        self.write_frame(b'Z', Some(1), |b| b.put_u8(tx_status));
    }

    pub fn row_description(&mut self, columns: &[RdbColumnMeta], formats: &[i16]) -> RdbResult<()> {
        let resolved = FormatCodes::resolve(formats, columns.len())
            .ok_or_else(|| RdbError::internal("result format count does not match column count"))?;
        for &fmt in formats {
            super::types::parse_format_code(fmt, "result")?;
        }
        let Some((count, n)) = checked_i16_count(columns.len()) else {
            return Err(RdbError::new(
                RdbErrorCode::NumericValueOutOfRange,
                format!(
                    "RowDescription column count {} exceeds protocol limit {}",
                    columns.len(),
                    i16::MAX
                ),
            ));
        };
        let len = columns[..n].iter().try_fold(2usize, |acc, col| {
            acc.checked_add(col.name.len())?.checked_add(19)
        });
        self.write_frame(b'T', len, |b| {
            b.put_i16(count);
            for (col, fmt) in columns[..n].iter().zip(resolved) {
                write_column_desc(b, col, fmt);
            }
        });
        Ok(())
    }

    pub fn data_row(&mut self, encoded_fields: &[Option<Vec<u8>>]) {
        let Some((count, n)) = checked_i16_count(encoded_fields.len()) else {
            self.overflowed = true;
            return;
        };
        let len = encoded_fields[..n].iter().try_fold(2usize, |acc, field| {
            let f_len = field.as_ref().map_or(0, Vec::len);
            acc.checked_add(4)?.checked_add(f_len)
        });
        self.write_frame(b'D', len, |b| {
            b.put_i16(count);
            for field in &encoded_fields[..n] {
                match field {
                    None => b.put_i32(-1),
                    Some(bytes) => {
                        b.put_i32(bytes.len() as i32);
                        b.put_slice(bytes);
                    }
                }
            }
        });
    }

    pub fn command_complete(&mut self, tag: &str) {
        self.write_frame(b'C', tag.len().checked_add(1), |b| {
            b.put_slice(tag.as_bytes());
            b.put_u8(0);
        });
    }

    pub fn empty_query_response(&mut self) {
        self.write_frame(b'I', Some(0), |_| {});
    }

    pub fn parse_complete(&mut self) {
        self.write_frame(b'1', Some(0), |_| {});
    }

    pub fn bind_complete(&mut self) {
        self.write_frame(b'2', Some(0), |_| {});
    }

    pub fn close_complete(&mut self) {
        self.write_frame(b'3', Some(0), |_| {});
    }

    pub fn no_data(&mut self) {
        self.write_frame(b'n', Some(0), |_| {});
    }

    pub fn portal_suspended(&mut self) {
        self.write_frame(b's', Some(0), |_| {});
    }

    pub fn parameter_description(&mut self, oids: &[u32]) {
        let Some((count, n)) = checked_i16_count(oids.len()) else {
            self.overflowed = true;
            return;
        };
        let len = n.checked_mul(4).and_then(|bytes| bytes.checked_add(2));
        self.write_frame(b't', len, |b| {
            b.put_i16(count);
            for &oid in &oids[..n] {
                b.put_i32(oid as i32);
            }
        });
    }

    pub fn copy_in_response(&mut self, num_cols: i16) {
        self.write_copy_response(b'G', num_cols);
    }

    pub fn copy_out_response(&mut self, num_cols: i16) {
        self.write_copy_response(b'H', num_cols);
    }

    fn write_copy_response(&mut self, tag: u8, num_cols: i16) {
        let Ok(cols) = usize::try_from(num_cols) else {
            self.overflowed = true;
            return;
        };
        let len = cols.checked_mul(2).and_then(|n| n.checked_add(3));
        self.write_frame(tag, len, |b| {
            b.put_i8(0); // text format
            b.put_i16(num_cols);
            for _ in 0..cols {
                b.put_i16(0);
            }
        });
    }

    pub fn copy_data(&mut self, bytes: &[u8]) {
        self.write_frame(b'd', Some(bytes.len()), |b| b.put_slice(bytes));
    }

    pub fn copy_done(&mut self) {
        self.write_frame(b'c', Some(0), |_| {});
    }

    pub fn error_response(&mut self, err: &RdbError) {
        self.write_error_response(
            err.sqlstate(),
            &err.message,
            err.detail.as_deref(),
            err.hint.as_deref(),
        );
    }

    pub fn protocol_error_response(&mut self, sqlstate: &str, message: &str) {
        self.write_error_response(sqlstate, message, None, None);
    }

    fn write_error_response(
        &mut self,
        sqlstate: &str,
        message: &str,
        detail: Option<&str>,
        hint: Option<&str>,
    ) {
        let len = err_field_len("ERROR")
            .and_then(|n| n.checked_add(err_field_len("ERROR")?))
            .and_then(|n| n.checked_add(err_field_len(sqlstate)?))
            .and_then(|n| n.checked_add(err_field_len(message)?))
            .and_then(|n| match detail {
                Some(detail) => n.checked_add(err_field_len(detail)?),
                None => Some(n),
            })
            .and_then(|n| match hint {
                Some(hint) => n.checked_add(err_field_len(hint)?),
                None => Some(n),
            })
            .and_then(|n| n.checked_add(1));
        self.write_frame(b'E', len, |b| {
            write_error_fields(b, sqlstate, message, detail, hint);
        });
    }
}

fn checked_i16_count(count: usize) -> Option<(i16, usize)> {
    i16::try_from(count).ok().map(|wire| (wire, count))
}

fn write_column_desc(b: &mut BytesMut, col: &RdbColumnMeta, fmt: i16) {
    b.put_slice(col.name.as_bytes());
    b.put_u8(0);
    b.put_i32(col.table_oid as i32);
    b.put_i16(col.attr_num);
    b.put_i32(col.type_oid as i32);
    b.put_i16(super::types::pg_type_size(col.type_oid));
    b.put_i32(-1);
    b.put_i16(fmt);
}

fn write_error_fields(
    b: &mut BytesMut,
    sqlstate: &str,
    message: &str,
    detail: Option<&str>,
    hint: Option<&str>,
) {
    write_err_field(b, b'S', "ERROR");
    write_err_field(b, b'V', "ERROR");
    write_err_field(b, b'C', sqlstate);
    write_err_field(b, b'M', message);
    if let Some(detail) = detail {
        write_err_field(b, b'D', detail);
    }
    if let Some(hint) = hint {
        write_err_field(b, b'H', hint);
    }
    b.put_u8(0);
}

fn err_field_len(val: &str) -> Option<usize> {
    val.len().checked_add(2)
}

fn write_err_field(buf: &mut BytesMut, code: u8, val: &str) {
    buf.put_u8(code);
    buf.put_slice(val.as_bytes());
    buf.put_u8(0);
}
