//! Bounded per-connection PostgreSQL v3 frame reader with shared memory admission
//! and in-progress frame read deadlines.

use super::codec::{
    DEFAULT_PG_FRAME_READ_TIMEOUT, FrontendMessage, PG_FRAME_IDLE_RETAIN_BYTES,
    clamp_max_pg_frame_bytes, parse_frontend_message, parse_frontend_message_with_budget,
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult};
use gateway_kit::http::{BodyBudgetGuard, BodyByteBudget};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Instant, timeout_at},
};

/// Owned PostgreSQL v3 frontend message paired with its active shared-budget lease.
///
/// Dropping this value releases the owned payload's reservation against [`BodyByteBudget`].
#[derive(Debug)]
pub struct PgFrame {
    pub message: FrontendMessage,
    _lease: BodyBudgetGuard,
}

impl PgFrame {
    /// Number of bytes currently leased against the shared frame budget for this owned message.
    pub const fn leased_bytes(&self) -> usize {
        self._lease.reserved()
    }
}

/// Bounded per-connection PostgreSQL v3 frame reader gated by a shared node-wide
/// [`BodyByteBudget`], charging both retained scratch capacity and in-flight owned
/// frame allocations while enforcing an in-progress frame read deadline.
pub struct PgFrameReader {
    max_frame_bytes: usize,
    frame_read_timeout: Duration,
    budget: Arc<BodyByteBudget>,
    buf: Vec<u8>,
    buf_lease: BodyBudgetGuard,
}

impl PgFrameReader {
    pub fn new(
        max_frame_bytes: usize,
        frame_read_timeout: Duration,
        budget: Arc<BodyByteBudget>,
    ) -> Self {
        let buf_lease = budget.empty_guard();
        Self {
            max_frame_bytes: clamp_max_pg_frame_bytes(max_frame_bytes),
            frame_read_timeout: if frame_read_timeout.is_zero() {
                DEFAULT_PG_FRAME_READ_TIMEOUT
            } else {
                frame_read_timeout
            },
            budget,
            buf: Vec::new(),
            buf_lease,
        }
    }

    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Read the next tagged frontend message, returning `Ok(None)` on clean EOF.
    ///
    /// Waiting between frames (before the first tag byte arrives) is unbounded so normally
    /// idle sessions remain open; once a frame starts, header and body must complete within
    /// `frame_read_timeout` or the buffer and shared lease are released immediately.
    pub async fn read_message<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> RdbResult<Option<PgFrame>> {
        let mut tag_buf = [0u8; 1];
        match reader.read(&mut tag_buf).await {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(RdbError::internal(format!("PG read error: {e}"))),
        }
        let tag = tag_buf[0];
        let deadline = Instant::now() + self.frame_read_timeout;
        let len = match timeout_at(deadline, reader.read_i32()).await {
            Ok(Ok(len)) => len,
            Ok(Err(e)) => {
                self.release_buffer();
                return Err(RdbError::internal(format!("PG length read error: {e}")));
            }
            Err(_) => {
                self.release_buffer();
                return Err(RdbError::internal("PostgreSQL frame read timed out"));
            }
        };
        if len < 4 {
            return Err(RdbError::syntax("invalid PostgreSQL message length"));
        }
        let frame_len = len as usize;
        if frame_len > self.max_frame_bytes {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!(
                    "PostgreSQL frame length {frame_len} exceeds limit of {} bytes",
                    self.max_frame_bytes
                ),
            ));
        }
        let body_len = frame_len - 4;
        self.prepare_buffer(body_len)?;
        if body_len > 0 {
            match timeout_at(deadline, reader.read_exact(&mut self.buf[..body_len])).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    self.release_buffer();
                    return Err(RdbError::internal(format!("PG payload read error: {e}")));
                }
                Err(_) => {
                    self.release_buffer();
                    return Err(RdbError::internal("PostgreSQL frame read timed out"));
                }
            }
        }
        self.parse_leased_frame(tag, body_len).map(Some)
    }

    fn prepare_buffer(&mut self, body_len: usize) -> RdbResult<()> {
        self.buf.clear();
        let current_cap = self.buf.capacity();
        if body_len > current_cap {
            let needed = body_len - current_cap;
            if !self.buf_lease.try_grow(needed) {
                return Err(frame_budget_exceeded_error());
            }
            self.buf.reserve_exact(body_len);
            let actual_cap = self.buf.capacity();
            if actual_cap > self.buf_lease.reserved()
                && !self
                    .buf_lease
                    .try_grow(actual_cap - self.buf_lease.reserved())
            {
                self.release_buffer();
                return Err(frame_budget_exceeded_error());
            }
        }
        // `self.buf.capacity() >= body_len`, so `resize` cannot reallocate.
        self.buf.resize(body_len, 0);
        Ok(())
    }

    fn parse_leased_frame(&mut self, tag: u8, body_len: usize) -> RdbResult<PgFrame> {
        if matches!(tag, b'H' | b'S' | b'c' | b'X') {
            let message = parse_frontend_message(tag, &self.buf[..body_len])?;
            self.shrink_idle_buffer();
            return Ok(PgFrame {
                message,
                _lease: self.zero_lease(),
            });
        }
        if matches!(tag, b'd' | b'p' | b'Q' | b'f') {
            if body_len == 0 {
                let message = parse_frontend_message(tag, &[])?;
                self.shrink_idle_buffer();
                return Ok(PgFrame {
                    message,
                    _lease: self.zero_lease(),
                });
            }
            // Transfer the leased buffer zero-copy when it exceeds the idle-retain ceiling
            // (preventing peak 2x allocation) or when the shared budget cannot hold both
            // the retained scratch buffer and a duplicate owned copy simultaneously.
            if self.buf.capacity() > PG_FRAME_IDLE_RETAIN_BYTES {
                return self.take_owned_single_payload(tag);
            }
            let Some(mut frame_lease) = self.budget.try_reserve(body_len) else {
                return self.take_owned_single_payload(tag);
            };
            let message = parse_frontend_message(tag, &self.buf[..body_len])?;
            self.shrink_idle_buffer();
            sync_frame_lease(&mut frame_lease, message_heap_bytes(&message))?;
            return Ok(PgFrame {
                message,
                _lease: frame_lease,
            });
        }
        let (message, mut frame_lease) =
            match parse_frontend_message_with_budget(tag, &self.buf[..body_len], |heap_bytes| {
                self.budget
                    .try_reserve(heap_bytes)
                    .ok_or_else(frame_budget_exceeded_error)
            }) {
                Ok(parsed) => parsed,
                Err(err) => {
                    self.shrink_idle_buffer();
                    return Err(err);
                }
            };
        self.shrink_idle_buffer();
        sync_frame_lease(&mut frame_lease, message_heap_bytes(&message))?;
        Ok(PgFrame {
            message,
            _lease: frame_lease,
        })
    }

    fn take_owned_single_payload(&mut self, tag: u8) -> RdbResult<PgFrame> {
        let owned = std::mem::take(&mut self.buf);
        let zero = self.zero_lease();
        let mut lease = std::mem::replace(&mut self.buf_lease, zero);
        let message = parse_owned_single_payload(tag, owned)?;
        sync_frame_lease(&mut lease, message_heap_bytes(&message))?;
        Ok(PgFrame {
            message,
            _lease: lease,
        })
    }

    fn zero_lease(&self) -> BodyBudgetGuard {
        self.budget.empty_guard()
    }

    fn release_buffer(&mut self) {
        self.buf = Vec::new();
        self.buf_lease.shrink_to(0);
    }

    fn shrink_idle_buffer(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > PG_FRAME_IDLE_RETAIN_BYTES {
            self.release_buffer();
        } else {
            self.buf_lease.shrink_to(self.buf.capacity());
        }
    }
}

fn frame_budget_exceeded_error() -> RdbError {
    RdbError::new(
        RdbErrorCode::OutOfMemory,
        "pgwire frame memory admission budget exceeded",
    )
}

fn sync_frame_lease(lease: &mut BodyBudgetGuard, actual_bytes: usize) -> RdbResult<()> {
    let reserved = lease.reserved();
    if actual_bytes > reserved {
        if !lease.try_grow(actual_bytes - reserved) {
            return Err(frame_budget_exceeded_error());
        }
    } else {
        lease.shrink_to(actual_bytes);
    }
    Ok(())
}

fn parse_owned_single_payload(tag: u8, mut buf: Vec<u8>) -> RdbResult<FrontendMessage> {
    match tag {
        b'p' => Ok(FrontendMessage::Password(buf)),
        b'd' => Ok(FrontendMessage::CopyData(buf)),
        b'Q' | b'f' => {
            let nul = buf
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| RdbError::syntax("unterminated C-string in PG message"))?;
            buf.truncate(nul);
            let s = String::from_utf8(buf)
                .map_err(|_| RdbError::invalid_text_rep("invalid UTF-8 in PG message"))?;
            if tag == b'Q' {
                Ok(FrontendMessage::Query(s))
            } else {
                Ok(FrontendMessage::CopyFail(s))
            }
        }
        other => Err(RdbError::feature_not_supported(format!(
            "unsupported PostgreSQL frontend message tag 0x{other:02x}"
        ))),
    }
}

fn message_heap_bytes(msg: &FrontendMessage) -> usize {
    match msg {
        FrontendMessage::Password(b) | FrontendMessage::CopyData(b) => b.capacity(),
        FrontendMessage::Query(s) | FrontendMessage::CopyFail(s) => s.capacity(),
        FrontendMessage::Parse {
            name,
            sql,
            param_oids,
        } => name
            .capacity()
            .saturating_add(sql.capacity())
            .saturating_add(
                param_oids
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u32>()),
            ),
        FrontendMessage::Bind {
            portal,
            statement,
            param_formats,
            params,
            result_formats,
        } => portal
            .capacity()
            .saturating_add(statement.capacity())
            .saturating_add(
                param_formats
                    .capacity()
                    .saturating_mul(std::mem::size_of::<i16>()),
            )
            .saturating_add(
                params
                    .capacity()
                    .saturating_mul(std::mem::size_of::<Option<Vec<u8>>>()),
            )
            .saturating_add(
                params
                    .iter()
                    .filter_map(|p| p.as_ref().map(Vec::capacity))
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                result_formats
                    .capacity()
                    .saturating_mul(std::mem::size_of::<i16>()),
            ),
        FrontendMessage::Describe { name, .. }
        | FrontendMessage::Execute { portal: name, .. }
        | FrontendMessage::Close { name, .. } => name.capacity(),
        FrontendMessage::Flush
        | FrontendMessage::Sync
        | FrontendMessage::CopyDone
        | FrontendMessage::Terminate => 0,
    }
}
