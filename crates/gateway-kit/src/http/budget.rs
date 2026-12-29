//! Shared bounded-body HTTP request reader over the canonical aggregate byte budget.

use bytes::{Buf, Bytes};
use http::{HeaderMap, header};
use http_body_util::BodyExt;
use hyper::body::Body;
use std::{ops::Deref, sync::Arc, time::Duration};
pub use streaming::http::BodyReadError;

use crate::{ByteBudget, ByteLease};

/// Collected HTTP request body paired with its RAII [`ByteLease`].
///
/// Dropping this value frees both the buffered [`Bytes`] and its aggregate budget reservation.
#[derive(Debug)]
pub struct BudgetedBody {
    bytes: Bytes,
    _guard: ByteLease,
}

impl BudgetedBody {
    /// Borrow the collected body bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Cheap zero-copy [`Bytes`] handle cloned from this buffer while keeping the guard alive.
    pub fn clone_bytes(&self) -> Bytes {
        self.bytes.clone()
    }

    /// Length of the collected body in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Returns `true` when the collected body is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Deref for BudgetedBody {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

/// Error returned when collecting a request body under a per-request limit,
/// process-wide aggregate byte budget, and read deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyCollectError {
    /// Body read failed due to per-request size limit, broken stream, or deadline timeout.
    Read(BodyReadError),
    /// Process-wide aggregate buffered-body byte budget is exhausted.
    BudgetExhausted,
}

impl BodyCollectError {
    /// Canonical HTTP status code for this body collection failure.
    pub const fn request_status(self) -> u16 {
        match self {
            Self::Read(err) => err.request_status(),
            Self::BudgetExhausted => 429,
        }
    }
}

/// Parse an HTTP `Content-Length` header value when present and valid.
pub fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// Per-request cap and admission policy for bodies of unknown length.
pub enum BodyLimit {
    /// Charge capacity as frames arrive (the default for a byte count).
    Incremental(usize),
    /// Reserve the entire cap before polling the body.
    Upfront(usize),
}

impl From<usize> for BodyLimit {
    fn from(max_bytes: usize) -> Self {
        Self::Incremental(max_bytes)
    }
}

/// Collect an HTTP request body bounded by `limit`, an aggregate `budget`, and `timeout`.
///
/// Enforces:
/// 1. Pre-read rejection of oversized `Content-Length` / `size_hint()` without reserving budget.
/// 2. Upfront reservation of the exact length when known, otherwise per [`BodyLimit`],
///    plus capacity-accurate reservation before accumulator growth so retained backing allocations
///    never exceed `budget` and stay charged until [`BudgetedBody`] is dropped.
/// 3. Absolute read deadline via `tokio::time::timeout_at` plus explicit deadline checks at each
///    frame boundary and at stream completion; on timeout, stream error, oversize, or future
///    cancellation, the RAII [`ByteLease`] immediately releases all reserved bytes.
pub async fn collect_budgeted_body<B>(
    mut body: B,
    declared_content_length: Option<u64>,
    limit: impl Into<BodyLimit>,
    budget: &Arc<ByteBudget>,
    timeout: Duration,
) -> std::result::Result<BudgetedBody, BodyCollectError>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let (max_bytes, unknown_reservation) = match limit.into() {
        BodyLimit::Incremental(max) => (max, 0),
        BodyLimit::Upfront(max) => (max, max),
    };
    let hint = body.size_hint();
    if [declared_content_length, hint.upper(), hint.exact()]
        .into_iter()
        .flatten()
        .any(|len| len > max_bytes as u64)
    {
        return Err(BodyCollectError::Read(BodyReadError::TooLarge));
    }

    let exact_len = hint
        .exact()
        .or(declared_content_length)
        .and_then(|n| usize::try_from(n).ok());

    let reservation = exact_len.unwrap_or(unknown_reservation);
    let mut guard = budget
        .try_reserve(reservation)
        .ok_or(BodyCollectError::BudgetExhausted)?;
    let effective_limit = exact_len.unwrap_or(max_bytes);
    let deadline = tokio::time::Instant::now() + timeout;
    ensure_before_deadline(deadline)?;

    let mut total_len: usize = 0;
    let mut first: Option<Bytes> = None;
    let mut acc: Option<Vec<u8>> = None;

    loop {
        ensure_before_deadline(deadline)?;
        let maybe_frame = tokio::time::timeout_at(deadline, body.frame())
            .await
            .map_err(|_| BodyCollectError::Read(BodyReadError::TimedOut))?;
        ensure_before_deadline(deadline)?;

        let Some(frame_res) = maybe_frame else {
            break;
        };
        let frame = frame_res.map_err(|_| BodyCollectError::Read(BodyReadError::StreamFailed))?;
        let Ok(mut data) = frame.into_data() else {
            continue;
        };
        let chunk_len = data.remaining();
        if chunk_len == 0 {
            continue;
        }
        let next_total = total_len
            .checked_add(chunk_len)
            .filter(|&n| n <= effective_limit)
            .ok_or(BodyCollectError::Read(BodyReadError::TooLarge))?;

        if let Some(vec) = &mut acc {
            reserve_vec_capacity(vec, next_total, effective_limit, &mut guard)?;
            extend_from_buf(vec, &mut data);
        } else if let Some(prev) = first.take() {
            let target_cap = reserve_budget_for_capacity(&mut guard, next_total, next_total)?;
            let mut vec = Vec::new();
            vec.try_reserve_exact(target_cap)
                .map_err(|_| BodyCollectError::BudgetExhausted)?;
            reconcile_vec_capacity(&vec, &mut guard)?;
            vec.extend_from_slice(&prev);
            extend_from_buf(&mut vec, &mut data);
            acc = Some(vec);
        } else {
            reserve_budget_for_capacity(&mut guard, next_total, next_total)?;
            first = Some(data.copy_to_bytes(chunk_len));
        }
        total_len = next_total;
    }

    ensure_before_deadline(deadline)?;

    let (bytes, retained_bytes) = match acc {
        Some(vec) => {
            let cap = vec.capacity();
            debug_assert!(guard.reserved() >= cap);
            (Bytes::from(vec), cap)
        }
        None => {
            let bytes = first.unwrap_or_default();
            let len = bytes.len();
            (bytes, len)
        }
    };
    guard.shrink_to(retained_bytes);
    Ok(BudgetedBody {
        bytes,
        _guard: guard,
    })
}

#[inline]
fn ensure_before_deadline(
    deadline: tokio::time::Instant,
) -> std::result::Result<(), BodyCollectError> {
    if tokio::time::Instant::now() >= deadline {
        return Err(BodyCollectError::Read(BodyReadError::TimedOut));
    }
    Ok(())
}

fn reserve_budget_for_capacity(
    guard: &mut ByteLease,
    desired_cap: usize,
    min_cap: usize,
) -> std::result::Result<usize, BodyCollectError> {
    if desired_cap <= guard.reserved() {
        return Ok(desired_cap);
    }
    if guard.try_reserve(desired_cap - guard.reserved()) {
        return Ok(desired_cap);
    }
    if min_cap <= guard.reserved() {
        return Ok(guard.reserved());
    }
    if guard.try_reserve(min_cap - guard.reserved()) {
        return Ok(min_cap);
    }
    Err(BodyCollectError::BudgetExhausted)
}

fn reconcile_vec_capacity(
    vec: &Vec<u8>,
    guard: &mut ByteLease,
) -> std::result::Result<(), BodyCollectError> {
    let actual_cap = vec.capacity();
    if actual_cap > guard.reserved() && !guard.try_reserve(actual_cap - guard.reserved()) {
        return Err(BodyCollectError::BudgetExhausted);
    }
    Ok(())
}

fn reserve_vec_capacity(
    vec: &mut Vec<u8>,
    next_total: usize,
    limit: usize,
    guard: &mut ByteLease,
) -> std::result::Result<(), BodyCollectError> {
    if next_total > vec.capacity() {
        let desired_cap = vec.capacity().saturating_mul(2).clamp(next_total, limit);
        let target_cap = reserve_budget_for_capacity(guard, desired_cap, next_total)?;
        vec.try_reserve_exact(target_cap - vec.len())
            .map_err(|_| BodyCollectError::BudgetExhausted)?;
        reconcile_vec_capacity(vec, guard)?;
    }
    Ok(())
}

fn extend_from_buf<D: Buf>(vec: &mut Vec<u8>, data: &mut D) {
    while data.has_remaining() {
        let slice = data.chunk();
        vec.extend_from_slice(slice);
        let len = slice.len();
        data.advance(len);
    }
}
