//! Bounded memory and deadline controls for unauthenticated PostgreSQL v3 handshakes.

use super::codec::{
    DEFAULT_MAX_PG_FRAME_BYTES, DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES, clamp_max_pg_frame_bytes,
};
use contracts::rdb::{RdbError, RdbResult};
use gateway_kit::http::BodyByteBudget;
pub use gateway_kit::{PreAuthLease, PreAuthMemoryBudget};
use std::{future::Future, ops::Deref, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::{Instant, timeout_at},
};

/// Maximum total byte length (including the 8-byte header) of an unauthenticated
/// PostgreSQL v3 `StartupMessage`.
pub const MAX_STARTUP_PACKET_BYTES: usize = 64 * 1024;

/// Maximum total byte length (including the 4-byte length field) of an unauthenticated
/// password/SASL authentication frame (`'p'`).
pub const MAX_AUTH_FRAME_BYTES: usize = 64 * 1024;

/// Process-wide aggregate pre-auth buffering cap across all concurrent accepted pgwire sockets.
pub const DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES: usize = 4 * 1024 * 1024;

/// Base heap allocation for a non-empty `BTreeMap<String, String>`: Rust's B-tree
/// (`B = 6`, leaf capacity `2 * B - 1 = 11`) allocates a full 11-slot `LeafNode`
/// plus node header and allocator metadata on the very first insert.
pub const STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES: usize =
    11 * std::mem::size_of::<(String, String)>() + 64;

/// Conservative per-entry memory overhead for a parsed `BTreeMap<String, String>` startup
/// parameter: accounts for amortized 50%-filled B-tree leaf/internal node growth plus
/// per-string allocator metadata.
pub const STARTUP_PARAM_ENTRY_OVERHEAD_BYTES: usize =
    std::mem::size_of::<(String, String)>() * 3 + 32;

const PREAUTH_READ_CHUNK_BYTES: usize = 4096;

/// Estimate the heap + map storage bytes accounted for one parsed startup parameter entry.
pub const fn startup_param_entry_bytes(key_bytes: usize, val_bytes: usize) -> usize {
    STARTUP_PARAM_ENTRY_OVERHEAD_BYTES
        .saturating_add(key_bytes)
        .saturating_add(val_bytes)
}

/// Estimate the total heap + map storage bytes accounted for a `BTreeMap<String, String>`
/// of parsed startup parameters with the given `(key_bytes, val_bytes)` lengths.
pub fn startup_param_map_bytes<I>(entries: I) -> usize
where
    I: IntoIterator<Item = (usize, usize)>,
{
    let mut total = 0usize;
    let mut non_empty = false;
    for (k, v) in entries {
        non_empty = true;
        total = total.saturating_add(startup_param_entry_bytes(k, v));
    }
    if non_empty {
        total = total.saturating_add(STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES);
    }
    total
}

/// Resource limits applied to every accepted pgwire connection.
#[derive(Clone, Debug)]
pub struct PgWireLimits {
    pub handshake_timeout: Duration,
    pub preauth_memory_budget: Arc<PreAuthMemoryBudget>,
    pub max_frame_bytes: usize,
    pub frame_read_timeout: Duration,
    pub frame_memory_budget: Arc<BodyByteBudget>,
}

impl PgWireLimits {
    pub fn new(handshake_timeout: Duration) -> Self {
        Self {
            handshake_timeout,
            preauth_memory_budget: Arc::new(PreAuthMemoryBudget::new(
                DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES,
            )),
            max_frame_bytes: DEFAULT_MAX_PG_FRAME_BYTES,
            frame_read_timeout: handshake_timeout,
            frame_memory_budget: Arc::new(BodyByteBudget::new(
                DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES,
            )),
        }
    }

    pub fn with_preauth_memory_budget(mut self, budget: Arc<PreAuthMemoryBudget>) -> Self {
        self.preauth_memory_budget = budget;
        self
    }

    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = clamp_max_pg_frame_bytes(max_frame_bytes);
        self
    }

    pub fn with_frame_read_timeout(mut self, timeout: Duration) -> Self {
        self.frame_read_timeout = timeout;
        self
    }

    pub fn with_frame_memory_budget(mut self, budget: Arc<BodyByteBudget>) -> Self {
        self.frame_memory_budget = budget;
        self
    }
}

/// Owned pre-auth payload bytes paired with their live [`PreAuthLease`].
#[derive(Debug)]
pub struct PreAuthBytes {
    bytes: Vec<u8>,
    lease: PreAuthLease,
}

impl PreAuthBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn reserved_bytes(&self) -> usize {
        self.lease.reserved()
    }
}

impl Deref for PreAuthBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl AsRef<[u8]> for PreAuthBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Return `true` when `deadline` has already been reached or passed.
pub fn handshake_deadline_expired(deadline: Instant) -> bool {
    Instant::now() >= deadline
}

/// Run `fut` bounded by `deadline`, returning `None` if `deadline` is already expired
/// before polling or has expired by the time `fut` completes.
///
/// Unlike bare [`timeout_at`] (which polls `fut` before checking the timer and therefore
/// accepts an already-ready future after `deadline`), this enforces the shared deadline
/// strictly before polling and upon completion.
pub async fn run_before_deadline<F: Future>(deadline: Instant, fut: F) -> Option<F::Output> {
    if handshake_deadline_expired(deadline) {
        return None;
    }
    let output = timeout_at(deadline, fut).await.ok()?;
    if handshake_deadline_expired(deadline) {
        return None;
    }
    Some(output)
}

/// Read `exact_len` untrusted pre-auth bytes incrementally in bounded chunks,
/// accounting every buffered byte against `budget` before extending heap storage
/// and returning the live lease attached to the returned buffer.
pub async fn read_bounded_preauth_body<R: AsyncRead + Unpin>(
    reader: &mut R,
    exact_len: usize,
    budget: &Arc<PreAuthMemoryBudget>,
    err_ctx: &str,
) -> RdbResult<PreAuthBytes> {
    let mut lease = budget.lease();
    if exact_len == 0 {
        return Ok(PreAuthBytes {
            bytes: Vec::new(),
            lease,
        });
    }

    let mut body = Vec::new();
    let mut chunk = [0u8; PREAUTH_READ_CHUNK_BYTES];
    while body.len() < exact_len {
        let to_read = (exact_len - body.len()).min(chunk.len());
        let n = reader
            .read(&mut chunk[..to_read])
            .await
            .map_err(|e| RdbError::internal(format!("{err_ctx}: {e}")))?;
        if n == 0 {
            return Err(RdbError::internal(format!("{err_ctx}: unexpected EOF")));
        }
        if !lease.try_reserve(n) {
            return Err(RdbError::internal("pgwire pre-auth memory budget exceeded"));
        }
        body.reserve_exact(n);
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(PreAuthBytes { bytes: body, lease })
}
