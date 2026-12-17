//! Strict pre-auth buffer accounting against the process-wide [`PreAuthMemoryBudget`].
//!
//! Until a connection authenticates, every allocation that can retain request or
//! response bytes is sized exactly by this module and charged to the connection's
//! [`PreAuthLease`] *before* it is allocated:
//!
//! - the request buffer (`read_alloc`), charged twice because decoded arguments keep
//!   the backing allocation alive through authentication/dispatch and inline-quoted
//!   arguments may materialize an owned copy of up to the same size;
//! - the response buffer (`write_alloc`);
//! - a fixed overhead for the decoder (capped at [`PREAUTH_MAX_FRAME_NODES`] nodes per
//!   frame), the materialized frame tree, argument vectors, and session state.
//!
//! Consumed request bytes are never released early: the request allocation stays
//! charged until it is dropped or authentication succeeds. On teardown
//! [`PreAuthBuffers::release_after`] drops every retained buffer before the lease.

use super::{PreAuthLease, PreAuthMemoryBudget};
use bytes::{Bytes, BytesMut};
use std::sync::Arc;

/// Initial exact request buffer allocation for an unauthenticated connection.
pub(super) const PREAUTH_READ_INITIAL_BYTES: usize = 4 * 1024;
/// Hard cap on buffered request bytes before authentication (fits `AUTH user <16 KiB token>`
/// and `HELLO 3 AUTH user <token> SETNAME <name>` with framing).
pub const PREAUTH_MAX_REQUEST_BYTES: usize = 20 * 1024;
/// Initial exact response buffer allocation for an unauthenticated connection.
pub(super) const PREAUTH_WRITE_INITIAL_BYTES: usize = 512;
/// Per-frame decoded node cap before authentication (`HELLO 3 AUTH u p SETNAME n` = 8).
pub(super) const PREAUTH_MAX_FRAME_NODES: usize = 16;
/// Fixed charge for decoder state, frame tree, argument vectors, and session state.
pub(super) const PREAUTH_FIXED_OVERHEAD_BYTES: usize = 2 * 1024;

/// Smallest aggregate charge any unauthenticated connection holds.
pub const PREAUTH_MIN_CONN_CHARGE: usize =
    2 * PREAUTH_READ_INITIAL_BYTES + PREAUTH_WRITE_INITIAL_BYTES + PREAUTH_FIXED_OVERHEAD_BYTES;

/// Why a pre-auth buffer could not be provisioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreAuthDenied {
    Budget,
    RequestTooLarge,
}

impl PreAuthDenied {
    pub(super) const fn wire_error(self) -> &'static [u8] {
        match self {
            Self::Budget => b"-ERR pre-auth memory budget exceeded\r\n",
            Self::RequestTooLarge => b"-ERR pre-auth request too large\r\n",
        }
    }
}

/// Lease-backed exact buffer sizes for one unauthenticated connection.
pub(super) struct PreAuthBuffers {
    lease: PreAuthLease,
    read_alloc: usize,
    write_alloc: usize,
}

impl PreAuthBuffers {
    /// Reserve the initial charge and allocate the exact initial buffers.
    pub(super) fn open(
        budget: &Arc<PreAuthMemoryBudget>,
    ) -> Result<(Self, BytesMut, BytesMut), PreAuthDenied> {
        let mut lease = budget.lease();
        if !lease.try_resize(PREAUTH_MIN_CONN_CHARGE) {
            return Err(PreAuthDenied::Budget);
        }
        let bufs = Self {
            lease,
            read_alloc: PREAUTH_READ_INITIAL_BYTES,
            write_alloc: PREAUTH_WRITE_INITIAL_BYTES,
        };
        Ok((
            bufs,
            BytesMut::with_capacity(PREAUTH_READ_INITIAL_BYTES),
            BytesMut::with_capacity(PREAUTH_WRITE_INITIAL_BYTES),
        ))
    }

    const fn charge(read_alloc: usize, write_alloc: usize) -> usize {
        2 * read_alloc + write_alloc + PREAUTH_FIXED_OVERHEAD_BYTES
    }

    /// Ensure `read_buf` has spare capacity for the next read without any uncharged
    /// allocation. Must only be called when no decoded argument references `read_buf`.
    pub(super) fn prepare_read(&mut self, read_buf: &mut BytesMut) -> Result<(), PreAuthDenied> {
        if read_buf.capacity() > read_buf.len() {
            return Ok(());
        }
        // Reclaim the consumed prefix inside the same (uniquely owned) allocation.
        let pending: Vec<u8> = std::mem::take(read_buf).into();
        if pending.capacity() > pending.len() {
            *read_buf = into_bytes_mut(pending);
            return Ok(());
        }
        let used = pending.len();
        let grown = self
            .read_alloc
            .saturating_mul(2)
            .max(used + 1)
            .min(PREAUTH_MAX_REQUEST_BYTES);
        if grown <= used {
            *read_buf = into_bytes_mut(pending);
            return Err(PreAuthDenied::RequestTooLarge);
        }
        // Charge old + new while both allocations are live, then settle on the new size.
        if !self
            .lease
            .try_resize(Self::charge(self.read_alloc + grown, self.write_alloc))
        {
            *read_buf = into_bytes_mut(pending);
            return Err(PreAuthDenied::Budget);
        }
        let mut next = BytesMut::with_capacity(grown);
        next.extend_from_slice(&pending);
        drop(pending);
        *read_buf = next;
        self.read_alloc = grown;
        self.lease
            .shrink_to(Self::charge(self.read_alloc, self.write_alloc));
        Ok(())
    }

    /// Ensure `write_buf` can hold `additional` more bytes without uncharged growth.
    pub(super) fn reserve_write(
        &mut self,
        write_buf: &mut BytesMut,
        additional: usize,
    ) -> Result<(), PreAuthDenied> {
        let need = write_buf.len().saturating_add(additional);
        if need <= write_buf.capacity() {
            return Ok(());
        }
        if !self
            .lease
            .try_resize(Self::charge(self.read_alloc, self.write_alloc + need))
        {
            return Err(PreAuthDenied::Budget);
        }
        let mut next = BytesMut::with_capacity(need);
        next.extend_from_slice(write_buf);
        *write_buf = next;
        self.write_alloc = need;
        self.lease
            .shrink_to(Self::charge(self.read_alloc, self.write_alloc));
        Ok(())
    }
}

impl PreAuthBuffers {
    /// Drop `retained` (every buffer, decoder state and decoded argument this lease
    /// charges for) strictly before the lease itself, so the aggregate budget can never
    /// grant bytes to another connection while they are still allocated.
    pub(super) fn release_after<T>(lease: Option<Self>, retained: T) {
        drop(retained);
        drop(lease);
    }
}

/// Rewrap a uniquely owned `Vec` as `BytesMut`, reusing its allocation and capacity.
fn into_bytes_mut(vec: Vec<u8>) -> BytesMut {
    BytesMut::from(Bytes::from(vec))
}
