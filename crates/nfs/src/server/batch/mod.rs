//! Native-only opportunistic groups: up to four 64 KiB writes (one 256 KiB codec quantum).
//! This increases the service quantum, not the configured connection, I/O or Store limits.
mod commit;
mod prepare;
mod receive;

use super::{Request, Shared, compound, operations::Handle};
use crate::rpc;
use bytes::Bytes;
use std::{
    io,
    net::{IpAddr, TcpStream},
};

pub(super) const MAX_RECORDS: usize = 4;
pub(super) const WRITE_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct Counters;

impl Counters {
    #[inline]
    pub(super) const fn new() -> Self {
        Self
    }
    #[inline]
    pub(super) fn record_first_shape_rejection(&self) {}
    #[inline]
    pub(super) fn record_lookahead_marker_missing(&self) {}
    #[inline]
    pub(super) fn record_lookahead_marker_invalid(&self) {}
    #[inline]
    pub(super) fn record_batch_limit_unavailable(&self) {}
    #[inline]
    pub(super) fn record_batch_limit_pair_only(&self) {}
    #[inline]
    pub(super) fn record_refused(&self) {}
    #[inline]
    pub(super) fn record_fallback(&self) {}
    #[inline]
    pub(super) fn record_preflight_ready(&self) {}
    #[inline]
    pub(super) fn record_first_state_rejection(&self) {}
    #[inline]
    pub(super) fn record_preview_marker_missing(&self) {}
    #[inline]
    pub(super) fn record_preview_marker_invalid(&self) {}
    #[inline]
    pub(super) fn record_preview_body_short(&self) {}
    #[inline]
    pub(super) fn record_follower_credit_refusal(&self) {}
    #[inline]
    pub(super) fn record_preview_buffer_refusal(&self) {}
    #[inline]
    pub(super) fn record_follower_shape_rejection(&self) {}
    #[inline]
    pub(super) fn record_follower_state_rejection(&self) {}
    #[inline]
    pub(super) fn record_unlocked(&self) {}
    #[inline]
    pub(super) fn record_committed(&self, _requests: u64, _cross_inode: bool) {}
    #[inline]
    pub(super) fn record_failed(&self) {}
    #[inline]
    pub(super) fn time_reacquire<T>(&self, f: impl FnOnce() -> T) -> T {
        f()
    }
    #[inline]
    pub(super) fn time_backend<T>(&self, f: impl FnOnce() -> T) -> T {
        f()
    }
}
pub(super) struct Completed {
    result: io::Result<Vec<Bytes>>,
    first_lease: Box<dyn Send>,
    credits: [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
}
impl Completed {
    pub(super) fn send(
        mut self,
        first: Vec<u8>,
        request: Request<'_>,
        stream: &mut TcpStream,
    ) -> io::Result<()> {
        let _credits = std::mem::take(&mut self.credits);
        for reply in self.finish(first, request)? {
            rpc::write_record(stream, &reply)?;
        }
        Ok(())
    }

    pub(super) fn finish(self, first: Vec<u8>, request: Request<'_>) -> io::Result<Vec<Bytes>> {
        // Release the actual allocation before its charge, and both before sender/freeze readiness.
        drop(first);
        drop(self.first_lease);
        drop(request);
        self.result
    }
}
struct Held<'a> {
    frame: receive::Frame,
    _request: Request<'a>,
    offset: u64,
    xid: u32,
    digest: [u8; 32],
    handle: Handle,
}

pub(super) fn dispatch(
    stream: &mut TcpStream,
    first: &[u8],
    first_digest: [u8; 32],
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    prepare::coordinate(
        &mut receive::Socket(stream),
        first,
        first_digest,
        capacity,
        peer,
        shared,
    )
}

pub(super) fn handle_inode(handle: &[u8]) -> Option<u64> {
    handle
        .get(..8)
        .and_then(|bytes| model::binary::read_u64_be(bytes).ok())
}

pub(super) fn original(bytes: &[u8], shared: &Shared, state: &mut crate::state::State) -> Vec<u8> {
    let Ok(call) = rpc::decode(bytes, shared.config.root_squash) else {
        let xid = bytes
            .get(..4)
            .and_then(|bytes| model::binary::read_u32_be(bytes).ok())
            .unwrap_or(0);
        return rpc::accepted(xid, 4, &[]);
    };
    rpc::accepted(
        call.xid,
        0,
        &compound::run(
            call.body,
            &call.principal,
            state,
            shared.fs.as_ref(),
            &shared.config,
        ),
    )
}

pub(super) fn lock_state(
    shared: &Shared,
) -> io::Result<parking_lot::MutexGuard<'_, crate::state::State>> {
    Ok(shared.state.lock())
}

#[cfg(test)]
mod tests;
