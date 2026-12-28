//! Execute one fully validated WRITE while unrelated inodes can publish independently.
use super::{Shared, batch, operations, state_io::Pin};
use crate::{filesystem::routing::INODE_BITS, state::State};
use bytes::Bytes;
use model::{
    CachePadded,
    io::trace::{Stage, Trace},
};
use parking_lot::{Mutex, MutexGuard};
use std::{io, net::IpAddr, sync::Arc};

const INODE_LOCKS: usize = 64;

pub(super) struct Inodes([CachePadded<Mutex<()>>; INODE_LOCKS]);

impl Default for Inodes {
    fn default() -> Self {
        Self(std::array::from_fn(|_| CachePadded::new(Mutex::new(()))))
    }
}

impl Inodes {
    fn enter(&self, inode: u64) -> io::Result<MutexGuard<'_, ()>> {
        // Include the shard bits as well as the local inode in routed handles.
        let index = (inode ^ (inode >> 16) ^ (inode >> INODE_BITS)) as usize & (INODE_LOCKS - 1);
        Ok(self.0[index].lock())
    }
}

fn state<'a>(shared: &'a Shared, trace: Option<&Arc<Trace>>) -> io::Result<MutexGuard<'a, State>> {
    let _wait = trace.map(|trace| trace.span(Stage::NfsStateWait));
    Ok(shared.state.lock())
}

pub(super) fn try_execute(
    bytes: &[u8],
    peer: IpAddr,
    digest: [u8; 32],
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Option<Bytes>> {
    let Some(write) = batch::shape::parse(bytes, &shared.config) else {
        return Ok(None);
    };
    // Preserve the original compound's reservation before WRITE and optional GETATTR.
    if write.stateid.anonymous() || write.tag.len() + 2048 + 32 + 64 > shared.config.max_reply_bytes
    {
        return Ok(None);
    }

    // Do not join the shared execution domain while waiting behind another write to this inode.
    // The unverified inode is only a lock selection hint. Validate the entire handle before I/O.
    let Some(inode) = write
        .handle
        .get(..8)
        .and_then(|bytes| model::binary::read_u64_be(bytes).ok())
    else {
        return Ok(None);
    };
    let _inode = shared.stable_writes.enter(inode)?;
    let execute = shared.replays.shared()?;
    if let Some(response) = execute.lookup(peer, digest)? {
        return Ok(Some(response));
    }
    let stage_trace = super::request_trace::current();
    let stage_trace = stage_trace.as_ref();
    let handle = {
        let state = state(shared, stage_trace)?;
        let _held = stage_trace.map(|trace| trace.span(Stage::NfsStateHeld));
        let Ok(handle) = operations::decode_handle(write.handle, &state, shared.fs.export_id())
        else {
            return Ok(None);
        };
        handle
    };
    let Ok(attrs) = operations::attrs(Some(handle), shared.fs.as_ref()) else {
        return Ok(None);
    };
    let (mut pin, pending_expiry) = {
        let mut state = state(shared, stage_trace)?;
        let _held = stage_trace.map(|trace| trace.span(Stage::NfsStateHeld));
        let pending = match state
            .ensure_serving()
            .and_then(|_| state.reap_expired_in_memory(shared.fs.as_ref()))
        {
            Ok(pending) => pending,
            Err(_) => return Ok(None),
        };
        if operations::writable(&shared.config)
            .and_then(|_| {
                operations::authorize_write(&mut state, &attrs, write.stateid, &write.principal)
            })
            .is_err()
        {
            drop(state);
            shared.enqueue_expiry_persist(pending);
            return Ok(None);
        }
        let Some(pin) = Pin::begin(shared, &mut state, std::iter::once(write.stateid)) else {
            drop(state);
            shared.enqueue_expiry_persist(pending);
            return Ok(None);
        };
        (pin, pending)
    };
    shared.enqueue_expiry_persist(pending_expiry);
    if let Some(trace) = trace {
        trace.mark_nfs_replay_claim();
        trace.mark_nfs_write_authorized();
    }
    let result = operations::write_file_sync(shared.fs.as_ref(), &attrs, write.offset, write.data);
    let response = {
        let mut state = state(shared, stage_trace)?;
        let _held = stage_trace.map(|trace| trace.span(Stage::NfsStateHeld));
        pin.finish(&mut state);
        let result = result.and_then(|written| state.ensure_serving().map(|_| written));
        Bytes::from(batch::reply::encode(
            &write, handle, result, shared, &mut state,
        ))
    };
    execute.remember(peer, [(digest, response.clone())])?;
    Ok(Some(response))
}
