//! Execute one fully validated WRITE while unrelated inodes can publish independently.
use super::{Config, Shared, compound, operations, state_io::Pin};
use crate::{filesystem::routing::INODE_BITS, rpc, state::State, wire::*};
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

pub(super) struct Write<'a> {
    xid: u32,
    principal: rpc::Principal,
    tag: &'a [u8],
    handle: &'a [u8],
    stateid: StateId,
    offset: u64,
    data: &'a [u8],
    attributes: Option<&'a [u8]>,
}

pub(super) fn parse<'a>(bytes: &'a [u8], config: &Config) -> Option<Write<'a>> {
    fn decode<'a>(bytes: &'a [u8], config: &Config) -> Result<Write<'a>> {
        if bytes.len() < config.max_io_bytes as usize
            || bytes.len() > config.max_io_bytes as usize + 1024
        {
            return Err(NfsError(BADXDR));
        }
        let call = rpc::decode(bytes, config.root_squash)?;
        if call.procedure != 1 {
            return Err(NfsError(BADXDR));
        }
        let mut input = Decoder::new(call.body);
        let tag = input.opaque(1024)?;
        let minor = input.u32()?;
        let count = input.u32()?;
        if minor != 0 || !(2..=3).contains(&count) || input.u32()? != 22 {
            return Err(NfsError(BADXDR));
        }
        let handle = input.opaque(128)?;
        if handle.len() != 32 || input.u32()? != 38 {
            return Err(NfsError(BADXDR));
        }
        let stateid = StateId::decode(&mut input)?;
        let offset = input.u64()?;
        if input.u32()? > 2 {
            return Err(NfsError(BADXDR));
        }
        let data = input.opaque(config.max_io_bytes as usize)?;
        if data.len() != config.max_io_bytes as usize
            || !offset.is_multiple_of(config.max_io_bytes as u64)
            || offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > i64::MAX as u64)
        {
            return Err(NfsError(BADXDR));
        }
        let attributes = if count == 3 {
            if input.u32()? != 9 {
                return Err(NfsError(BADXDR));
            }
            let start = input.position();
            input.bitmap()?;
            Some(input.slice(start, input.position()))
        } else {
            None
        };
        input.finish()?;
        Ok(Write {
            xid: call.xid,
            principal: call.principal,
            tag,
            handle,
            stateid,
            offset,
            data,
            attributes,
        })
    }
    decode(bytes, config).ok()
}

pub(super) fn try_execute(
    bytes: &[u8],
    peer: IpAddr,
    digest: [u8; 32],
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Option<Bytes>> {
    let Some(write) = parse(bytes, &shared.config) else {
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
        Bytes::from(encode_reply(&write, handle, result, shared, &state))
    };
    execute.remember(peer, [(digest, response.clone())])?;
    Ok(Some(response))
}

fn encode_reply(
    write: &Write<'_>,
    handle: operations::Handle,
    result: Result<usize>,
    shared: &Shared,
    state: &State,
) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u32(22);
    out.u32(OK);
    out.u32(38);
    let mut status = result.as_ref().err().map_or(OK, |e| e.0);
    out.u32(status);
    if let Ok(count) = result {
        out.u32(count as u32);
        out.u32(2); // FILE_SYNC4 before success is encoded.
        out.fixed(&state.verifier);
    }
    let mut count = 2;
    if status == OK
        && let Some(attributes) = write.attributes
    {
        let result = Decoder::new(attributes)
            .bitmap()
            .and_then(|requested| {
                operations::getattr::encode(
                    requested,
                    Some(handle),
                    shared.fs.as_ref(),
                    state.into(),
                    &shared.config,
                )
            })
            .map_err(operations::Failure::from);
        out.u32(9);
        match result {
            Ok(body)
                if out.bytes.len() + body.bytes.len() + 4 + write.tag.len() + 64
                    <= shared.config.max_reply_bytes =>
            {
                out.u32(OK);
                out.fixed(&body.bytes);
            }
            Ok(_) => {
                status = RESOURCE;
                out.u32(status);
            }
            Err(error) => {
                status = error.status;
                out.u32(status);
                out.fixed(&error.body);
            }
        }
        count += 1;
    }
    rpc::accepted(
        write.xid,
        0,
        &compound::response(status, write.tag, count, &out.bytes),
    )
}
