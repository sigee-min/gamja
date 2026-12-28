use super::{Operation, Shared, Stage, Trace, batch, compound, reads, request_trace, stable_write};
use crate::{rpc, wire::*};
use bytes::Bytes;
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{Arc, atomic::Ordering},
};

pub(super) fn connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
) -> io::Result<()> {
    while !shared.stop.load(Ordering::Acquire) {
        let mut credit = None::<contracts::admission::Credit>;
        let mut trace = None;
        let bytes = if shared.config.node_credits.is_some() || request_trace::enabled() {
            rpc::read_record_reserved(
                &mut stream,
                shared.config.max_record_bytes,
                Some(&mut |received| {
                    if trace.is_none() {
                        trace = Trace::begin(model::io::Class::Nfs, Operation::Other);
                    }
                    let Some(node) = &shared.config.node_credits else {
                        return Ok(());
                    };
                    let bytes = received.saturating_add(shared.config.max_reply_bytes);
                    let result = match &mut credit {
                        Some(credit) => credit.extend_bytes(bytes),
                        None => {
                            let _waiting = trace.as_ref().map(|trace| trace.span(Stage::SlotWait));
                            node.acquire_until(
                                model::io::Class::Nfs,
                                bytes,
                                std::time::Instant::now() + shared.config.connection_timeout,
                            )
                            .map(|lease| {
                                if let Some(trace) = &trace {
                                    trace.mark(Stage::Admitted);
                                }
                                credit = Some(lease.observe(trace.as_ref()));
                            })
                        }
                    };
                    result.map_err(|_| {
                        io::Error::new(io::ErrorKind::WouldBlock, "NFS record credits unavailable")
                    })
                }),
            )?
        } else {
            rpc::read_record(&mut stream, shared.config.max_record_bytes)?
        };
        let Some(bytes) = bytes else {
            break;
        };
        if let Some(trace) = &trace {
            mark_record_ready(trace, &bytes);
            trace.mark(Stage::WorkerStart);
        }
        request_trace::with_trace(trace.clone(), || {
            serve_record(&mut stream, peer.ip(), shared, bytes, trace.as_ref())
        })?;
    }
    Ok(())
}

pub(super) fn serve_record(
    stream: &mut TcpStream,
    peer: IpAddr,
    shared: &Shared,
    bytes: Vec<u8>,
    trace: Option<&Arc<Trace>>,
) -> io::Result<()> {
    let Some(request) = shared.enter()? else {
        let response = dispatch(&bytes, shared, false);
        send_record(stream, &response, trace)?;
        return Ok(());
    };
    let Some(request) = reads::try_serve(&bytes, stream, shared, request, trace)? else {
        return Ok(());
    };
    if let Some(response) =
        compound::CompoundExecutor::try_serve_readonly(&bytes, shared, trace.map(Arc::as_ref))?
    {
        drop(request);
        return send_record(stream, &response, trace);
    }
    let digest = *blake3::hash(&bytes).as_bytes();
    if let Some(response) = shared.replays.lookup(peer, digest)? {
        if let Some(trace) = trace
            && batch::shape::parse(&bytes, &shared.config).is_some()
        {
            trace.set_operation(Operation::Write);
        }
        drop(request);
        return send_record(stream, &response, trace);
    }
    if let Some(completed) =
        batch::dispatch(stream, &bytes, digest, bytes.capacity(), peer, shared)?
    {
        if let Some(trace) = trace {
            trace.set_operation(Operation::Write);
        }
        mark_reply(trace);
        let _send = trace.map(|trace| trace.span(Stage::Send));
        completed.send(bytes, request, stream)?;
        mark_sent(trace);
        return Ok(());
    }
    if let Some(trace) = trace
        && batch::shape::parse(&bytes, &shared.config).is_some()
    {
        trace.set_operation(Operation::Write);
    }
    let response = process_miss(&bytes, peer, digest, shared, trace.map(Arc::as_ref))?;
    drop(request);
    send_record(stream, &response, trace)
}

fn mark_record_ready(trace: &Trace, bytes: &[u8]) {
    if let Some(xid) = bytes
        .get(..4)
        .and_then(|b| model::binary::read_u32_be(b).ok())
    {
        trace.set_xid(xid);
    }
    trace.mark(Stage::BodyReady);
    trace.mark_nfs_received();
}

fn mark_reply(trace: Option<&Arc<Trace>>) {
    if let Some(trace) = trace {
        trace.mark(Stage::WorkerDone);
        trace.mark(Stage::ReplyReady);
    }
}

fn mark_sent(trace: Option<&Arc<Trace>>) {
    if let Some(trace) = trace {
        trace.mark(Stage::ReplySent);
    }
}

pub(super) fn send_record(
    stream: &mut TcpStream,
    bytes: &[u8],
    trace: Option<&Arc<Trace>>,
) -> io::Result<()> {
    mark_reply(trace);
    let _send = trace.map(|trace| trace.span(Stage::Send));
    rpc::write_record(stream, bytes)?;
    mark_sent(trace);
    Ok(())
}

pub(super) fn send_pair(
    stream: &mut TcpStream,
    first: &[u8],
    second: &[u8],
    trace: Option<&Arc<Trace>>,
) -> io::Result<()> {
    mark_reply(trace);
    let _send = trace.map(|trace| trace.span(Stage::Send));
    rpc::write_pair(stream, first, second)?;
    mark_sent(trace);
    Ok(())
}

#[cfg(test)]
pub(super) fn process(
    bytes: &[u8],
    peer: IpAddr,
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Bytes> {
    if let Some(response) = compound::CompoundExecutor::try_serve_readonly(bytes, shared, trace)? {
        return Ok(Bytes::from(response));
    }
    let digest = *blake3::hash(bytes).as_bytes();
    if let Some(response) = shared.replays.lookup(peer, digest)? {
        return Ok(response);
    }
    process_miss(bytes, peer, digest, shared, trace)
}

fn process_miss(
    bytes: &[u8],
    peer: IpAddr,
    digest: [u8; 32],
    shared: &Shared,
    trace: Option<&Trace>,
) -> io::Result<Bytes> {
    if let Some(response) = stable_write::try_execute(bytes, peer, digest, shared, trace)? {
        return Ok(response);
    }
    let execute = shared.replays.exclusive()?;
    // A concurrent retransmission might have published while this request waited.
    if let Some(response) = execute.lookup(peer, digest)? {
        return Ok(response);
    }
    if let Some(trace) = trace {
        trace.mark_nfs_replay_claim();
    }
    let response = Bytes::from(dispatch(bytes, shared, true));
    execute.remember(peer, [(digest, response.clone())])?;
    Ok(response)
}

pub(super) fn dispatch(bytes: &[u8], shared: &Shared, allow_state: bool) -> Vec<u8> {
    let xid = bytes
        .get(..4)
        .and_then(|b| model::binary::read_u32_be(b).ok())
        .unwrap_or(0);
    let mut header = Decoder::new(bytes);
    if header.u32().is_err() || header.u32() != Ok(0) {
        return rpc::accepted(xid, 4, &[]);
    }
    match header.u32() {
        Ok(2) => {}
        Ok(_) => return rpc::denied_version(xid),
        Err(_) => return rpc::accepted(xid, 4, &[]),
    }
    match header.u32() {
        Ok(100003) => {}
        Ok(_) => return rpc::accepted(xid, 1, &[]),
        Err(_) => return rpc::accepted(xid, 4, &[]),
    }
    match header.u32() {
        Ok(4) => {}
        Ok(_) => {
            let mut bounds = Encoder::default();
            bounds.u32(4);
            bounds.u32(4);
            return rpc::accepted(xid, 2, &bounds.bytes);
        }
        Err(_) => return rpc::accepted(xid, 4, &[]),
    }
    let call = match rpc::decode(bytes, shared.config.root_squash) {
        Ok(call) => call,
        Err(NfsError(WRONGSEC)) => return rpc::denied_auth(xid),
        Err(_) => return rpc::accepted(xid, 4, &[]),
    };
    if call.procedure == 0 {
        if !call.body.is_empty() {
            return rpc::accepted(call.xid, 4, &[]);
        }
        return rpc::accepted(call.xid, 0, &[]);
    }
    if call.procedure != 1 {
        return rpc::accepted(call.xid, 3, &[]);
    }
    if !allow_state {
        return rpc::accepted(call.xid, 0, &compound::paused(call.body));
    }
    let trace = request_trace::current();
    let state_wait = trace.as_ref().map(|trace| trace.span(Stage::NfsStateWait));
    let mut state = shared.state.lock();
    drop(state_wait);
    let _state_held = trace.as_ref().map(|trace| trace.span(Stage::NfsStateHeld));
    shared.sync_state_flags(&state);
    let (reply, pending_expiry) = compound::run_with_expiry(
        call.body,
        &call.principal,
        &mut state,
        shared.fs.as_ref(),
        &shared.config,
    );
    shared.sync_state_flags(&state);
    drop(state);
    drop(_state_held);
    shared.enqueue_expiry_persist(pending_expiry);
    rpc::accepted(call.xid, 0, &reply)
}
