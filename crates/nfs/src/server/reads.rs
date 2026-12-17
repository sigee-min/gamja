//! A single spare reader per listener overlaps ready READs without growing a queue.
use super::{Request, Shared, operations, pair::receive::nonblocking, replay::Read};
use crate::{
    filesystem::{FileSystem, ReadPreparation},
    state::State,
    wire::*,
};
use contracts::shard::ReadBody;
use std::{
    io::{self, Cursor, Read as _},
    net::TcpStream,
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
};

const COMPOUND_STATUS: std::ops::Range<usize> = 24..28;

pub(super) struct Lane {
    // Dedicated OS-thread worker lane for synchronous FileSystem::read execution.
    #[allow(clippy::disallowed_types)]
    input: Option<mpsc::SyncSender<Reply>>,
    output: mpsc::Receiver<ReadResult>,
    worker: Option<JoinHandle<()>>,
}

impl Lane {
    // Sync-only channel bridging the NFS accept thread with the dedicated read worker thread.
    #[allow(clippy::disallowed_methods)]
    fn start(fs: Arc<dyn FileSystem>) -> io::Result<Self> {
        let (input, jobs) = mpsc::sync_channel::<Reply>(1);
        let (results, output) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("nfs-read".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                while let Ok(job) = jobs.recv() {
                    if results
                        .send(model::io::with_class(model::io::Class::Nfs, || {
                            job.run(fs.as_ref())
                        }))
                        .is_err()
                    {
                        break;
                    }
                }
            })?;
        Ok(Self {
            input: Some(input),
            output,
            worker: Some(worker),
        })
    }
}

impl Drop for Lane {
    fn drop(&mut self) {
        drop(self.input.take());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

pub(super) fn try_serve<'a>(
    bytes: &[u8],
    stream: &mut TcpStream,
    shared: &'a Shared,
    request: Request<'a>,
    trace: Option<&Arc<super::Trace>>,
) -> io::Result<Option<Request<'a>>> {
    let Ok(shape) = Read::decode(bytes) else {
        return Ok(Some(request));
    };
    if let Some(trace) = trace {
        trace.set_operation(super::Operation::Read);
    }
    serve(shape, stream, shared, request, trace)?;
    Ok(None)
}

fn serve(
    shape: Read<'_>,
    stream: &mut TcpStream,
    shared: &Shared,
    request: Request<'_>,
    trace: Option<&Arc<super::Trace>>,
) -> io::Result<()> {
    let mut frame = [0; 1536];
    let mut lane = None;
    let mut second_request = None;
    let mut second = None;
    let mut second_credit = None;
    // At most two final reply buffers replace the former READ data and XDR copies.
    // The wire limit still applies to each reply. Never wait for a second record.
    if let Some(size) = ready(stream, &mut frame)?
        && let Some(mut spare) = shared.reader.try_lock()
    {
        if spare.is_none() {
            *spare = Lane::start(shared.fs.clone()).ok();
        }
        if spare.is_some()
            && let Some(credit) = shared.extra_record_credits(1)
        {
            second_request = shared.enter()?;
            if second_request.is_some() {
                stream.read_exact(&mut frame[..size])?;
                second_credit = credit;
                second = Some(&frame[4..size]);
                lane = Some(spare);
            }
        }
    }

    let storage = trace.map(|trace| trace.span(super::Stage::Storage));
    let state_wait = trace.map(|trace| trace.span(super::Stage::NfsStateWait));
    let mut state = shared.state.lock();
    drop(state_wait);
    let mut state_held = trace.map(|trace| trace.span(super::Stage::NfsStateHeld));
    let fs = shared.fs.as_ref();
    // Expire in memory before preparing either read so reaping cannot close a prepared inode.
    let mut pending_expiry = None;
    let serving = match state
        .ensure_serving()
        .and_then(|_| state.reap_expired_in_memory(fs))
    {
        Ok(pending) => {
            pending_expiry = pending;
            Ok(())
        }
        Err(err) => Err(err),
    };
    let first_reply = prepare(shape, &mut state, shared, serving);
    let second = if let Some(bytes) = second {
        let shape = Read::decode(bytes).map_err(io::Error::other)?;
        Some(prepare(shape, &mut state, shared, serving))
    } else {
        None
    };
    // Unlink, CLOSE and expiry can run while immutable bodies retain the authorized root.
    // Fallback/locked reads (budget backpressure, non-regular inodes, or non-pinned backends) keep state exclusion.
    let state = (!first_reply.can_release_state()
        || second
            .as_ref()
            .is_some_and(|reply| !reply.can_release_state()))
    .then_some(state);
    if state.is_none() {
        drop(state_held.take());
        shared.enqueue_expiry_persist(pending_expiry.take());
    }
    let body = trace.map(|trace| trace.span(super::Stage::NfsReadBody));
    let (first_reply, second_reply) = if let Some(job) = second {
        if let Some(spare) = lane.as_ref().and_then(|guard| guard.as_ref())
            && let Some(input) = spare.input.as_ref()
        {
            match input.send(job) {
                Ok(()) => {
                    let first = first_reply.run(fs);
                    let second = spare.output.recv().map_err(io::Error::other)?;
                    (first.finish(Some(fs)), Some(second.finish(Some(fs))))
                }
                Err(error) => (
                    first_reply.run(fs).finish(None),
                    Some(error.0.run(fs).finish(None)),
                ),
            }
        } else {
            (
                first_reply.run(fs).finish(None),
                Some(job.run(fs).finish(None)),
            )
        }
    } else {
        (first_reply.run(fs).finish(None), None)
    };
    drop(body);
    drop(state);
    drop(state_held);
    shared.enqueue_expiry_persist(pending_expiry);
    drop(lane);
    drop(second_request);
    drop(request);
    drop(storage);
    if let Some(trace) = trace
        && let Some(status) = first_reply
            .get(COMPOUND_STATUS)
            .and_then(|bytes| model::binary::read_u32_be(bytes).ok())
    {
        trace.set_status(status);
    }
    let sent = match second_reply {
        Some(second) => super::send_pair(stream, &first_reply, &second, trace),
        None => super::send_record(stream, &first_reply, trace),
    };
    drop(second_credit);
    sent
}

fn ready(stream: &TcpStream, frame: &mut [u8]) -> io::Result<Option<usize>> {
    nonblocking(stream, || {
        let size = match stream.peek(frame) {
            Ok(size) if size >= 4 => size,
            _ => return Ok(None),
        };
        let Ok(marker) = model::binary::read_u32_be(&frame[..4]) else {
            return Ok(None);
        };
        let end = 4 + (marker & 0x7fff_ffff) as usize;
        if marker >> 31 == 1 && end <= size && Read::decode(&frame[4..end]).is_ok() {
            Ok(Some(end))
        } else {
            Ok(None)
        }
    })
}

struct Reply {
    wire: Vec<u8>,
    data: Option<ReadData>,
}
struct ReadData {
    source: ReadSource,
    size: u64,
    offset: u64,
    count: usize,
    payload: usize,
}

enum ReadSource {
    Locked(u64),
    Pinned(Option<Box<dyn ReadBody>>),
}

enum ReadResult {
    Complete(Vec<u8>),
    Failed(Reply, NfsError),
}

impl ReadResult {
    fn finish(self, retry: Option<&dyn FileSystem>) -> Vec<u8> {
        match self {
            Self::Complete(wire) => wire,
            // Both attempts released their Store leases. Retry resource pressure serially.
            Self::Failed(reply, error @ NfsError(RESOURCE | DELAY))
                if !reply.can_release_state() =>
            {
                if let Some(fs) = retry {
                    reply.run(fs).finish(None)
                } else {
                    Self::fail_wire(reply, error.0)
                }
            }
            Self::Failed(reply, NfsError(status)) => Self::fail_wire(reply, status),
        }
    }

    fn fail_wire(mut reply: Reply, status: u32) -> Vec<u8> {
        let status_bytes = status.to_be_bytes();
        if let Some(slot) = reply.wire.get_mut(COMPOUND_STATUS) {
            slot.copy_from_slice(&status_bytes);
        }
        if let Some(data) = reply.data {
            let payload = data.payload;
            if payload >= 12 && reply.wire.len() >= payload - 8 {
                reply.wire[payload - 12..payload - 8].copy_from_slice(&status_bytes);
                reply.wire.truncate(payload - 8);
            }
        }
        reply.wire
    }
}

impl Reply {
    fn can_release_state(&self) -> bool {
        self.data
            .as_ref()
            .is_none_or(|data| matches!(data.source, ReadSource::Pinned(_)))
    }

    fn run(mut self, fs: &dyn FileSystem) -> ReadResult {
        if let Some(data) = &mut self.data {
            let payload = data.payload;
            let output = &mut self.wire[payload..payload + data.count];
            let result = match &mut data.source {
                ReadSource::Locked(inode) => fs.read(*inode, data.offset, output),
                ReadSource::Pinned(_) if data.count == 0 => Ok(0),
                ReadSource::Pinned(body) => {
                    let mut cursor = Cursor::new(output);
                    match body.take() {
                        Some(body) => body
                            .copy(data.offset, data.count as u64, &mut cursor)
                            .map_err(pinned_copy_error)
                            .and_then(|()| {
                                if cursor.position() == data.count as u64 {
                                    Ok(data.count)
                                } else {
                                    Err(NfsError(SERVERFAULT))
                                }
                            }),
                        None => Err(NfsError(SERVERFAULT)),
                    }
                }
            };
            let n = match result {
                Ok(n) if n <= data.count && (n != 0 || data.count == 0) => n,
                Ok(_) => return ReadResult::Failed(self, NfsError(SERVERFAULT)),
                Err(error) => return ReadResult::Failed(self, error),
            };
            let eof = u32::from(data.offset.saturating_add(n as u64) >= data.size);
            self.wire.truncate(payload + n.next_multiple_of(4));
            self.wire[payload + n..].fill(0);
            self.wire[payload - 8..payload - 4].copy_from_slice(&eof.to_be_bytes());
            self.wire[payload - 4..payload].copy_from_slice(&(n as u32).to_be_bytes());
        }
        ReadResult::Complete(self.wire)
    }
}

fn prepare(read: Read<'_>, state: &mut State, shared: &Shared, serving: Result<()>) -> Reply {
    let config = &shared.config;
    let fs = shared.fs.as_ref();
    let mut opcode = 0;
    let data = (|| {
        serving?;
        opcode = 22;
        if read.tag.len() + 2112 > config.max_reply_bytes {
            return Err(NfsError(RESOURCE));
        }
        let handle = operations::decode_handle(read.handle, state, fs.export_id())?;
        let (attrs, body) = match fs.prepare_read(handle.0) {
            Some(Ok(ReadPreparation { attributes, body })) => {
                (operations::handle_attributes(handle, Ok(attributes))?, body)
            }
            None | Some(Err(NfsError(RESOURCE | DELAY))) => {
                (operations::attrs(Some(handle), fs)?, None)
            }
            Some(Err(NfsError(NOENT))) => return Err(NfsError(STALE)),
            Some(Err(error)) => return Err(error),
        };
        opcode = 25;
        if read.tag.len() + config.max_io_bytes as usize + 104 > config.max_reply_bytes {
            return Err(NfsError(RESOURCE));
        }
        let principal = read.call.principal(config.root_squash);
        operations::check_read(&attrs, state, read.state, &principal)?;
        Ok(ReadData {
            source: body.map_or(ReadSource::Locked(attrs.inode), |body| {
                ReadSource::Pinned(Some(body))
            }),
            size: attrs.size,
            offset: read.offset,
            count: attrs
                .size
                .saturating_sub(read.offset)
                .min(read.count.min(config.max_io_bytes) as u64) as usize,
            payload: 0,
        })
    })();
    let status = data.as_ref().err().map_or(OK, |e| e.0);
    let count = data
        .as_ref()
        .map_or(0, |data| data.count.next_multiple_of(4));
    let mut out = Encoder {
        bytes: Vec::with_capacity(60 + read.tag.len().next_multiple_of(4) + count),
    };
    for word in [read.call.xid, 1, 0, 0, 0, 0, status] {
        out.u32(word);
    }
    out.opaque(read.tag);
    out.u32(match opcode {
        0 => 0,
        22 => 1,
        _ => 2,
    });
    if opcode >= 22 {
        out.u32(22);
        out.u32(if opcode == 22 { status } else { OK });
    }
    if opcode == 25 {
        out.u32(25);
        out.u32(status);
    }
    let data = data.ok().map(|mut data| {
        data.payload = out.bytes.len() + 8;
        out.bytes.resize(data.payload + count, 0);
        data
    });
    Reply {
        wire: out.bytes,
        data,
    }
}

/// Status of a failed copy out of a pinned read body.
///
/// The payload is bound to the client's filehandle, so errors take the
/// handle context ([`NfsError::for_handle`]: a vanished payload is `STALE`).
/// Exhaustion while copying is transfer backpressure, not a capacity limit,
/// so it is pre-matched as `NFS4ERR_DELAY` and the client retries the READ.
fn pinned_copy_error(error: model::Error) -> NfsError {
    match error {
        model::Error::ResourceExhausted(_) => NfsError(DELAY),
        other => NfsError::for_handle(other),
    }
}

