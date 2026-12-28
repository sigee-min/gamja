use super::super::{Shared, operations::Handle};
use super::{Held, MAX_RECORDS, original, reply, shape};
use crate::{filesystem::WriteGroupResult, wire::*};
use bytes::Bytes;
use contracts::files::WriteGroupError;

pub(super) fn execute_and_reply<'a>(
    first: &[u8],
    handle: Handle,
    held: &[Held<'_>],
    parsed: &[shape::Write<'_>],
    shared: &'a Shared,
    state: parking_lot::MutexGuard<'a, crate::state::State>,
) -> (Vec<Bytes>, parking_lot::MutexGuard<'a, crate::state::State>) {
    let writes: Vec<_> = parsed.iter().map(|r| (r.offset, r.data)).collect();
    let mut handles = [handle; MAX_RECORDS];
    for (entry, record) in handles[1..].iter_mut().zip(held) {
        *entry = record.handle;
    }
    let handles = &handles[..writes.len()];
    let multiple = handles.iter().any(|other| *other != handle);
    let (result, mut state) = run_backend_writes(shared, state, parsed, &writes, handles, multiple);
    let replies = build_batch_replies(
        BatchReplyCtx {
            first,
            held,
            parsed,
            writes: &writes,
            handles,
        },
        result,
        shared,
        &mut state,
    );
    (replies, state)
}

fn run_backend_writes<'a>(
    shared: &'a Shared,
    mut state: parking_lot::MutexGuard<'a, crate::state::State>,
    parsed: &[shape::Write<'_>],
    writes: &[(u64, &[u8])],
    handles: &[Handle],
    multiple: bool,
) -> (
    Option<WriteGroupResult>,
    parking_lot::MutexGuard<'a, crate::state::State>,
) {
    if writes.len() < 2 {
        return (None, state);
    }
    // Keep lock/open state stable for all inodes until a cross-inode publication completes.
    let mut pin = (!multiple)
        .then(|| {
            super::super::state_io::Pin::begin(shared, &mut state, parsed.iter().map(|r| r.stateid))
        })
        .flatten();
    let Some(pin) = &mut pin else {
        let result = backend_write(shared, writes, handles, &parsed[0].principal);
        return (result, state);
    };
    drop(state);
    let result = backend_write(shared, writes, handles, &parsed[0].principal);
    state = shared.state.lock();
    pin.finish(&mut state);
    // A concurrent read/maintenance persistence failure must not reopen a fenced server.
    let result = result.map(|outcome| {
        outcome.and_then(|counts| {
            state.ensure_serving().map_err(WriteGroupError::failed)?;
            Ok(counts)
        })
    });
    (result, state)
}

struct BatchReplyCtx<'a, 'b> {
    first: &'a [u8],
    held: &'a [Held<'b>],
    parsed: &'a [shape::Write<'b>],
    writes: &'a [(u64, &'b [u8])],
    handles: &'a [Handle],
}

fn build_batch_replies(
    ctx: BatchReplyCtx<'_, '_>,
    result: Option<WriteGroupResult>,
    shared: &Shared,
    state: &mut crate::state::State,
) -> Vec<Bytes> {
    let mut replies = Vec::with_capacity(ctx.parsed.len());
    let Some(result) = result else {
        replies.push(Bytes::from(original(ctx.first, shared, state)));
        for record in ctx.held {
            replies.push(Bytes::from(original(record.frame.body(), shared, state)));
        }
        return replies;
    };
    let result = result.and_then(|counts| {
        if counts.len() == ctx.writes.len()
            && counts
                .iter()
                .zip(ctx.writes)
                .all(|(count, (_, bytes))| *count == bytes.len())
        {
            Ok(counts)
        } else {
            Err(WriteGroupError::failed(NfsError(SERVERFAULT)))
        }
    });
    // All members were received before this successful common post-commit point.
    let mut post = None;
    for (index, write) in ctx.parsed.iter().enumerate() {
        let handle = ctx.handles[index];
        if index != 0 && ctx.handles[index - 1] != handle {
            post = None;
        }
        let outcome = match &result {
            Ok(counts) => Ok(counts[index]),
            Err(WriteGroupError::Rejected { inode, error }) if *inode == handle.0 => Err(*error),
            Err(WriteGroupError::Rejected { .. }) => Err(NfsError(DELAY)),
            Err(WriteGroupError::Failed { error }) => Err(*error),
        };
        replies.push(Bytes::from(reply::encode_cached(
            write, handle, outcome, shared, state, &mut post,
        )));
    }
    replies
}

fn backend_write(
    shared: &Shared,
    writes: &[(u64, &[u8])],
    handles: &[Handle],
    principal: &crate::rpc::Principal,
) -> Option<WriteGroupResult> {
    let first = handles[0];
    let check = |attrs: &contracts::files::FileAttributes| {
        if !handles.contains(&(attrs.inode, attrs.generation))
            || handles
                .iter()
                .any(|&(inode, generation)| inode == attrs.inode && generation != attrs.generation)
        {
            return Err(NfsError(STALE));
        }
        super::super::operations::writable(&shared.config)?;
        super::super::operations::regular(attrs)?;
        super::super::operations::access(attrs, principal, 2)
    };
    if handles.iter().all(|handle| *handle == first) {
        let result = shared
            .fs
            .prepare_write_batch(first.0, writes)?
            .and_then(|prepared| prepared.publish(&check));
        return Some(result.map_err(WriteGroupError::failed));
    }
    let mut group = [(0, 0, &[][..]); MAX_RECORDS];
    let entries = &mut group[..writes.len()];
    for ((entry, &(offset, bytes)), &(inode, _)) in entries.iter_mut().zip(writes).zip(handles) {
        *entry = (inode, offset, bytes);
    }
    // Independent dispatch can report the exact failing member if read-only preparation failed.
    let prepared = shared.fs.prepare_write_group(entries)?.ok()?;
    Some(prepared.publish_group(&check))
}
