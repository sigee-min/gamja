use super::super::{Config, Shared, compound, operations::Handle, pair};
use super::{
    Completed, Counters, Held, MAX_RECORDS, WRITE_BYTES, commit, handle_inode, lock_state,
    original, receive,
};
use crate::rpc;
use bytes::Bytes;
use std::{io, net::IpAddr};

pub(super) fn coordinate(
    input: &mut impl receive::Input,
    first: &[u8],
    first_digest: [u8; 32],
    capacity: usize,
    peer: IpAddr,
    shared: &Shared,
) -> io::Result<Option<Completed>> {
    if shared.config.max_io_bytes as usize != WRITE_BYTES {
        return Ok(None);
    }
    let Some(first_write) = pair::shape::parse(first, &shared.config) else {
        if first.len() >= WRITE_BYTES {
            shared.batches.record_first_shape_rejection();
        }
        return Ok(None);
    };
    match input.has_write(WRITE_BYTES)? {
        receive::Marker::Missing => {
            shared.batches.record_lookahead_marker_missing();
            return Ok(None);
        }
        receive::Marker::Invalid => {
            shared.batches.record_lookahead_marker_invalid();
            return Ok(None);
        }
        receive::Marker::Present => {}
    }
    let Some(inode) = handle_inode(first_write.handle) else {
        return Ok(None);
    };
    let Some(Ok(limit)) = shared.fs.write_batch_limit(inode) else {
        shared.batches.record_batch_limit_unavailable();
        return Ok(None);
    };
    if limit <= 2 {
        shared.batches.record_batch_limit_pair_only();
        return Ok(None);
    }
    let Some(Ok(first_lease)) = capacity
        .checked_add(receive::RECORD_OVERHEAD)
        .and_then(|bytes| shared.fs.reserve_write_buffer(inode, bytes))
    else {
        shared.batches.record_refused();
        shared.batches.record_fallback();
        return Ok(None);
    };
    let mut credits = Default::default();
    let result = prepare(
        input,
        PrepareRequest {
            first: FirstWrite {
                frame: first,
                parsed: first_write,
                digest: first_digest,
                inode,
            },
            limit: limit.min(MAX_RECORDS),
            peer,
            shared,
        },
        &mut credits,
    );
    Ok(Some(Completed {
        result,
        first_lease,
        credits,
    }))
}

struct FirstWrite<'a> {
    frame: &'a [u8],
    parsed: pair::shape::Write<'a>,
    digest: [u8; 32],
    inode: u64,
}

struct PrepareRequest<'a> {
    first: FirstWrite<'a>,
    limit: usize,
    peer: IpAddr,
    shared: &'a Shared,
}

struct PreflightPreview {
    available: Option<io::Result<receive::Available>>,
    digest: Option<[u8; 32]>,
}

impl PreflightPreview {
    fn capture(available: io::Result<receive::Available>, batches: &Counters) -> Self {
        let digest = match &available {
            Ok(receive::Available::Frame(frame)) => {
                batches.record_preflight_ready();
                Some(*blake3::hash(frame.body()).as_bytes())
            }
            _ => None,
        };
        Self {
            available: Some(available),
            digest,
        }
    }

    fn take_or_preview(
        &mut self,
        input: &mut impl receive::Input,
        inode: u64,
        shared: &Shared,
    ) -> io::Result<receive::Available> {
        self.available
            .take()
            .unwrap_or_else(|| input.preview(inode, shared))
    }

    fn take_or_hash_digest(&mut self, body: &[u8]) -> [u8; 32] {
        self.digest
            .take()
            .unwrap_or_else(|| *blake3::hash(body).as_bytes())
    }

    fn discard(&mut self) {
        drop(self.available.take());
        self.digest = None;
    }
}

struct FollowerContext<'a, 'b, F> {
    first_write: &'b pair::shape::Write<'b>,
    inode: u64,
    limit: usize,
    shared: &'a Shared,
    state: &'b mut crate::state::State,
    preflight: &'b mut PreflightPreview,
    credits: &'b mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
    is_replay: &'b mut F,
}

fn prepare(
    input: &mut impl receive::Input,
    request: PrepareRequest<'_>,
    credits: &mut [Option<contracts::admission::Credit>; MAX_RECORDS - 1],
) -> io::Result<Vec<Bytes>> {
    let PrepareRequest {
        first:
            FirstWrite {
                frame: first,
                parsed: first_write,
                digest: first_digest,
                inode,
            },
        limit,
        peer,
        shared,
    } = request;
    // Only this connection reads the socket. Keep the first preview unconsumed,
    // and defer its result until the first RPC has passed replay and state checks.
    let mut preflight = PreflightPreview::capture(input.preview(inode, shared), &shared.batches);
    let execute = shared.replays.exclusive()?;
    if let Some(cached) = execute.lookup(peer, first_digest)? {
        preflight.discard();
        return Ok(vec![cached]);
    }
    let mut state = lock_state(shared)?;
    let pending_expiry = match validate_first_batch_entry(&first_write, shared, &mut state) {
        Ok(pending) => pending,
        Err(early) => {
            drop(state);
            preflight.discard();
            execute.remember(peer, [(first_digest, early.clone())])?;
            return Ok(vec![early]);
        }
    };
    let handle = match early_or_validate_handle(first, &first_write, shared, &mut state) {
        Ok(handle) => handle,
        Err(reply) => {
            drop(state);
            shared.enqueue_expiry_persist(pending_expiry);
            preflight.discard();
            execute.remember(peer, [(first_digest, reply.clone())])?;
            shared.batches.record_fallback();
            return Ok(vec![reply]);
        }
    };
    let mut is_replay = |digest| execute.contains(peer, &[digest]);
    let held = match collect_followers(
        input,
        FollowerContext {
            first_write: &first_write,
            inode,
            limit,
            shared,
            state: &mut state,
            preflight: &mut preflight,
            credits,
            is_replay: &mut is_replay,
        },
    ) {
        Ok(held) => held,
        Err(err) => {
            drop(state);
            shared.enqueue_expiry_persist(pending_expiry);
            return Err(err);
        }
    };
    let parsed = match parse_batch_writes(first_write, &held, &shared.config) {
        Ok(parsed) => parsed,
        Err(err) => {
            drop(state);
            shared.enqueue_expiry_persist(pending_expiry);
            return Err(err);
        }
    };
    let (replies, state) = commit::execute_and_reply(first, handle, &held, &parsed, shared, state)?;
    execute.remember(
        peer,
        std::iter::once(first_digest)
            .chain(held.iter().map(|r| r.digest))
            .zip(replies.iter().cloned()),
    )?;
    drop(state);
    shared.enqueue_expiry_persist(pending_expiry);
    drop(parsed);
    drop(held);
    Ok(replies)
}

fn validate_first_batch_entry(
    first_write: &pair::shape::Write<'_>,
    shared: &Shared,
    state: &mut crate::state::State,
) -> std::result::Result<Option<crate::state::PendingExpiryPersist>, Bytes> {
    match state
        .ensure_serving()
        .and_then(|_| state.reap_expired_in_memory(shared.fs.as_ref()))
    {
        Ok(pending) => Ok(pending),
        Err(error) => {
            shared.batches.record_first_state_rejection();
            Err(Bytes::from(rpc::accepted(
                first_write.xid,
                0,
                &compound::response(error.0, first_write.tag, 0, &[]),
            )))
        }
    }
}

fn early_or_validate_handle(
    first: &[u8],
    first_write: &pair::shape::Write<'_>,
    shared: &Shared,
    state: &mut crate::state::State,
) -> std::result::Result<Handle, Bytes> {
    match pair::validate(first_write, shared, state) {
        Ok(handle) => Ok(handle),
        Err(_) => {
            shared.batches.record_first_state_rejection();
            Err(Bytes::from(original(first, shared, state)))
        }
    }
}

fn collect_followers<'a, F>(
    input: &mut impl receive::Input,
    mut ctx: FollowerContext<'a, '_, F>,
) -> io::Result<Vec<Held<'a>>>
where
    F: FnMut([u8; 32]) -> io::Result<bool>,
{
    let mut held = Vec::<Held<'_>>::with_capacity(ctx.limit - 1);
    while held.len() + 1 < ctx.limit {
        let preview = ctx.preflight.take_or_preview(input, ctx.inode, ctx.shared);
        let Some(mut frame) = next_follower_frame(preview?, &ctx.shared.batches) else {
            break;
        };
        let Some(request) = ctx.shared.enter()? else {
            break;
        };
        let Some(follower) = accept_follower(&frame, &held, &mut ctx)? else {
            break;
        };
        input.consume(&mut frame)?;
        ctx.credits[held.len()] = frame.credit.take();
        held.push(Held {
            frame,
            _request: request,
            offset: follower.offset,
            xid: follower.xid,
            digest: follower.digest,
            handle: follower.handle,
        });
    }
    Ok(held)
}

fn next_follower_frame(
    available: receive::Available,
    batches: &Counters,
) -> Option<receive::Frame> {
    match available {
        receive::Available::MarkerMissing => {
            batches.record_preview_marker_missing();
            None
        }
        receive::Available::MarkerInvalid => {
            batches.record_preview_marker_invalid();
            None
        }
        receive::Available::BodyShort => {
            batches.record_preview_body_short();
            None
        }
        receive::Available::CreditRefused => {
            batches.record_follower_credit_refusal();
            None
        }
        receive::Available::Refused => {
            batches.record_preview_buffer_refusal();
            batches.record_refused();
            None
        }
        receive::Available::Frame(frame) => Some(frame),
    }
}

struct AcceptedFollower {
    handle: Handle,
    offset: u64,
    xid: u32,
    digest: [u8; 32],
}

fn accept_follower<F>(
    frame: &receive::Frame,
    held: &[Held<'_>],
    ctx: &mut FollowerContext<'_, '_, F>,
) -> io::Result<Option<AcceptedFollower>>
where
    F: FnMut([u8; 32]) -> io::Result<bool>,
{
    let accepted = pair::shape::parse(frame.body(), &ctx.shared.config).and_then(|candidate| {
        let same_principal = candidate.principal.uid == ctx.first_write.principal.uid
            && candidate.principal.gid == ctx.first_write.principal.gid
            && candidate.principal.groups == ctx.first_write.principal.groups;
        let candidate_inode = handle_inode(candidate.handle)?;
        let separate = |other_inode: u64, offset: u64| {
            // Eligible records each address one aligned 64 KiB block.
            other_inode != candidate_inode || offset != candidate.offset
        };
        if !same_principal
            || (candidate.handle != ctx.first_write.handle
                && (!ctx.shared.config.cross_inode_write_groups
                    || candidate_inode == ctx.inode
                    || !ctx.shared.fs.can_group_writes(ctx.inode, candidate_inode)))
            || candidate.xid == ctx.first_write.xid
            || !separate(ctx.inode, ctx.first_write.offset)
            || held
                .iter()
                .any(|r| r.xid == candidate.xid || !separate(r.handle.0, r.offset))
        {
            return None;
        }
        let digest = ctx.preflight.take_or_hash_digest(frame.body());
        Some((candidate, digest))
    });
    let Some((candidate, digest)) = accepted else {
        ctx.shared.batches.record_follower_shape_rejection();
        return Ok(None);
    };
    if (ctx.is_replay)(digest)? {
        ctx.shared.batches.record_follower_shape_rejection();
        return Ok(None);
    }
    let Ok(candidate_handle) = pair::validate(&candidate, ctx.shared, ctx.state) else {
        ctx.shared.batches.record_follower_state_rejection();
        return Ok(None);
    };
    Ok(Some(AcceptedFollower {
        handle: candidate_handle,
        offset: candidate.offset,
        xid: candidate.xid,
        digest,
    }))
}

fn parse_batch_writes<'a>(
    first_write: pair::shape::Write<'a>,
    held: &'a [Held<'a>],
    config: &Config,
) -> io::Result<Vec<pair::shape::Write<'a>>> {
    let mut parsed = Vec::with_capacity(1 + held.len());
    parsed.push(first_write);
    for record in held {
        let Some(write) = pair::shape::parse(record.frame.body(), config) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid batch record",
            ));
        };
        parsed.push(write);
    }
    Ok(parsed)
}
