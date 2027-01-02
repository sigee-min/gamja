use super::*;
use crate::state::{self, Lock, LockRange, OwnerKey};

fn denied(value: state::Denied) -> Failure {
    let mut out = Encoder::default();
    out.u64(value.offset);
    out.u64(value.length);
    out.u32(value.kind);
    out.u64(value.client);
    out.opaque(&value.owner);
    Failure {
        status: DENIED,
        body: out.bytes,
    }
}

struct LockRequest {
    reclaim: bool,
    kind: u32,
    range: LockRange,
    key: OwnerKey,
    sequence: u32,
    open_token: u64,
    open_sequence: Option<(OwnerKey, u32)>,
    existing: Option<u64>,
    previous_id: Option<StateId>,
}

pub(super) fn execute(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
) -> OpResult {
    match op {
        39 => execute_release_lockowner(input, principal, state),
        13 => execute_lockt(input, current, principal, state, fs),
        14 => execute_locku(op, input, current, principal, state, fs),
        _ => execute_lock(op, input, current, principal, state, fs),
    }
}

fn execute_release_lockowner(
    input: &mut Decoder<'_>,
    principal: &Principal,
    state: &mut State,
) -> OpResult {
    let client = input.u64()?;
    let name = input.opaque(1024)?.to_vec();
    state.client(client)?;
    let key = OwnerKey {
        kind: 1,
        client,
        uid: principal.uid,
        name,
    };
    if state
        .locks
        .values()
        .any(|lock| lock.owner == key && !lock.ranges.is_empty())
    {
        return Err(LOCKS_HELD.into());
    }
    state.locks.retain(|_, lock| lock.owner != key);
    state.owners.remove(&key);
    Ok(Encoder::default())
}

fn execute_lockt(
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
) -> OpResult {
    let kind = input.u32()?;
    let offset = input.u64()?;
    let length = input.u64()?;
    let client = input.u64()?;
    let name = input.opaque(1024)?.to_vec();
    state.client(client)?;
    if state.grace() {
        return Err(GRACE.into());
    }
    let attrs = attrs(*current, fs)?;
    regular(&attrs)?;
    let key = OwnerKey {
        kind: 1,
        client,
        uid: principal.uid,
        name,
    };
    let range = state::range(offset, length, kind)?;
    if let Some(conflict) = state.lock_conflict(attrs.inode, &key, &range) {
        return Err(denied(conflict));
    }
    Ok(Encoder::default())
}

fn execute_locku(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
) -> OpResult {
    let start = input.position();
    let kind = input.u32()?;
    let sequence = input.u32()?;
    let id = StateId::decode(input)?;
    let offset = input.u64()?;
    let length = input.u64()?;
    let token = state.state_token(id)?;
    let key = state.owner_for_token(token)?;
    if key.kind != 1 {
        return Err(BAD_STATEID.into());
    }
    State::check_owner(&key, principal.uid)?;
    state.client(key.client)?;
    let range = state::range(offset, length, kind)?;
    let digest = request_digest(op, input.slice(start, input.position()), *current);
    sequenced(
        state,
        key,
        sequence,
        digest,
        current,
        Some(token),
        move |state, current| {
            let attrs = attrs(*current, fs)?;
            let total: usize = state.locks.values().map(|lock| lock.ranges.len()).sum();
            let lock = state.locks.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
            if lock.inode != attrs.inode {
                return Err(BAD_STATEID.into());
            }
            State::check_state_sequence(id, lock.sequence)?;
            let ranges = subtract_range(&lock.ranges, &range);
            if total - lock.ranges.len() + ranges.len() > state.max_states {
                return Err(RESOURCE.into());
            }
            lock.ranges = ranges;
            lock.sequence = lock.sequence.wrapping_add(1);
            let sequence = lock.sequence;
            let mut out = Encoder::default();
            state.stateid(token, sequence).encode(&mut out);
            Ok(out)
        },
    )
}

fn subtract_range(held_ranges: &[LockRange], cut: &LockRange) -> Vec<LockRange> {
    let mut ranges = Vec::with_capacity(held_ranges.len() + 2);
    for held in held_ranges {
        if held.end <= cut.offset || held.offset >= cut.end {
            ranges.push(held.clone());
            continue;
        }
        if held.offset < cut.offset {
            ranges.push(LockRange {
                offset: held.offset,
                end: cut.offset,
                kind: held.kind,
            });
        }
        if held.end > cut.end {
            ranges.push(LockRange {
                offset: cut.end,
                end: held.end,
                kind: held.kind,
            });
        }
    }
    ranges
}

fn execute_lock(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
) -> OpResult {
    let start = input.position();
    let req = decode_lock_request(input, principal, state)?;
    let digest = request_digest(op, input.slice(start, input.position()), *current);
    let open_sequence = req.open_sequence.clone();
    let open_token = req.open_token;
    let action = move |state: &mut State, current: &mut Option<Handle>| -> OpResult {
        sequenced(
            state,
            req.key.clone(),
            req.sequence,
            digest,
            current,
            req.existing,
            move |state, current| apply_lock(state, current, &req, fs),
        )
    };
    if let Some((open_key, sequence)) = open_sequence {
        sequenced(
            state,
            open_key,
            sequence,
            digest,
            current,
            Some(open_token),
            action,
        )
    } else {
        action(state, current)
    }
}

fn decode_lock_request(
    input: &mut Decoder<'_>,
    principal: &Principal,
    state: &mut State,
) -> std::result::Result<LockRequest, Failure> {
    let kind = input.u32()?;
    let reclaim = input.bool()?;
    let offset = input.u64()?;
    let length = input.u64()?;
    let new_owner = input.bool()?;
    let (key, sequence, open_token, open_sequence, existing, previous_id) = if new_owner {
        let open_sequence = input.u32()?;
        let open_id = StateId::decode(input)?;
        let lock_sequence = input.u32()?;
        let client = input.u64()?;
        let name = input.opaque(1024)?.to_vec();
        let token = state.state_token(open_id)?;
        let open = state.opens.get(&token).ok_or(NfsError(BAD_STATEID))?;
        State::check_state_sequence(open_id, open.sequence)?;
        if open.owner.client != client || open.owner.uid != principal.uid {
            return Err(BAD_STATEID.into());
        }
        (
            OwnerKey {
                kind: 1,
                client,
                uid: principal.uid,
                name,
            },
            lock_sequence,
            token,
            Some((open.owner.clone(), open_sequence)),
            None,
            None,
        )
    } else {
        let id = StateId::decode(input)?;
        let sequence = input.u32()?;
        let token = state.state_token(id)?;
        let lock = state.locks.get(&token).ok_or(NfsError(BAD_STATEID))?;
        (
            lock.owner.clone(),
            sequence,
            lock.open_token,
            None,
            Some(token),
            Some(id),
        )
    };
    State::check_owner(&key, principal.uid)?;
    state.client(key.client)?;
    let range = state::range(offset, length, kind)?;
    Ok(LockRequest {
        reclaim,
        kind,
        range,
        key,
        sequence,
        open_token,
        open_sequence,
        existing,
        previous_id,
    })
}

fn apply_lock(
    state: &mut State,
    current: &mut Option<Handle>,
    req: &LockRequest,
    fs: &dyn FileSystem,
) -> OpResult {
    if let Some((token, id)) = req.existing.zip(req.previous_id) {
        let lock = state.locks.get(&token).ok_or(NfsError(BAD_STATEID))?;
        State::check_state_sequence(id, lock.sequence)?;
    }
    if req.reclaim {
        if !state.grace() {
            return Err(NO_GRACE.into());
        }
        if !state.reclaim_allowed(req.key.client) {
            return Err(RECLAIM_BAD.into());
        }
    } else if state.grace() {
        return Err(GRACE.into());
    }
    let attrs = attrs(*current, fs)?;
    regular(&attrs)?;
    let open = state
        .opens
        .get(&req.open_token)
        .ok_or(NfsError(BAD_STATEID))?;
    if open.inode != attrs.inode || !open.confirmed {
        return Err(BAD_STATEID.into());
    }
    let access_bit = if state::write_lock(req.kind) { 2 } else { 1 };
    if open.access & access_bit == 0 {
        return Err(OPENMODE.into());
    }
    if let Some(conflict) = state.lock_conflict(attrs.inode, &req.key, &req.range) {
        return Err(denied(conflict));
    }
    let found = req.existing.or_else(|| {
        state
            .locks
            .iter()
            .find(|(_, lock)| lock.owner == req.key && lock.inode == attrs.inode)
            .map(|(token, _)| *token)
    });
    let previous = found
        .map(|token| state.locks[&token].ranges.as_slice())
        .unwrap_or(&[]);
    let replacement = replace_ranges(previous, &req.range);
    let total: usize = state.locks.values().map(|lock| lock.ranges.len()).sum();
    if total - previous.len() + replacement.len() > state.max_states {
        return Err(RESOURCE.into());
    }
    let token = if let Some(token) = found {
        token
    } else {
        if state.locks.len() >= state.max_states {
            return Err(RESOURCE.into());
        }
        let token = state.token()?;
        state.locks.insert(
            token,
            Lock {
                inode: attrs.inode,
                owner: req.key.clone(),
                open_token: req.open_token,
                sequence: 0,
                ranges: Vec::new(),
            },
        );
        token
    };
    let lock = state.locks.get_mut(&token).ok_or(NfsError(BAD_STATEID))?;
    lock.ranges = replacement;
    lock.sequence = lock.sequence.wrapping_add(1);
    let sequence = lock.sequence;
    let mut out = Encoder::default();
    state.stateid(token, sequence).encode(&mut out);
    Ok(out)
}

fn replace_ranges(previous: &[LockRange], added: &LockRange) -> Vec<LockRange> {
    let mut ranges = subtract_range(previous, added);
    let mut added = added.clone();
    added.kind = if state::write_lock(added.kind) { 2 } else { 1 };
    ranges.push(added);
    ranges.sort_by_key(|r| r.offset);
    ranges.dedup_by(|next, prev| {
        if prev.end == next.offset && prev.kind == next.kind {
            prev.end = next.end;
            true
        } else {
            false
        }
    });
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replace_ranges_matches_expected_sequences() {
        const M: u64 = u64::MAX;
        let (a, b) = (M - 9, M - 5);
        let r = |(offset, end, kind)| LockRange { offset, end, kind };
        let u = |x: LockRange| (x.offset, x.end, x.kind);
        let rows: [(&[(u64, u64, u32)], (u64, u64, u32), &[(u64, u64, u32)]); 8] = [
            (&[(0, 2, 1)], (4, 6, 3), &[(0, 2, 1), (4, 6, 1)]),
            (&[(0, 9, 2)], (2, 5, 4), &[(0, 9, 2)]),
            (&[(0, 9, 2)], (2, 5, 3), &[(0, 2, 2), (2, 5, 1), (5, 9, 2)]),
            (&[(0, 2, 1)], (2, 4, 3), &[(0, 4, 1)]),
            (&[(0, 2, 1)], (2, 4, 2), &[(0, 2, 1), (2, 4, 2)]),
            (&[(0, 2, 2), (4, 6, 2), (8, 9, 2)], (2, 8, 4), &[(0, 9, 2)]),
            (&[(0, 2, 1), (M - 2, M, 1)], (2, M - 2, 3), &[(0, M, 1)]),
            (&[(a, M, 2)], (b, M, 1), &[(a, b, 2), (b, M, 1)]),
        ];
        for (prev, add, want) in rows {
            let p: Vec<_> = prev.iter().copied().map(r).collect();
            let got: Vec<_> = replace_ranges(&p, &r(add)).into_iter().map(u).collect();
            assert_eq!(got, want);
        }
    }
}
