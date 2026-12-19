use super::{Decoded, HandoffToken, wall};
use crate::{
    replay_log::{MAX_REPLAY_ENTRIES, ReplayLog},
    server::Config,
    state::{
        Cached, Client, Control, Lock, LockRange, Open, Owner, OwnerKey, ServingLifecycle, State,
        persistence::{MAX_STATE_BYTES, Persistence},
    },
    wire::*,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};

fn count(input: &mut Decoder<'_>, max: usize, minimum: usize) -> Result<usize> {
    let n = input.u32()? as usize;
    if n > max
        || n.checked_mul(minimum)
            .is_none_or(|size| size > input.remaining())
    {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(n)
}

fn identities(input: &mut Decoder<'_>) -> Result<BTreeSet<[u8; 32]>> {
    let n = count(input, 2048, 32)?;
    let mut set = BTreeSet::new();
    for _ in 0..n {
        if !set.insert(input.array()?) {
            return Err(NfsError(SERVERFAULT));
        }
    }
    Ok(set)
}

fn touched(now: Instant, age: u64, elapsed: u64, lease: Duration) -> Result<Instant> {
    let age = age
        .saturating_add(elapsed)
        .min((lease.as_millis() as u64).saturating_add(1000));
    now.checked_sub(Duration::from_millis(age))
        .ok_or(NfsError(SERVERFAULT))
}

struct DecodedHeader {
    elapsed: u64,
    control_bytes: Vec<u8>,
    control: Control,
    verifier: [u8; 8],
    next_client: u32,
    next_token: u64,
    recovery: BTreeSet<[u8; 32]>,
    confirmed: BTreeSet<[u8; 32]>,
    now: Instant,
    grace_until: Instant,
}

pub(super) fn decode(
    persistence: Persistence,
    export: [u8; 16],
    config: &Config,
    token: &HandoffToken,
    bytes: &[u8],
) -> Result<Decoded> {
    crate::state::validate_limits(config.max_clients, config.max_states, config.lease)?;
    let (mut input, header) = decode_header(export, config, token, bytes)?;
    let clients = decode_clients(&mut input, config, &header)?;
    let (owners, owner_keys) = decode_owners(&mut input, config, &clients, &header)?;
    let opens = decode_opens(&mut input, config, &clients, &owner_keys)?;
    let locks = decode_locks(&mut input, config, &clients, &owner_keys, &opens)?;
    let replays = decode_replays(&mut input, config)?;
    input.finish()?;
    let mut state = State {
        secret: header.control.secret,
        epoch: header.control.epoch,
        verifier: header.verifier,
        clients,
        owners,
        opens,
        locks,
        max_clients: config.max_clients,
        max_states: config.max_states,
        lease: config.lease,
        recovery: header.recovery,
        recovery_incarnations: HashMap::new(),
        confirmed: header.confirmed,
        grace_until: header.grace_until,
        next_expiry: None,
        lease_index: BTreeSet::new(),
        client_deadlines: HashMap::new(),
        io_clients: HashMap::new(),
        next_client: header.next_client,
        next_token: header.next_token,
        persistence,
        export,
        owner_instance: header.control.owner,
        handoff_sequence: header.control.sequence,
        lifecycle: ServingLifecycle::Frozen {
            id: token.id,
            digest: token.digest,
        },
    };
    validate_decoded_state(&state, &header.control)?;
    expire_stale_clients(&mut state);
    Ok(Decoded {
        state,
        replays,
        control: header.control_bytes,
    })
}

fn decode_header<'a>(
    export: [u8; 16],
    config: &Config,
    token: &HandoffToken,
    bytes: &'a [u8],
) -> Result<(Decoder<'a>, DecodedHeader)> {
    if bytes.len() < 32
        || bytes.len() > MAX_STATE_BYTES
        || token.export != export
        || blake3::hash(bytes).as_bytes() != &token.digest
        || blake3::hash(&bytes[..bytes.len() - 32]).as_bytes() != &bytes[bytes.len() - 32..]
    {
        return Err(NfsError(SERVERFAULT));
    }
    let mut input = Decoder::new(&bytes[..bytes.len() - 32]);
    if input.fixed(8)? != model::binary::Magic::NfsHandoff.as_bytes()
        || input.fixed(16)? != export
        || input.fixed(16)? != token.id
    {
        return Err(NfsError(SERVERFAULT));
    }
    let created = input.u64()?;
    let elapsed = wall()?.checked_sub(created).ok_or(NfsError(SERVERFAULT))?;
    if input.fixed(32)? != config.policy_digest() {
        return Err(NfsError(INVAL));
    }
    let control_bytes = input.opaque(128 + 2048 * 32 + 256)?.to_vec();
    let control = Control::decode(&control_bytes, export)?;
    if control.frozen != Some(token.id) || control.epoch == 0 || control.owner == [0; 16] {
        return Err(NfsError(STALE_CLIENTID));
    }
    let verifier: [u8; 8] = input.array()?;
    let mut expected = [0; 8];
    expected[..4].copy_from_slice(&control.epoch.to_be_bytes());
    expected[4..].copy_from_slice(&blake3::hash(&control.secret).as_bytes()[..4]);
    if verifier != expected || input.u64()? != config.lease.as_millis() as u64 {
        return Err(NfsError(SERVERFAULT));
    }
    let grace = input.u64()?.saturating_sub(elapsed);
    if grace > config.lease.as_millis() as u64 {
        return Err(NfsError(SERVERFAULT));
    }
    let next_client = input.u32()?;
    let next_token = input.u64()?;
    if next_client == 0 || next_token == 0 {
        return Err(NfsError(SERVERFAULT));
    }
    let recovery = identities(&mut input)?;
    let confirmed = identities(&mut input)?;
    let now = Instant::now();
    let grace_until = now
        .checked_add(Duration::from_millis(grace))
        .ok_or(NfsError(SERVERFAULT))?;
    Ok((
        input,
        DecodedHeader {
            elapsed,
            control_bytes,
            control,
            verifier,
            next_client,
            next_token,
            recovery,
            confirmed,
            now,
            grace_until,
        },
    ))
}

fn decode_clients(
    input: &mut Decoder<'_>,
    config: &Config,
    header: &DecodedHeader,
) -> Result<BTreeMap<u64, Client>> {
    let n = count(input, config.max_clients, 96)?;
    let mut clients = BTreeMap::new();
    for _ in 0..n {
        let id = input.u64()?;
        let identity = input.array()?;
        let owner_identity = input.array()?;
        let confirm = input.array()?;
        let uid = input.u32()?;
        let is_confirmed = input.bool()?;
        let time = touched(header.now, input.u64()?, header.elapsed, config.lease)?;
        if (id >> 32) as u32 != header.control.epoch
            || id as u32 >= header.next_client
            || id as u32 == 0
            || clients
                .insert(
                    id,
                    Client {
                        identity,
                        owner_identity,
                        confirm,
                        uid,
                        confirmed: is_confirmed,
                        touched: time,
                    },
                )
                .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    Ok(clients)
}

fn decode_owners(
    input: &mut Decoder<'_>,
    config: &Config,
    clients: &BTreeMap<u64, Client>,
    header: &DecodedHeader,
) -> Result<(BTreeMap<OwnerKey, Owner>, Vec<OwnerKey>)> {
    let n = count(input, config.max_states, 32)?;
    let mut owners = BTreeMap::new();
    let mut owner_keys = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = input.u32()?;
        let client = input.u64()?;
        let uid = input.u32()?;
        let name = input.opaque(1024)?.to_vec();
        if kind > 1 || !clients.contains_key(&client) || (kind == 0 && name.is_empty()) {
            return Err(NfsError(SERVERFAULT));
        }
        let key = OwnerKey {
            kind: kind as u8,
            client,
            uid,
            name,
        };
        let is_confirmed = input.bool()?;
        let time = touched(header.now, input.u64()?, header.elapsed, config.lease)?;
        let cached = decode_cached(input)?;
        if owners
            .insert(
                key.clone(),
                Owner {
                    confirmed: is_confirmed,
                    cached,
                    touched: time,
                },
            )
            .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
        owner_keys.push(key);
    }
    Ok((owners, owner_keys))
}

fn decode_cached(input: &mut Decoder<'_>) -> Result<Option<Cached>> {
    if !input.bool()? {
        return Ok(None);
    }
    let sequence = input.u32()?;
    let digest = input.array()?;
    let status = input.u32()?;
    let payload = input.opaque(4096)?.to_vec();
    let current = if input.bool()? {
        let inode = input.u64()?;
        let generation = input.u64()?;
        if inode == 0 || generation == 0 {
            return Err(NfsError(SERVERFAULT));
        }
        Some((inode, generation))
    } else {
        None
    };
    let token = if input.bool()? {
        let token = input.u64()?;
        if token == 0 {
            return Err(NfsError(SERVERFAULT));
        }
        Some(token)
    } else {
        None
    };
    Ok(Some(Cached {
        sequence,
        digest,
        status,
        payload,
        current,
        token,
    }))
}

fn owner_by_index(
    owner_keys: &[OwnerKey],
    clients: &BTreeMap<u64, Client>,
    index: u32,
    kind: u8,
) -> Result<OwnerKey> {
    let key = owner_keys
        .get(index as usize)
        .ok_or(NfsError(SERVERFAULT))?;
    if key.kind != kind || !clients[&key.client].confirmed {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(key.clone())
}

fn decode_opens(
    input: &mut Decoder<'_>,
    config: &Config,
    clients: &BTreeMap<u64, Client>,
    owner_keys: &[OwnerKey],
) -> Result<BTreeMap<u64, Open>> {
    let n = count(input, config.max_states, 44)?;
    let mut opens = BTreeMap::new();
    for _ in 0..n {
        let token = input.u64()?;
        let inode = input.u64()?;
        let generation = input.u64()?;
        let owner = owner_by_index(owner_keys, clients, input.u32()?, 0)?;
        let access = input.u32()?;
        let deny = input.u32()?;
        let sequence = input.u32()?;
        let is_confirmed = input.bool()?;
        if token == 0
            || inode == 0
            || generation == 0
            || access == 0
            || access & !3 != 0
            || deny & !3 != 0
            || opens
                .insert(
                    token,
                    Open {
                        inode,
                        generation,
                        owner,
                        access,
                        deny,
                        sequence,
                        confirmed: is_confirmed,
                    },
                )
                .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    Ok(opens)
}

fn decode_locks(
    input: &mut Decoder<'_>,
    config: &Config,
    clients: &BTreeMap<u64, Client>,
    owner_keys: &[OwnerKey],
    opens: &BTreeMap<u64, Open>,
) -> Result<BTreeMap<u64, Lock>> {
    let n = count(input, config.max_states, 36)?;
    let mut locks = BTreeMap::new();
    let mut ranges_total = 0;
    for _ in 0..n {
        let token = input.u64()?;
        let inode = input.u64()?;
        let owner = owner_by_index(owner_keys, clients, input.u32()?, 1)?;
        let open_token = input.u64()?;
        let sequence = input.u32()?;
        let Some(open) = opens.get(&open_token) else {
            return Err(NfsError(SERVERFAULT));
        };
        if token == 0
            || opens.contains_key(&token)
            || open.inode != inode
            || open.owner.client != owner.client
            || open.owner.uid != owner.uid
        {
            return Err(NfsError(SERVERFAULT));
        }
        let n = count(input, config.max_states - ranges_total, 20)?;
        ranges_total += n;
        let mut ranges = Vec::with_capacity(n);
        let mut previous = 0;
        for _ in 0..n {
            let offset = input.u64()?;
            let end = input.u64()?;
            let kind = input.u32()?;
            if offset >= end || !(1..=4).contains(&kind) || offset < previous {
                return Err(NfsError(SERVERFAULT));
            }
            previous = end;
            ranges.push(LockRange { offset, end, kind });
        }
        if locks
            .insert(
                token,
                Lock {
                    inode,
                    owner,
                    open_token,
                    sequence,
                    ranges,
                },
            )
            .is_some()
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    Ok(locks)
}

fn decode_replays(input: &mut Decoder<'_>, config: &Config) -> Result<ReplayLog> {
    let n = count(input, MAX_REPLAY_ENTRIES, 44)?;
    let mut replays = ReplayLog::new(config.max_replay_bytes);
    for _ in 0..n {
        let peer = match input.u32()? {
            4 => IpAddr::V4(Ipv4Addr::from(input.array::<4>()?)),
            6 => IpAddr::V6(Ipv6Addr::from(input.array::<16>()?)),
            _ => return Err(NfsError(SERVERFAULT)),
        };
        let digest = input.array()?;
        let response = input.opaque(config.max_reply_bytes + 24)?;
        if response.len() < 20 || !config.allows_peer(peer) {
            return Err(NfsError(SERVERFAULT));
        }
        if !replays.restore(peer, digest, response) {
            return Err(NfsError(RESOURCE));
        }
    }
    Ok(replays)
}

fn validate_decoded_state(state: &State, control: &Control) -> Result<()> {
    if state.control().identities != control.identities {
        return Err(NfsError(SERVERFAULT));
    }
    let mut client_identities = BTreeSet::new();
    for (id, client) in &state.clients {
        let expected = blake3::keyed_hash(&state.secret, &id.to_be_bytes());
        if client.confirm != expected.as_bytes()[..8]
            || !client_identities.insert(client.identity)
            || (client.confirmed && !state.confirmed.contains(&client.identity))
        {
            return Err(NfsError(SERVERFAULT));
        }
    }
    let mut open_keys = BTreeSet::new();
    let all_opens: Vec<_> = state.opens.values().collect();
    for (i, open) in all_opens.iter().enumerate() {
        if !open_keys.insert((open.inode, &open.owner))
            || (open.confirmed && !state.owners[&open.owner].confirmed)
        {
            return Err(NfsError(SERVERFAULT));
        }
        for other in &all_opens[..i] {
            if other.inode == open.inode
                && (other.generation != open.generation
                    || (other.owner != open.owner
                        && ((other.access & open.deny) != 0 || (open.access & other.deny) != 0)))
            {
                return Err(NfsError(SERVERFAULT));
            }
        }
    }
    let mut lock_keys = BTreeSet::new();
    for lock in state.locks.values() {
        if !lock_keys.insert((lock.inode, &lock.owner)) || !state.opens[&lock.open_token].confirmed
        {
            return Err(NfsError(SERVERFAULT));
        }
        for range in &lock.ranges {
            if state
                .lock_conflict(lock.inode, &lock.owner, range)
                .is_some()
                || lock.ranges.iter().any(|other| {
                    other.offset < range.end
                        && range.offset < other.end
                        && (other.offset != range.offset || other.end != range.end)
                })
            {
                return Err(NfsError(SERVERFAULT));
            }
        }
    }
    Ok(())
}

fn expire_stale_clients(state: &mut State) {
    let expired: BTreeSet<_> = state
        .clients
        .iter()
        .filter(|(_, client)| client.touched.elapsed() >= state.lease)
        .map(|(id, _)| *id)
        .collect();
    state
        .opens
        .retain(|_, open| !expired.contains(&open.owner.client));
    state
        .locks
        .retain(|_, lock| !expired.contains(&lock.owner.client));
    state.owners.retain(|key, _| !expired.contains(&key.client));
    for id in expired {
        if let Some(client) = state.clients.remove(&id) {
            state.confirmed.remove(&client.identity);
            state.recovery.remove(&client.identity);
        }
    }
    if !state.grace() {
        state.recovery.clear();
    }
}
