use super::{Config, Failure, Handle, OpResult};
use crate::{
    filesystem::FileSystem,
    rpc::Principal,
    state::{Cached, OwnerKey, State},
    wire::*,
};
use contracts::files::{FileAttributes, FileKind, FileSetAttributes};

pub(in crate::server) fn sticky(
    parent: &FileAttributes,
    inode: u64,
    fs: &dyn FileSystem,
    principal: &Principal,
) -> Result<()> {
    if parent.mode & 0o1000 != 0
        && principal.uid != 0
        && principal.uid != parent.uid
        && principal.uid != fs.getattr(inode)?.uid
    {
        return Err(NfsError(PERM));
    }
    Ok(())
}

pub(in crate::server) fn attrs(
    current: Option<Handle>,
    fs: &dyn FileSystem,
) -> Result<FileAttributes> {
    let handle = current.ok_or(NfsError(NOFILEHANDLE))?;
    handle_attributes(handle, fs.getattr(handle.0))
}

pub(in crate::server) fn handle_attributes(
    (inode, generation): Handle,
    input: Result<FileAttributes>,
) -> Result<FileAttributes> {
    let attrs = input.map_err(|error| {
        if error.0 == NOENT {
            NfsError(STALE)
        } else {
            error
        }
    })?;
    if attrs.inode != inode || attrs.generation != generation {
        return Err(NfsError(STALE));
    }
    Ok(attrs)
}

pub(in crate::server) fn directory(
    current: Option<Handle>,
    fs: &dyn FileSystem,
    p: &Principal,
    bits: u32,
) -> Result<FileAttributes> {
    let attrs = attrs(current, fs)?;
    if attrs.kind != FileKind::Directory {
        return Err(NfsError(NOTDIR));
    }
    access(&attrs, p, bits)?;
    Ok(attrs)
}

pub(in crate::server) fn regular(attrs: &FileAttributes) -> Result<()> {
    if attrs.kind == FileKind::Directory {
        Err(NfsError(ISDIR))
    } else if attrs.kind != FileKind::File {
        Err(NfsError(INVAL))
    } else {
        Ok(())
    }
}

pub(in crate::server) fn access(attrs: &FileAttributes, p: &Principal, bits: u32) -> Result<()> {
    if p.uid == 0 {
        return Ok(());
    }
    let shift = if p.uid == attrs.uid {
        6
    } else if p.gid == attrs.gid || p.groups.contains(&attrs.gid) {
        3
    } else {
        0
    };
    if ((attrs.mode >> shift) & bits) == bits {
        Ok(())
    } else {
        Err(NfsError(ACCESS))
    }
}

pub(in crate::server) fn writable(config: &Config) -> Result<()> {
    if config.read_only {
        Err(NfsError(ROFS))
    } else {
        Ok(())
    }
}

pub(in crate::server) fn create_attrs(
    parent: &FileAttributes,
    set: &mut FileSetAttributes,
    p: &Principal,
    kind: FileKind,
) -> Result<()> {
    if p.uid != 0 && set.uid.is_some_and(|uid| uid != p.uid) {
        return Err(NfsError(PERM));
    }
    if p.uid != 0
        && set
            .gid
            .is_some_and(|gid| gid != p.gid && !p.groups.contains(&gid))
    {
        return Err(NfsError(PERM));
    }
    set.uid = Some(set.uid.unwrap_or(p.uid));
    set.gid = Some(if parent.mode & 0o2000 != 0 {
        parent.gid
    } else {
        set.gid.unwrap_or(p.gid)
    });
    let mode = set.mode.unwrap_or(if kind == FileKind::Directory {
        0o700
    } else {
        0o600
    });
    set.mode = Some(
        if kind == FileKind::Directory && parent.mode & 0o2000 != 0 {
            mode | 0o2000
        } else {
            mode
        },
    );
    Ok(())
}

pub(in crate::server) fn setattr_allowed(
    attrs: &FileAttributes,
    set: &FileSetAttributes,
    p: &Principal,
) -> Result<()> {
    if set.size.is_some() {
        access(attrs, p, 2)?;
    }
    if (set.mode.is_some()
        || set.atime.is_some()
        || set.mtime.is_some()
        || set.atime_now
        || set.mtime_now)
        && p.uid != 0
        && p.uid != attrs.uid
    {
        return Err(NfsError(PERM));
    }
    if p.uid != 0
        && (set.uid.is_some_and(|uid| uid != attrs.uid)
            || set.gid.is_some_and(|gid| {
                p.uid != attrs.uid || (gid != p.gid && !p.groups.contains(&gid))
            }))
    {
        return Err(NfsError(PERM));
    }
    Ok(())
}

pub(in crate::server) fn change(out: &mut Encoder, before: u64, after: u64) {
    out.bool(false);
    out.u64(before);
    out.u64(after);
}

#[derive(Clone, Copy)]
pub(in crate::server) struct HandleAuthority<'a> {
    pub secret: &'a [u8; 32],
    pub lease_secs: u32,
}

impl<'a> From<&'a State> for HandleAuthority<'a> {
    fn from(state: &'a State) -> Self {
        Self {
            secret: &state.secret,
            lease_secs: state.lease.as_secs().max(1) as u32,
        }
    }
}

pub(in crate::server) fn sign_handle(
    current: Handle,
    secret: &[u8; 32],
    export: [u8; 16],
) -> [u8; 32] {
    let mut input = [0u8; 32];
    input[..16].copy_from_slice(&export);
    input[16..24].copy_from_slice(&current.0.to_be_bytes());
    input[24..32].copy_from_slice(&current.1.to_be_bytes());
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&input[16..32]);
    out[16..32].copy_from_slice(&blake3::keyed_hash(secret, &input).as_bytes()[..16]);
    out
}

pub(in crate::server) fn verify_handle(
    bytes: &[u8],
    secret: &[u8; 32],
    export: [u8; 16],
) -> Result<Handle> {
    if bytes.len() != 32 {
        return Err(NfsError(BADHANDLE));
    }
    let mut d = Decoder::new(bytes);
    let inode = d.u64()?;
    let generation = d.u64()?;
    let expected = sign_handle((inode, generation), secret, export);
    let mismatch = expected
        .iter()
        .zip(bytes)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if mismatch != 0 {
        return Err(NfsError(BADHANDLE));
    }
    Ok((inode, generation))
}

pub(in crate::server) fn decode_handle(
    bytes: &[u8],
    state: &State,
    export: [u8; 16],
) -> Result<Handle> {
    verify_handle(bytes, &state.secret, export)
}

pub(in crate::server) fn check_read(
    attrs: &FileAttributes,
    state: &mut State,
    id: StateId,
    principal: &Principal,
) -> Result<()> {
    regular(attrs)?;
    check_io(state, attrs, id, principal, false)?;
    access(attrs, principal, 4)
}

pub(in crate::server) fn check_io(
    state: &mut State,
    attrs: &FileAttributes,
    id: StateId,
    p: &Principal,
    write: bool,
) -> Result<()> {
    if id.anonymous() || (!write && id.sequence == u32::MAX && id.other == [255; 12]) {
        if state.grace() {
            return Err(NfsError(GRACE));
        }
        if state
            .opens
            .values()
            .any(|open| open.inode == attrs.inode && open.deny & (if write { 2 } else { 1 }) != 0)
        {
            return Err(NfsError(SHARE_DENIED));
        }
        if state
            .locks
            .values()
            .any(|lock| lock.inode == attrs.inode && !lock.ranges.is_empty())
        {
            return Err(NfsError(LOCKED));
        }
        return Ok(());
    }
    let token = state.state_token(id)?;
    let open_token = if let Some(lock) = state.locks.get(&token) {
        State::check_owner(&lock.owner, p.uid)?;
        State::check_state_sequence(id, lock.sequence)?;
        lock.open_token
    } else {
        token
    };
    let open = state.opens.get(&open_token).ok_or(NfsError(BAD_STATEID))?;
    if token == open_token {
        State::check_state_sequence(id, open.sequence)?;
    }
    if open.inode != attrs.inode || open.generation != attrs.generation || !open.confirmed {
        return Err(NfsError(BAD_STATEID));
    }
    if open.access & (if write { 2 } else { 1 }) == 0 {
        return Err(NfsError(OPENMODE));
    }
    let client = open.owner.client;
    State::check_owner(&open.owner, p.uid)?;
    state.client(client)?;
    Ok(())
}

pub(in crate::server) fn authorize_write(
    state: &mut State,
    attrs: &FileAttributes,
    id: StateId,
    principal: &Principal,
) -> Result<()> {
    regular(attrs)?;
    check_io(state, attrs, id, principal, true)?;
    access(attrs, principal, 2)
}

pub(in crate::server) fn write_file_sync(
    fs: &dyn FileSystem,
    attrs: &FileAttributes,
    offset: u64,
    bytes: &[u8],
) -> Result<usize> {
    let written = fs.write_checked(attrs.inode, attrs.generation, attrs.change, offset, bytes)?;
    if written > bytes.len() || (written == 0 && !bytes.is_empty()) {
        return Err(NfsError(SERVERFAULT));
    }
    Ok(written)
}

pub(in crate::server) fn sequenced<F>(
    state: &mut State,
    key: OwnerKey,
    sequence: u32,
    digest: [u8; 32],
    current: &mut Option<Handle>,
    token: Option<u64>,
    apply: F,
) -> OpResult
where
    F: FnOnce(&mut State, &mut Option<Handle>) -> OpResult,
{
    if let Some(cached) = state.sequence(&key, sequence, digest)? {
        *current = cached.current;
        return if cached.status == OK {
            Ok(Encoder {
                bytes: cached.payload,
            })
        } else {
            Err(Failure {
                status: cached.status,
                body: cached.payload,
            })
        };
    }
    let result = apply(state, current);
    let (status, payload) = match &result {
        Ok(out) => (OK, out.bytes.clone()),
        Err(error) => (error.status, error.body.clone()),
    };
    state.cache(
        &key,
        Cached {
            sequence,
            digest,
            status,
            payload,
            current: *current,
            token,
        },
    );
    result
}

pub(in crate::server) fn request_digest(
    op: u32,
    bytes: &[u8],
    current: Option<Handle>,
) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(&op.to_be_bytes());
    if let Some((inode, generation)) = current {
        hash.update(&[1]);
        hash.update(&inode.to_be_bytes());
        hash.update(&generation.to_be_bytes());
    } else {
        hash.update(&[0]);
    }
    hash.update(bytes);
    *hash.finalize().as_bytes()
}
