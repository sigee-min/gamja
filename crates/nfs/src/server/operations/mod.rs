pub(super) mod getattr;
mod io;
mod locks;
mod namespace;
mod opens;
mod support;

use super::{Config, compound::AccessStrategy};
use crate::{filesystem::FileSystem, rpc::Principal, state::State, wire::*};
pub(super) use support::*;

pub(super) type Handle = (u64, u64);
pub(super) struct Failure {
    pub status: u32,
    pub body: Vec<u8>,
}
impl From<NfsError> for Failure {
    fn from(error: NfsError) -> Self {
        Self {
            status: error.0,
            body: Vec::new(),
        }
    }
}
impl From<u32> for Failure {
    fn from(status: u32) -> Self {
        NfsError(status).into()
    }
}
pub(super) type OpResult = std::result::Result<Encoder, Failure>;

pub(in crate::server) enum StateAccess<'a> {
    ReadWrite(&'a mut State),
    ReadOnlyFast {
        secret: &'a [u8; 32],
        lease_secs: u32,
    },
}

impl StateAccess<'_> {
    pub(super) fn strategy(&self) -> AccessStrategy {
        match self {
            Self::ReadWrite(_) => AccessStrategy::ReadWrite,
            Self::ReadOnlyFast { .. } => AccessStrategy::ReadOnlyFast,
        }
    }

    pub(super) fn authority(&self) -> HandleAuthority<'_> {
        match self {
            Self::ReadWrite(state) => HandleAuthority::from(&**state),
            Self::ReadOnlyFast { secret, lease_secs } => HandleAuthority {
                secret,
                lease_secs: *lease_secs,
            },
        }
    }

    pub(super) fn verifier(&self) -> Result<[u8; 8]> {
        match self {
            Self::ReadWrite(state) => Ok(state.verifier),
            Self::ReadOnlyFast { .. } => Err(NfsError(ROFS)),
        }
    }

    pub(super) fn state_mut(&mut self) -> Result<&mut State> {
        match self {
            Self::ReadWrite(state) => Ok(state),
            Self::ReadOnlyFast { .. } => Err(NfsError(ROFS)),
        }
    }
}

pub(super) struct Context<'a> {
    pub principal: &'a Principal,
    pub state: StateAccess<'a>,
    pub fs: &'a dyn FileSystem,
    pub config: &'a Config,
    pub trace: Option<&'a model::io::trace::Trace>,
}

pub(super) const fn is_read_only_metadata_op(op: u32) -> bool {
    matches!(op, 3 | 9 | 10 | 15 | 16 | 22 | 23 | 24 | 26 | 27 | 31 | 32)
}

pub(super) fn execute(
    op: u32,
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    saved: &mut Option<Handle>,
    context: &mut Context<'_>,
) -> OpResult {
    if context.state.strategy() == AccessStrategy::ReadOnlyFast && !is_read_only_metadata_op(op) {
        return Err(if matches!(op, 4..=39) {
            ROFS.into()
        } else {
            OP_ILLEGAL.into()
        });
    }
    match op {
        3 => op_access(input, *current, context),
        4 | 18 | 20 | 21 => opens::execute(
            op,
            input,
            current,
            context.principal,
            context.state.state_mut()?,
            context.fs,
            context.config,
        ),
        5 => io::op_commit(input, *current, context),
        6 => namespace::op_create(input, current, context),
        7 => {
            input.u64()?;
            Err(NOTSUPP.into())
        }
        8 => {
            StateId::decode(input)?;
            Err(BAD_STATEID.into())
        }
        9 => {
            let requested = input.bitmap()?;
            Ok(getattr::encode(
                requested,
                *current,
                context.fs,
                context.state.authority(),
                context.config,
                None,
            )?)
        }
        10 => op_getfh(*current, context),
        11 => namespace::op_link(input, *current, *saved, context),
        12 | 13 | 14 | 39 => locks::execute(
            op,
            input,
            current,
            context.principal,
            context.state.state_mut()?,
            context.fs,
        ),
        15 => namespace::op_lookup(input, current, context),
        16 => namespace::op_lookupp(current, context),
        17 | 37 => op_verify(op, input, *current, context),
        19 => {
            input.bool()?;
            Err(NOTSUPP.into())
        }
        22 => op_putfh(input, current, context),
        23 | 24 => {
            let root = context.fs.getattr(context.fs.root())?;
            *current = Some((root.inode, root.generation));
            Ok(Encoder::default())
        }
        25 => io::op_read(input, *current, context),
        26 => op_readdir(input, *current, context),
        27 => namespace::op_readlink(*current, context),
        28 => namespace::op_remove(input, *current, context),
        29 => namespace::op_rename(input, *current, *saved, context),
        30 => {
            context
                .state
                .state_mut()?
                .renew(input.u64()?, context.principal.uid)?;
            Ok(Encoder::default())
        }
        31 => {
            if saved.is_none() {
                return Err(10030u32.into());
            }
            attrs(*saved, context.fs)?;
            *current = *saved;
            Ok(Encoder::default())
        }
        32 => {
            attrs(*current, context.fs)?;
            *saved = *current;
            Ok(Encoder::default())
        }
        33 => op_secinfo(input, *current, context),
        34 => io::op_setattr(input, *current, context),
        35 => op_setclientid(input, context),
        36 => {
            let id = input.u64()?;
            let confirm = input.array::<8>()?;
            context
                .state
                .state_mut()?
                .confirm(id, confirm, context.principal.uid, context.fs)?;
            Ok(Encoder::default())
        }
        38 => io::op_write(input, *current, context),
        _ => Err(OP_ILLEGAL.into()),
    }
}

fn op_access(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let requested = input.u32()?;
    let attrs = attrs(current, context.fs)?;
    let supported = requested & 0x2f;
    let mut granted = 0;
    if access(&attrs, context.principal, 4).is_ok() {
        granted |= 1;
    }
    if access(&attrs, context.principal, 1).is_ok() {
        granted |= 2 | 32;
    }
    if !context.config.read_only && access(&attrs, context.principal, 2).is_ok() {
        granted |= 4 | 8;
    }
    let mut out = Encoder::default();
    out.u32(supported);
    out.u32(granted & supported);
    Ok(out)
}

fn op_getfh(current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let attrs = attrs(current, context.fs)?;
    let mut out = Encoder::default();
    out.opaque(&sign_handle(
        (attrs.inode, attrs.generation),
        context.state.authority().secret,
        context.fs.export_id(),
    ));
    Ok(out)
}

fn op_verify(
    op: u32,
    input: &mut Decoder<'_>,
    current: Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let requested = input.bitmap()?;
    let expected = input.opaque(8192)?;
    let encoded = getattr::encode(
        requested,
        current,
        context.fs,
        context.state.authority(),
        context.config,
        None,
    )?;
    let mut d = Decoder::new(&encoded.bytes);
    let actual_bitmap = d.bitmap()?;
    let actual = d.opaque(8192)?;
    if actual_bitmap != requested {
        return Err(ATTRNOTSUPP.into());
    }
    if op == 17 && actual == expected {
        return Err(SAME.into());
    }
    if op == 37 && actual != expected {
        return Err(NOT_SAME.into());
    }
    Ok(Encoder::default())
}

fn op_putfh(
    input: &mut Decoder<'_>,
    current: &mut Option<Handle>,
    context: &Context<'_>,
) -> OpResult {
    let bytes = input.opaque(128)?;
    let h = verify_handle(
        bytes,
        context.state.authority().secret,
        context.fs.export_id(),
    )?;
    attrs(Some(h), context.fs)?;
    *current = Some(h);
    Ok(Encoder::default())
}

fn op_readdir(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let cookie = input.u64()?;
    let verifier: [u8; 8] = input.array()?;
    let _dircount = input.u32()?;
    let maxcount = (input.u32()? as usize).min(context.config.max_io_bytes as usize);
    let requested = input.bitmap()?;
    let parent = directory(current, context.fs, context.principal, 5)?;
    let expected = parent.change.to_be_bytes();
    if cookie != 0 && verifier != expected {
        return Err(BAD_COOKIE.into());
    }
    if maxcount < 32 {
        return Err(TOOSMALL.into());
    }
    let page = context.fs.readdir_plus(parent.inode, cookie, 128)?;
    if page.entries.len() > 128 {
        return Err(SERVERFAULT.into());
    }
    let mut out = Encoder::default();
    out.fixed(&expected);
    let mut previous = cookie;
    let mut complete = page.eof;
    for entry in page.entries {
        if entry.cookie <= previous {
            return Err(SERVERFAULT.into());
        }
        component(&entry.name)?;
        previous = entry.cookie;
        let attrs = match entry.attrs {
            Some(attrs) if attrs.inode == entry.inode => attrs,
            Some(_) => return Err(SERVERFAULT.into()),
            None => context.fs.getattr(entry.inode)?,
        };
        let encoded = getattr::encode_known(
            requested,
            attrs,
            context.fs,
            context.state.authority(),
            context.config,
        )?;
        let mut item = Encoder::default();
        item.bool(true);
        item.u64(entry.cookie);
        item.string(&entry.name);
        item.fixed(&encoded.bytes);
        if out.bytes.len() + item.bytes.len() + 8 > maxcount {
            if out.bytes.len() == 8 {
                return Err(TOOSMALL.into());
            }
            complete = false;
            break;
        }
        out.fixed(&item.bytes);
    }
    out.bool(false);
    out.bool(complete);
    Ok(out)
}

fn op_secinfo(input: &mut Decoder<'_>, current: Option<Handle>, context: &Context<'_>) -> OpResult {
    let name = input.string(255)?;
    component(&name)?;
    let parent = directory(current, context.fs, context.principal, 1)?;
    context.fs.lookup(parent.inode, &name)?;
    let mut out = Encoder::default();
    out.u32(1);
    out.u32(1);
    Ok(out)
}

fn op_setclientid(input: &mut Decoder<'_>, context: &mut Context<'_>) -> OpResult {
    let verifier = input.array::<8>()?;
    let name = input.opaque(1024)?;
    input.u32()?;
    input.string(32)?;
    input.string(128)?;
    input.u32()?;
    let (id, confirm) =
        context
            .state
            .state_mut()?
            .set_client(name, verifier, context.principal.uid)?;
    let mut out = Encoder::default();
    out.u64(id);
    out.fixed(&confirm);
    Ok(out)
}

