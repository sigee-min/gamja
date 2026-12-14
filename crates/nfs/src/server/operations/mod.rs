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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        filesystem::routing::{EXPORT_ROOT, InodeAddress},
        remote::{RemoteExport, RemoteMountRouter},
    };
    use contracts::{
        containers::{Container, Create, Directory, Kind as ContainerKind},
        files::{
            DirPage, FileAttributes, FileKind, FileSetAttributes, FilesHandlePort,
            FilesNamespaceReadPort, FilesNamespaceWritePort, FilesPort, FilesPropertyPort,
            FilesReadIoPort, FilesResult, FilesTreePort, FilesWriteIoPort,
        },
        routing::ShardId,
        test_support::MemFiles,
    };
    use model::DatasetId;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    struct CountingFilesPort {
        inner: MemFiles,
        dir_inode: u64,
        populate_attrs: AtomicBool,
        readdir_calls: AtomicUsize,
        readdir_plus_calls: AtomicUsize,
        getattr_calls: AtomicUsize,
        child_getattr_calls: AtomicUsize,
    }

    impl CountingFilesPort {
        fn new(dataset: u64, export_byte: u8, dir_inode: u64) -> Self {
            Self {
                inner: MemFiles::new(dataset).with_export_id([export_byte; 16]),
                dir_inode,
                populate_attrs: AtomicBool::new(true),
                readdir_calls: AtomicUsize::new(0),
                readdir_plus_calls: AtomicUsize::new(0),
                getattr_calls: AtomicUsize::new(0),
                child_getattr_calls: AtomicUsize::new(0),
            }
        }

        fn reset_counts(&self) {
            self.readdir_calls.store(0, Ordering::Relaxed);
            self.readdir_plus_calls.store(0, Ordering::Relaxed);
            self.getattr_calls.store(0, Ordering::Relaxed);
            self.child_getattr_calls.store(0, Ordering::Relaxed);
        }
    }

    impl FilesNamespaceReadPort for CountingFilesPort {
        contracts::delegate_files_namespace_read_port!(
            self => self.inner; export_info, lookup, parent, readdir_names, readlink);
        fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
            self.getattr_calls.fetch_add(1, Ordering::Relaxed);
            if inode != self.dir_inode {
                self.child_getattr_calls.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.getattr(inode)
        }

        fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
            self.readdir_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.readdir(directory, after_cookie, limit)
        }

        fn readdir_plus(
            &self,
            directory: u64,
            after_cookie: u64,
            limit: usize,
        ) -> FilesResult<DirPage> {
            self.readdir_plus_calls.fetch_add(1, Ordering::Relaxed);
            if self.populate_attrs.load(Ordering::Relaxed) {
                self.inner.readdir_plus(directory, after_cookie, limit)
            } else {
                self.inner.readdir(directory, after_cookie, limit)
            }
        }
    }

    impl FilesNamespaceWritePort for CountingFilesPort {
        contracts::delegate_files_namespace_write_port!(
            self => self.inner; all);
    }

    impl FilesHandlePort for CountingFilesPort {
        contracts::delegate_files_handle_port!(
            self => self.inner; all);
    }

    impl FilesReadIoPort for CountingFilesPort {
        contracts::delegate_files_read_io_port!(self => self.inner; all);
    }

    impl FilesWriteIoPort for CountingFilesPort {
        contracts::delegate_files_write_io_port!(self => self.inner; all);
    }

    impl FilesPropertyPort for CountingFilesPort {
        contracts::delegate_files_property_port!(self => self.inner; all);
    }

    impl FilesTreePort for CountingFilesPort {
        contracts::delegate_files_tree_port!(self => self.inner; all);
    }

    struct SingleShareDir(Container);

    impl Directory for SingleShareDir {
        fn containers(&self, kind: ContainerKind) -> model::Result<Vec<Container>> {
            Ok(if kind == self.0.kind {
                vec![self.0.clone()]
            } else {
                Vec::new()
            })
        }
        fn create(&self, _: Create) -> model::Result<Container> {
            Err(model::Error::Unauthorized)
        }
        fn delete(&self, _: ContainerKind, _: &str, _: u64) -> model::Result<()> {
            Err(model::Error::Unauthorized)
        }
        fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    fn decode_readdir_entries(reply: &[u8]) -> (Vec<(u64, String, u64)>, bool) {
        let mut d = Decoder::new(reply);
        let _verf = d.array::<8>().unwrap();
        let mut entries = Vec::new();
        while d.bool().unwrap() {
            let cookie = d.u64().unwrap();
            let name = d.string(255).unwrap();
            let bitmap = d.bitmap().unwrap();
            assert_eq!(bitmap, (1 << 4) | (1 << 20));
            let attr_bytes = d.opaque(4096).unwrap();
            let mut ad = Decoder::new(attr_bytes);
            let _size = ad.u64().unwrap();
            let fileid = ad.u64().unwrap();
            ad.finish().unwrap();
            entries.push((cookie, name, fileid));
        }
        let eof = d.bool().unwrap();
        d.finish().unwrap();
        (entries, eof)
    }

    fn encode_readdir_args(bitmap: u64) -> Vec<u8> {
        let mut req = Encoder::default();
        req.u64(0);
        req.fixed(&[0; 8]);
        req.u32(65_536);
        req.u32(65_536);
        req.bitmap(bitmap);
        req.bytes
    }

    #[test]
    fn op_readdir_uses_single_readdir_plus_rpc_and_falls_back_when_attrs_none() {
        let port = Arc::new(CountingFilesPort::new(10, 0x55, 1));
        for i in 0..50usize {
            let ino = port
                .create(
                    1,
                    &format!("entry-{i:02}.dat"),
                    FileKind::File,
                    &FileSetAttributes::default(),
                    None,
                )
                .unwrap();
            let payload = vec![b'x'; i * 17];
            if !payload.is_empty() {
                port.write(ino, 0, &payload).unwrap();
            }
        }
        let export = RemoteExport::new(port.clone()).unwrap();
        let store = Arc::new(crate::server::pair::tests::support::MemoryTableStore::default());
        let mut state = State::load_tables(
            store.client(),
            export.export_id(),
            64,
            64,
            Duration::from_secs(90),
        )
        .unwrap();
        let mut config = Config::with_tables(store.client());
        config.max_io_bytes = 65_536;
        let principal = Principal {
            uid: 0,
            gid: 0,
            groups: vec![],
        };
        let requested = (1u64 << 4) | (1u64 << 20); // size + fileid
        let args = encode_readdir_args(requested);

        // Fast path: 50 entries -> 1 readdir_plus RPC, 0 child getattr RPCs, 1 parent getattr.
        port.reset_counts();
        let out = execute(
            26,
            &mut Decoder::new(&args),
            &mut Some((1, 1)),
            &mut None,
            &mut Context {
                principal: &principal,
                state: StateAccess::ReadWrite(&mut state),
                fs: &export,
                config: &config,
                trace: None,
            },
        )
        .map_err(|e| e.status)
        .unwrap();
        let (entries, eof) = decode_readdir_entries(&out.bytes);
        assert!(eof && entries.len() == 50);
        assert_eq!(port.readdir_plus_calls.load(Ordering::Relaxed), 1);
        assert_eq!(port.readdir_calls.load(Ordering::Relaxed), 0);
        assert_eq!(port.child_getattr_calls.load(Ordering::Relaxed), 0);
        assert_eq!(port.getattr_calls.load(Ordering::Relaxed), 1);

        // Fallback path: when entry.attrs is None, op_readdir cleanly falls back to getattr.
        port.populate_attrs.store(false, Ordering::Relaxed);
        port.reset_counts();
        let out_fallback = execute(
            26,
            &mut Decoder::new(&args),
            &mut Some((1, 1)),
            &mut None,
            &mut Context {
                principal: &principal,
                state: StateAccess::ReadWrite(&mut state),
                fs: &export,
                config: &config,
                trace: None,
            },
        )
        .map_err(|e| e.status)
        .unwrap();
        let (fallback_entries, fallback_eof) = decode_readdir_entries(&out_fallback.bytes);
        assert!(fallback_eof && fallback_entries == entries);
        assert_eq!(port.readdir_plus_calls.load(Ordering::Relaxed), 1);
        assert_eq!(port.child_getattr_calls.load(Ordering::Relaxed), 50);
        assert_eq!(port.getattr_calls.load(Ordering::Relaxed), 51);

        // Routed multi-share export qualifies entry.attrs.inode with shard ID and still avoids N+1 getattr.
        port.populate_attrs.store(true, Ordering::Relaxed);
        let share_dir = Arc::new(SingleShareDir(Container {
            kind: ContainerKind::Share,
            name: "share-a".into(),
            id: "share-a".into(),
            dataset: 10,
            revision: 1,
            slot: 1,
            read_only: false,
            creation_token: None,
        }));
        let port_for_router = port.clone();
        let routed = RemoteMountRouter::into_routed(
            [0x77; 16],
            share_dir,
            None,
            Arc::new(move |_| Ok(port_for_router.clone() as Arc<dyn FilesPort>)),
        )
        .unwrap();
        let share_root = routed.lookup(EXPORT_ROOT, "share-a").unwrap();
        let share_attrs = routed.getattr(share_root).unwrap();
        let mut routed_state = State::load_tables(
            Arc::new(crate::server::pair::tests::support::MemoryTableStore::default()).client(),
            routed.export_id(),
            64,
            64,
            Duration::from_secs(90),
        )
        .unwrap();
        port.reset_counts();
        let out_routed = execute(
            26,
            &mut Decoder::new(&args),
            &mut Some((share_root, share_attrs.generation)),
            &mut None,
            &mut Context {
                principal: &principal,
                state: StateAccess::ReadWrite(&mut routed_state),
                fs: &routed,
                config: &config,
                trace: None,
            },
        )
        .map_err(|e| e.status)
        .unwrap();
        let (routed_entries, routed_eof) = decode_readdir_entries(&out_routed.bytes);
        assert!(routed_eof && routed_entries.len() == 50);
        assert_eq!(port.readdir_plus_calls.load(Ordering::Relaxed), 1);
        assert_eq!(port.child_getattr_calls.load(Ordering::Relaxed), 0);
        for ((_, _, local_id), (_, _, qualified_id)) in entries.iter().zip(routed_entries.iter()) {
            assert_eq!(
                *qualified_id,
                InodeAddress::encode(ShardId(1), *local_id).unwrap()
            );
        }
    }
}
