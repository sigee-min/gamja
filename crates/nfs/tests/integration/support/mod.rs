//! Independent NFSWolf v4 client codecs exercise the TCP server, not its own request parser.
#![allow(clippy::disallowed_types, clippy::expect_used, clippy::unwrap_used)]
use contracts::{
    files::{DirPage, FileAttributes, FileKind, FileSetAttributes, FilesPort},
    table::{
        PlatformTableClient, PutItemReq, PutItemResp, TablePort, TransactWriteReq,
        TransactWriteResp,
    },
};
use contracts_test_support::MemTable;
use nfs::{
    Config, RunningServer, Server,
    filesystem::*,
    remote::RemoteExport,
    wire::{self, Encoder, Result},
};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, LockOwner4, LockType4, Locker4, OpenClaim4, OpenFlag4,
    OpenOwner4, ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpStream,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct MemoryTableStore {
    pub inner: MemTable,
    pub fail_after_apply: AtomicBool,
    pub last_put_bytes: AtomicUsize,
}

impl MemoryTableStore {
    pub fn client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }
}

impl contracts_test_support::TestTablePort for MemoryTableStore {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.inner)
    }
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        if let Some(contracts::table::AttributeValue::B(val)) = req.item.get("val") {
            self.last_put_bytes.store(val.len(), Ordering::Release);
        }
        let resp = self.inner.put_item(req)?;
        if self.fail_after_apply.swap(false, Ordering::SeqCst) {
            return Err(model::Error::OutcomeUnknown("lost reply".into()));
        }
        Ok(resp)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        let resp = self.inner.transact_write(req)?;
        if self.fail_after_apply.swap(false, Ordering::SeqCst) {
            return Err(model::Error::OutcomeUnknown("lost reply".into()));
        }
        Ok(resp)
    }
}
contracts_test_support::impl_table_port!(MemoryTableStore);

contracts_test_support::delegate_table_metadata!(MemoryTableStore, inner);

#[derive(Default)]
pub struct WriteGate {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}
impl WriteGate {
    pub fn wait(&self) {
        let mut s = self.state.lock().unwrap();
        s.0 = true;
        self.changed.notify_all();
        while !s.1 {
            s = self.changed.wait(s).unwrap();
        }
    }
    pub fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.changed.notify_all();
    }
    pub fn wait_entered(&self) -> bool {
        let dl = Instant::now() + Duration::from_secs(2);
        let mut s = self.state.lock().unwrap();
        while !s.0 {
            let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, res) = self.changed.wait_timeout(s, rem).unwrap();
            s = next;
            if res.timed_out() {
                break;
            }
        }
        s.0
    }
}

/// Thin fault-injection and observation wrapper over the real `pool::Files` engine via `RemoteExport`.
pub struct RealNfsFs {
    _dir: tempfile::TempDir,
    _pool: pool::Pool,
    inner: Arc<RemoteExport>,
    open_counts: Mutex<BTreeMap<u64, usize>>,
    pub read_gate: Mutex<Option<Arc<WriteGate>>>,
    write_checked_calls: AtomicUsize,
}

fn wait_gate(gate: &Mutex<Option<Arc<WriteGate>>>) {
    let g = gate.lock().unwrap().clone();
    if let Some(g) = g {
        g.wait();
    }
}

impl Default for RealNfsFs {
    fn default() -> Self {
        Self::new()
    }
}

impl RealNfsFs {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("create nfs test dir");
        let pool = pool::Pool::create_image(
            dir.path().join("nfs.img"),
            32 << 20,
            volume::Limits::default(),
        )
        .expect("create nfs pool image");
        let files = pool
            .filesystem(model::DatasetId(1), true)
            .expect("init real pool::Files");
        let port: Arc<dyn FilesPort> = files;
        port.setattr(
            1,
            &FileSetAttributes {
                uid: Some(1000),
                gid: Some(1000),
                mode: Some(0o755),
                ..Default::default()
            },
        )
        .expect("configure root attrs");
        let inner = Arc::new(RemoteExport::new(port).expect("wrap RemoteExport"));
        Self {
            _dir: dir,
            _pool: pool,
            inner,
            open_counts: Mutex::new(BTreeMap::new()),
            read_gate: Mutex::new(None),
            write_checked_calls: AtomicUsize::new(0),
        }
    }
    pub fn opens(&self, inode: u64) -> usize {
        self.open_counts
            .lock()
            .unwrap()
            .get(&inode)
            .copied()
            .unwrap_or(0)
    }
    pub fn write_checked_calls(&self) -> usize {
        self.write_checked_calls.load(Ordering::Relaxed)
    }
    pub fn read_bytes(&self, inode: u64) -> Vec<u8> {
        let size = self.inner.getattr(inode).unwrap().size as usize;
        let mut buf = vec![0u8; size];
        let mut pos = 0;
        while pos < buf.len() {
            let n = self.inner.read(inode, pos as u64, &mut buf[pos..]).unwrap();
            if n == 0 {
                break;
            }
            pos += n;
        }
        buf.truncate(pos);
        buf
    }
}
impl FileSystem for RealNfsFs {
    fn export_id(&self) -> [u8; 16] {
        self.inner.export_id()
    }
    fn root(&self) -> u64 {
        self.inner.root()
    }
    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        self.inner.getattr(inode)
    }
    fn lookup(&self, dir: u64, name: &str) -> Result<u64> {
        self.inner.lookup(dir, name)
    }
    fn parent(&self, inode: u64) -> Result<u64> {
        self.inner.parent(inode)
    }
    fn readdir(&self, dir: u64, after: u64, limit: usize) -> Result<DirPage> {
        self.inner.readdir(dir, after, limit)
    }
    fn create(
        &self,
        dir: u64,
        name: &str,
        kind: FileKind,
        set: &FileSetAttributes,
        ver: Option<[u8; 8]>,
    ) -> Result<u64> {
        let mut attrs = set.clone();
        attrs.uid.get_or_insert(1000);
        attrs.gid.get_or_insert(1000);
        attrs.mode.get_or_insert(0o600);
        let inode = self.inner.create(dir, name, kind, &attrs, ver)?;
        if let Some(sz) = set.size
            && sz > 0
        {
            self.inner.setattr(
                inode,
                &FileSetAttributes {
                    size: Some(sz),
                    ..Default::default()
                },
            )?;
        }
        Ok(inode)
    }
    fn remove(&self, dir: u64, name: &str) -> Result<()> {
        self.inner.remove(dir, name)
    }
    fn rename(&self, from: u64, src: &str, to: u64, dst: &str) -> Result<()> {
        self.inner.rename(from, src, to, dst)
    }
    fn read(&self, inode: u64, off: u64, out: &mut [u8]) -> Result<usize> {
        wait_gate(&self.read_gate);
        self.inner.read(inode, off, out)
    }
    fn write(&self, inode: u64, off: u64, input: &[u8]) -> Result<usize> {
        self.inner.write(inode, off, input)
    }
    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> Result<usize> {
        self.write_checked_calls.fetch_add(1, Ordering::Relaxed);
        self.inner
            .write_checked(inode, generation, change, offset, input)
    }
    fn setattr(&self, inode: u64, set: &FileSetAttributes) -> Result<()> {
        self.inner.setattr(inode, set)
    }
    fn commit(&self, inode: u64, offset: u64, count: u32) -> Result<()> {
        self.inner.commit(inode, offset, count)
    }
    fn readlink(&self, inode: u64) -> Result<String> {
        self.inner.readlink(inode)
    }
    fn link(&self, inode: u64, dir: u64, name: &str) -> Result<()> {
        self.inner.link(inode, dir, name)
    }
    fn open(&self, inode: u64) -> Result<()> {
        self.inner.open(inode)?;
        *self.open_counts.lock().unwrap().entry(inode).or_default() += 1;
        Ok(())
    }
    fn close(&self, inode: u64) -> Result<()> {
        self.inner.close(inode)?;
        let mut counts = self.open_counts.lock().unwrap();
        if let Some(c) = counts.get_mut(&inode) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                counts.remove(&inode);
            }
        }
        Ok(())
    }
}

pub struct Client {
    pub socket: TcpStream,
    pub xid: u32,
    pub uid: u32,
}
impl Client {
    pub fn connect(addr: std::net::SocketAddr) -> Self {
        let socket = TcpStream::connect(addr).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        Self {
            socket,
            xid: 1,
            uid: 1000,
        }
    }
    pub fn fh(&mut self, fh: &[u8], op: ArgOp) -> CompoundRes {
        self.call(vec![ArgOp::Putfh(fh.to_vec()), op])
    }
    pub fn call(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        let mut body = Vec::new();
        CompoundArgs {
            tag: "independent-client".into(),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let bytes = self.raw(&body, None);
        let mut input = &bytes[24..];
        let (res, _) = CompoundRes::unpack(&mut input).unwrap();
        if res.status == wire::DENIED {
            assert!(matches!(
                res.results.last().map(|o| o.op_code),
                Some(12 | 13)
            ));
            u64::unpack(&mut input).unwrap();
            assert_ne!(u64::unpack(&mut input).unwrap().0, 0);
            assert!((1..=4).contains(&u32::unpack(&mut input).unwrap().0));
            u64::unpack(&mut input).unwrap();
            onc_xdr::Opaque::unpack(&mut input).unwrap();
        } else if res.status != 0 && res.results.last().is_some_and(|o| o.op_code == 34) {
            let (cnt, _) = u32::unpack(&mut input).unwrap();
            assert!(cnt <= 2);
            for _ in 0..cnt {
                u32::unpack(&mut input).unwrap();
            }
        }
        assert!(input.is_empty(), "trailing XDR bytes");
        res
    }
    pub fn raw(&mut self, body: &[u8], fixed_xid: Option<u32>) -> Vec<u8> {
        let xid = fixed_xid.unwrap_or(self.xid);
        self.xid += 1;
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.string("test");
        for w in [self.uid, self.uid, 0] {
            auth.u32(w);
        }
        let mut call = Encoder::default();
        for w in [xid, 0, 2, 100003, 4, 1, 1] {
            call.u32(w);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.fixed(body);
        let split = call.bytes.len() / 2;
        for (hdr, part) in [
            (split as u32, &call.bytes[..split]),
            (
                (call.bytes.len() - split) as u32 | 0x80000000,
                &call.bytes[split..],
            ),
        ] {
            self.socket.write_all(&hdr.to_be_bytes()).unwrap();
            self.socket.write_all(part).unwrap();
        }
        let mut out = Vec::new();
        loop {
            let mut hdr = [0u8; 4];
            self.socket.read_exact(&mut hdr).unwrap();
            let marker = u32::from_be_bytes(hdr);
            let start = out.len();
            out.resize(start + (marker & 0x7fff_ffff) as usize, 0);
            self.socket.read_exact(&mut out[start..]).unwrap();
            if marker >> 31 != 0 {
                return out;
            }
        }
    }
    pub fn identity(&mut self, name: &[u8]) -> u64 {
        let r = self.call(vec![ArgOp::Setclientid {
            client_verifier: [4; 8],
            client_id: name.to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        assert_eq!(r.status, 0);
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier: verifier,
        } = r.results[0].data
        else {
            panic!()
        };
        assert_eq!(
            self.call(vec![ArgOp::SetclientidConfirm { clientid, verifier }])
                .status,
            0
        );
        clientid
    }
    pub fn root(&mut self) -> Vec<u8> {
        let r = self.call(vec![ArgOp::Putrootfh, ArgOp::Getfh]);
        assert_eq!(r.status, 0);
        let ResOpData::Fh(fh) = &r.results[1].data else {
            panic!()
        };
        fh.clone()
    }
}

pub fn start_srv<F: FileSystem + 'static>(fs: Arc<F>, cfg: Config) -> RunningServer {
    Server::bind("127.0.0.1:0", fs, cfg)
        .unwrap()
        .start()
        .unwrap()
}
pub fn state_bytes(id: Stateid4) -> [u8; 16] {
    let mut b = Vec::new();
    id.pack(&mut b).unwrap();
    b.try_into().unwrap()
}
pub fn opened(r: &CompoundRes) -> Stateid4 {
    assert_eq!(r.status, 0, "{r:?}");
    let ResOpData::Open { stateid, .. } = r.results[1].data else {
        panic!()
    };
    stateid
}
pub fn op_read(sid: Stateid4, offset: u64, count: u32) -> ArgOp {
    ArgOp::Read {
        stateid: state_bytes(sid),
        offset,
        count,
    }
}
pub fn op_write(sid: Stateid4, offset: u64, stable: u32, data: &[u8]) -> ArgOp {
    ArgOp::Write {
        stateid: state_bytes(sid),
        offset,
        stable,
        data: data.to_vec(),
    }
}
pub fn op_close(seqid: u32, sid: Stateid4) -> ArgOp {
    ArgOp::Close {
        seqid,
        stateid: state_bytes(sid),
    }
}
pub fn op_lock_new(
    cid: u64,
    owner: &[u8],
    open_seqid: u32,
    open_stateid: Stateid4,
    offset: u64,
    length: u64,
) -> ArgOp {
    ArgOp::Lock {
        locktype: LockType4::WriteLt,
        reclaim: false,
        offset,
        length,
        locker: Locker4::NewLockOwner {
            open_seqid,
            open_stateid,
            lock_seqid: 0,
            lock_owner: LockOwner4 {
                clientid: cid,
                owner: owner.to_vec(),
            },
        },
    }
}
pub fn op_locku(seqid: u32, lock_stateid: Stateid4, offset: u64, length: u64) -> ArgOp {
    ArgOp::Locku {
        locktype: LockType4::WriteLt,
        seqid,
        lock_stateid,
        offset,
        length,
    }
}
pub fn op_lockt(cid: u64, owner: &[u8], locktype: LockType4, offset: u64, length: u64) -> ArgOp {
    ArgOp::Lockt {
        locktype,
        offset,
        length,
        owner: LockOwner4 {
            clientid: cid,
            owner: owner.to_vec(),
        },
    }
}
pub fn open_confirm(
    c: &mut Client,
    dir: &[u8],
    cid: u64,
    owner: &[u8],
    share_deny: u32,
    openhow: OpenFlag4,
    name: &str,
) -> (Vec<u8>, Stateid4) {
    let r = c.call(vec![
        ArgOp::Putfh(dir.to_vec()),
        ArgOp::Open {
            seqid: 0,
            share_access: 3,
            share_deny,
            owner: OpenOwner4 {
                clientid: cid,
                owner: owner.to_vec(),
            },
            openhow,
            claim: OpenClaim4::Null(name.into()),
        },
        ArgOp::Getfh,
    ]);
    let s = opened(&r);
    let ResOpData::Fh(fh) = &r.results[2].data else {
        panic!()
    };
    let fh = fh.clone();
    let conf = c.fh(
        &fh,
        ArgOp::OpenConfirm {
            stateid: state_bytes(s),
            seqid: 1,
        },
    );
    assert_eq!(conf.status, 0, "{conf:?}");
    let ResOpData::Stateid(sid) = conf.results[1].data else {
        panic!()
    };
    (fh, sid)
}
pub fn open_existing(
    c: &mut Client,
    root: &[u8],
    cid: u64,
    name: &str,
    owner: &[u8],
) -> (Vec<u8>, Stateid4) {
    open_confirm(c, root, cid, owner, 0, OpenFlag4::NoCreate, name)
}
