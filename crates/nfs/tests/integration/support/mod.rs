//! Independent NFSWolf v4 client codecs exercise the TCP server, not its own request parser.
#![allow(clippy::disallowed_types)]
use contracts::{
    files::{
        DirEntry, DirPage, FileAttributes, FileKind, FileSetAttributes, FileTime, WriteGroupError,
    },
    table::{
        AttributeValue, EnsurePlatformTablesReply, EnsurePlatformTablesRequest, MAX_QUERY_LIMIT,
        PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, PlatformTableClient,
        PlatformTableEnsurePort, PutItemReq, PutItemResp, ReturnValues, ScanReq, TableId,
        TableName, TablePort, TableScanPort, TableSchema, TransactWriteReq, TransactWriteResp,
        platform_specs::nfs_leases_spec,
    },
    test_support::MemTable,
};
use nfs::{
    Config, RunningServer, Server,
    filesystem::*,
    rpc,
    wire::{self, Encoder, NfsError, Result},
};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, LockOwner4, LockType4, Locker4, OpenClaim4, OpenFlag4,
    OpenOwner4, ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::BTreeMap,
    io::Write,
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
}

impl MemoryTableStore {
    pub fn client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }

    pub fn is_empty(self: &Arc<Self>) -> bool {
        let Ok(tid) = self.client().resolve_readonly(&nfs_leases_spec().name) else {
            return true;
        };
        let Some(tid) = tid else {
            return true;
        };
        self.inner
            .scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                segment: 0,
                total_segments: 1,
                exclusive_start_key: None,
            })
            .map(|r| r.items.is_empty())
            .unwrap_or(true)
    }

    pub fn corrupt_handoff(self: &Arc<Self>) {
        let tid = self.client().ensure_table(&nfs_leases_spec()).unwrap();
        let scan = self
            .inner
            .scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                segment: 0,
                total_segments: 1,
                exclusive_start_key: None,
            })
            .unwrap();
        for mut item in scan.items {
            if matches!(
                item.get("record_key"),
                Some(AttributeValue::S(k)) if k.starts_with("handoff/") && !k.contains("/part/")
            ) {
                if let Some(AttributeValue::B(val)) = item.get_mut("val") {
                    *val.last_mut().unwrap() ^= 1;
                }
                self.inner
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
            }
        }
    }
}

impl contracts::test_support::TestTablePort for MemoryTableStore {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(&self.inner)
    }
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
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
contracts::test_support::impl_table_port!(MemoryTableStore);

impl PartitionDirectoryPort for MemoryTableStore {
    fn get_table_schema(&self, table_id: TableId) -> model::Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> model::Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> model::Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(table_id)
    }
}

impl PlatformTableEnsurePort for MemoryTableStore {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> model::Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[derive(Default)]
pub struct WriteGate {
    pub entered: AtomicBool,
    pub released: Mutex<bool>,
    pub changed: Condvar,
}
impl WriteGate {
    pub fn wait(&self) {
        self.entered.store(true, Ordering::Release);
        let mut r = self.released.lock().unwrap();
        while !*r {
            r = self.changed.wait(r).unwrap();
        }
    }
    pub fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.changed.notify_all();
    }
    #[allow(clippy::disallowed_methods)]
    pub fn wait_entered(&self) -> bool {
        let dl = Instant::now() + Duration::from_secs(2);
        while !self.entered.load(Ordering::Acquire) && Instant::now() < dl {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.entered.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
pub struct Node {
    pub attrs: FileAttributes,
    pub parent: u64,
    pub bytes: Vec<u8>,
    pub children: BTreeMap<String, u64>,
    pub target: String,
    pub opens: usize,
}
pub type GetattrHook = Arc<dyn Fn(u64) + Send + Sync>;

#[derive(Default)]
pub struct MemoryFs {
    export_id: [u8; 16],
    pub nodes: Arc<Mutex<BTreeMap<u64, Node>>>,
    pub prepare_enabled: AtomicBool,
    pub prepare_failure: AtomicBool,
    pub late_group_denial: AtomicUsize,
    pub prepare_calls: AtomicUsize,
    pub prepared_publications: Arc<AtomicUsize>,
    pub write_gate: Mutex<Option<Arc<WriteGate>>>,
    pub read_gate: Mutex<Option<Arc<WriteGate>>>,
    pub getattr_hook: Mutex<Option<GetattrHook>>,
    pub read_calls: AtomicUsize,
    pub read_pressure_at: AtomicUsize,
    pub pinned_reads: AtomicBool,
    pub open_calls: AtomicUsize,
    pub fail_open_at: AtomicUsize,
    pub pair_supported: AtomicBool,
    pub pair_calls: AtomicUsize,
    pub pair_lost_result: AtomicBool,
    pub write_calls: AtomicUsize,
    pub batch_limit: AtomicUsize,
    pub batch_calls: AtomicUsize,
    pub batch_lost_result: AtomicBool,
    pub batch_invalid_counts: AtomicBool,
    pub batch_decline: AtomicBool,
    pub buffers: Arc<BufferBudget>,
    pub getattr_calls: AtomicUsize,
    pub fsid_calls: AtomicUsize,
    pub export_calls: AtomicUsize,
    pub getattr_failures: AtomicUsize,
    pub fsid_failures: AtomicUsize,
    pub post_getattr_failures: AtomicUsize,
}

struct Pinned(Vec<u8>, Option<Arc<WriteGate>>);
impl contracts::shard::ReadBody for Pinned {
    fn copy(self: Box<Self>, off: u64, len: u64, out: &mut dyn Write) -> model::Result<()> {
        if let Some(g) = self.1 {
            g.wait();
        }
        out.write_all(&self.0[off as usize..(off + len) as usize])?;
        Ok(())
    }
}

pub struct BufferBudget {
    pub used: AtomicUsize,
    pub peak: AtomicUsize,
    pub limit: AtomicUsize,
}
impl Default for BufferBudget {
    fn default() -> Self {
        Self {
            used: 0.into(),
            peak: 0.into(),
            limit: usize::MAX.into(),
        }
    }
}
struct BufferLease(Arc<BufferBudget>, usize);
impl Drop for BufferLease {
    fn drop(&mut self) {
        self.0.used.fetch_sub(self.1, Ordering::AcqRel);
    }
}
struct ReadyWrites {
    nodes: Arc<Mutex<BTreeMap<u64, Node>>>,
    writes: Vec<(u64, u64, Vec<u8>)>,
    denied: usize,
    lost: bool,
    publications: Arc<AtomicUsize>,
    _lease: Box<dyn Send>,
}
fn wait_gate(gate: &Mutex<Option<Arc<WriteGate>>>) {
    let g = gate.lock().unwrap().clone();
    if let Some(g) = g {
        g.wait();
    }
}
fn dec_fail(cnt: &AtomicUsize) -> Result<()> {
    if cnt
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
        .is_ok()
    {
        return Err(NfsError(wire::IO));
    }
    Ok(())
}
fn apply_write(node: &mut Node, off: u64, data: &[u8]) {
    let end = off as usize + data.len();
    node.bytes.resize(node.bytes.len().max(end), 0);
    node.bytes[off as usize..end].copy_from_slice(data);
    node.attrs.size = node.bytes.len() as u64;
    node.attrs.change += 1;
}
impl nfs::PreparedWriteBatch for ReadyWrites {
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> Result<Vec<usize>> {
        self.publish_group(check)
            .map_err(WriteGroupError::into_error)
    }
    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> WriteGroupResult {
        let mut ns = self.nodes.lock().unwrap();
        for &(inode, _, _) in &self.writes {
            let rej = |error| WriteGroupError::Rejected { inode, error };
            let mut a = ns
                .get(&inode)
                .ok_or_else(|| rej(NfsError(wire::STALE)))?
                .attrs
                .clone();
            if inode == self.denied as u64 {
                a.mode = 0;
            }
            check(&a).map_err(rej)?;
        }
        self.publications.fetch_add(1, Ordering::Relaxed);
        let counts = self
            .writes
            .iter()
            .map(|(i, o, b)| {
                apply_write(ns.get_mut(i).unwrap(), *o, b);
                b.len()
            })
            .collect();
        if self.lost {
            Err(WriteGroupError::failed(NfsError(wire::IO)))
        } else {
            Ok(counts)
        }
    }
}

impl MemoryFs {
    pub fn new() -> Self {
        let t = FileTime::default();
        let root = Node {
            attrs: FileAttributes {
                inode: 1,
                generation: 1,
                kind: FileKind::Directory,
                size: 0,
                mode: 0o755,
                uid: 1000,
                gid: 1000,
                nlink: 2,
                change: 1,
                atime: t,
                mtime: t,
                ctime: t,
                exclusive_verifier: None,
            },
            parent: 1,
            bytes: vec![],
            children: BTreeMap::new(),
            target: String::new(),
            opens: 0,
        };
        Self {
            export_id: [7; 16],
            nodes: Arc::new(Mutex::new(BTreeMap::from([(1, root)]))),
            ..Default::default()
        }
    }
    pub fn with_export_id(mut self, id: [u8; 16]) -> Self {
        self.export_id = id;
        self
    }
    pub fn opens(&self, inode: u64) -> usize {
        self.nodes.lock().unwrap()[&inode].opens
    }
    fn ready<'a>(
        &self,
        writes: Vec<(u64, u64, Vec<u8>)>,
        denied: usize,
        lost: bool,
        lease: Box<dyn Send>,
    ) -> Box<dyn nfs::PreparedWriteBatch + 'a> {
        Box::new(ReadyWrites {
            nodes: self.nodes.clone(),
            writes,
            denied,
            lost,
            publications: self.prepared_publications.clone(),
            _lease: lease,
        })
    }
}
impl FileSystem for MemoryFs {
    fn export_id(&self) -> [u8; 16] {
        self.export_calls.fetch_add(1, Ordering::Relaxed);
        self.export_id
    }
    fn fsid(&self, _: u64) -> Result<[u8; 16]> {
        self.fsid_calls.fetch_add(1, Ordering::Relaxed);
        dec_fail(&self.fsid_failures)?;
        Ok(self.export_id)
    }
    fn root(&self) -> u64 {
        1
    }
    fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        self.getattr_calls.fetch_add(1, Ordering::Relaxed);
        let hook = self.getattr_hook.lock().unwrap().clone();
        if let Some(h) = hook {
            h(inode);
        }
        dec_fail(&self.getattr_failures)?;
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .get(&inode)
            .ok_or(NfsError(wire::NOENT))?
            .attrs
            .clone())
    }
    fn lookup(&self, dir: u64, name: &str) -> Result<u64> {
        self.nodes
            .lock()
            .unwrap()
            .get(&dir)
            .and_then(|n| n.children.get(name))
            .copied()
            .ok_or(NfsError(wire::NOENT))
    }
    fn parent(&self, inode: u64) -> Result<u64> {
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .get(&inode)
            .ok_or(NfsError(wire::NOENT))?
            .parent)
    }
    fn readdir(&self, dir: u64, after: u64, limit: usize) -> Result<DirPage> {
        let ns = self.nodes.lock().unwrap();
        let node = ns.get(&dir).ok_or(NfsError(wire::NOENT))?;
        let entries: Vec<_> = node
            .children
            .iter()
            .enumerate()
            .filter(|(i, _)| (*i as u64 + 1) > after)
            .take(limit)
            .map(|(i, (name, &inode))| DirEntry {
                cookie: i as u64 + 1,
                name: name.clone(),
                inode,
                attrs: None,
            })
            .collect();
        let eof = entries.last().map_or(after, |e| e.cookie) >= node.children.len() as u64;
        Ok(DirPage { entries, eof })
    }
    fn create(
        &self,
        dir: u64,
        name: &str,
        kind: FileKind,
        set: &FileSetAttributes,
        ver: Option<[u8; 8]>,
    ) -> Result<u64> {
        let mut ns = self.nodes.lock().unwrap();
        if ns[&dir].children.contains_key(name) {
            return Err(NfsError(wire::EXIST));
        }
        let inode = ns.keys().next_back().copied().unwrap_or(1) + 1;
        let bytes = vec![0; set.size.unwrap_or(0) as usize];
        let mut a = ns[&1].attrs.clone();
        (a.inode, a.kind, a.nlink, a.size, a.exclusive_verifier) =
            (inode, kind, 1, bytes.len() as u64, ver);
        a.mode = set.mode.unwrap_or(0o600);
        a.uid = set.uid.unwrap_or(1000);
        a.gid = set.gid.unwrap_or(1000);
        let target = set.symlink_target.clone().unwrap_or_default();
        ns.insert(
            inode,
            Node {
                attrs: a,
                parent: dir,
                bytes,
                children: BTreeMap::new(),
                target,
                opens: 0,
            },
        );
        let p = ns.get_mut(&dir).unwrap();
        p.children.insert(name.into(), inode);
        p.attrs.change += 1;
        Ok(inode)
    }
    fn remove(&self, dir: u64, name: &str) -> Result<()> {
        let mut ns = self.nodes.lock().unwrap();
        let inode = ns
            .get_mut(&dir)
            .ok_or(NfsError(wire::NOENT))?
            .children
            .remove(name)
            .ok_or(NfsError(wire::NOENT))?;
        let n = ns.get_mut(&inode).unwrap();
        if !n.children.is_empty() {
            return Err(NfsError(wire::NOTEMPTY));
        }
        n.attrs.nlink -= 1;
        if n.opens == 0 {
            ns.remove(&inode);
        }
        ns.get_mut(&dir).unwrap().attrs.change += 1;
        Ok(())
    }
    fn rename(&self, from: u64, src: &str, to: u64, dst: &str) -> Result<()> {
        let mut ns = self.nodes.lock().unwrap();
        let inode = ns
            .get_mut(&from)
            .ok_or(NfsError(wire::NOENT))?
            .children
            .remove(src)
            .ok_or(NfsError(wire::NOENT))?;
        ns.get_mut(&to).unwrap().children.insert(dst.into(), inode);
        ns.get_mut(&inode).unwrap().parent = to;
        ns.get_mut(&from).unwrap().attrs.change += 1;
        ns.get_mut(&to).unwrap().attrs.change += 1;
        Ok(())
    }
    fn read(&self, inode: u64, off: u64, out: &mut [u8]) -> Result<usize> {
        let call = 1 + self.read_calls.fetch_add(1, Ordering::AcqRel);
        wait_gate(&self.read_gate);
        if call == self.read_pressure_at.load(Ordering::Acquire) {
            return Err(NfsError(wire::DELAY));
        }
        let ns = self.nodes.lock().unwrap();
        let n = ns.get(&inode).ok_or(NfsError(wire::NOENT))?;
        let s = (off as usize).min(n.bytes.len());
        let len = out.len().min(n.bytes.len() - s);
        out[..len].copy_from_slice(&n.bytes[s..s + len]);
        Ok(len)
    }
    fn prepare_read(&self, inode: u64) -> Option<Result<ReadPreparation>> {
        self.pinned_reads.load(Ordering::Acquire).then(|| {
            let ns = self.nodes.lock().unwrap();
            let n = ns.get(&inode).ok_or(NfsError(wire::NOENT))?;
            let g = self.read_gate.lock().unwrap().clone();
            Ok(ReadPreparation {
                attributes: n.attrs.clone(),
                body: Some(Box::new(Pinned(n.bytes.clone(), g))),
            })
        })
    }
    fn write(&self, inode: u64, off: u64, input: &[u8]) -> Result<usize> {
        self.write_calls.fetch_add(1, Ordering::Relaxed);
        wait_gate(&self.write_gate);
        let mut ns = self.nodes.lock().unwrap();
        apply_write(ns.get_mut(&inode).ok_or(NfsError(wire::NOENT))?, off, input);
        Ok(input.len())
    }
    fn write_pair(
        &self,
        inode: u64,
        a: u64,
        first: &[u8],
        b: u64,
        second: &[u8],
    ) -> Option<Result<[usize; 2]>> {
        if !self.pair_supported.load(Ordering::Relaxed) {
            return None;
        }
        self.pair_calls.fetch_add(1, Ordering::Relaxed);
        wait_gate(&self.write_gate);
        let mut ns = self.nodes.lock().unwrap();
        let Some(n) = ns.get_mut(&inode) else {
            return Some(Err(NfsError(wire::NOENT)));
        };
        apply_write(n, a, first);
        apply_write(n, b, second);
        Some(if self.pair_lost_result.load(Ordering::Relaxed) {
            Err(NfsError(wire::IO))
        } else {
            Ok([first.len(), second.len()])
        })
    }
    fn write_batch_limit(&self, _: u64) -> Option<Result<usize>> {
        let l = self.batch_limit.load(Ordering::Relaxed);
        (l != 0).then_some(Ok(l))
    }
    fn reserve_write_buffer(&self, _: u64, bytes: usize) -> Option<Result<Box<dyn Send>>> {
        if self.batch_limit.load(Ordering::Relaxed) <= 2 {
            return None;
        }
        let mut used = self.buffers.used.load(Ordering::Acquire);
        loop {
            let next = used.checked_add(bytes)?;
            if next > self.buffers.limit.load(Ordering::Acquire) {
                return None;
            }
            match self.buffers.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.buffers.peak.fetch_max(next, Ordering::Relaxed);
                    return Some(Ok(Box::new(BufferLease(self.buffers.clone(), bytes))));
                }
                Err(now) => used = now,
            }
        }
    }
    fn prepare_write_batch<'a>(
        &self,
        inode: u64,
        writes: &[(u64, &'a [u8])],
    ) -> Option<Result<Box<dyn nfs::PreparedWriteBatch + 'a>>> {
        if !self.prepare_enabled.load(Ordering::Relaxed) {
            return None;
        }
        self.prepare_calls.fetch_add(1, Ordering::Relaxed);
        if self.prepare_failure.load(Ordering::Relaxed) {
            return Some(Err(NfsError(wire::IO)));
        }
        let lease =
            self.reserve_write_buffer(inode, writes.iter().map(|(_, b)| b.len() + 1024).sum())?;
        let ws = writes
            .iter()
            .map(|(o, b)| (inode, *o, b.to_vec()))
            .collect();
        Some(lease.map(|l| self.ready(ws, 0, false, l)))
    }
    fn can_group_writes(&self, _: u64, _: u64) -> bool {
        self.prepare_enabled.load(Ordering::Relaxed)
    }
    fn prepare_write_group<'a>(
        &self,
        writes: &[(u64, u64, &'a [u8])],
    ) -> Option<Result<Box<dyn nfs::PreparedWriteBatch + 'a>>> {
        let lease = self.reserve_write_buffer(
            writes.first()?.0,
            writes.iter().map(|(_, _, d)| d.len() + 1024).sum(),
        )?;
        let ws = writes
            .iter()
            .map(|(i, o, b)| (*i, *o, b.to_vec()))
            .collect();
        let denied = self.late_group_denial.load(Ordering::Relaxed);
        let lost = self.batch_lost_result.load(Ordering::Relaxed);
        Some(lease.map(|l| self.ready(ws, denied, lost, l)))
    }
    fn write_batch(&self, inode: u64, writes: &[(u64, &[u8])]) -> Option<Result<Vec<usize>>> {
        if self.batch_limit.load(Ordering::Relaxed) <= 2
            || self.batch_decline.load(Ordering::Relaxed)
        {
            return None;
        }
        self.batch_calls.fetch_add(1, Ordering::Relaxed);
        wait_gate(&self.write_gate);
        let mut ns = self.nodes.lock().unwrap();
        let node = ns.get_mut(&inode)?;
        for (off, bytes) in writes {
            apply_write(node, *off, bytes);
        }
        self.getattr_failures.store(
            self.post_getattr_failures.load(Ordering::Relaxed),
            Ordering::Release,
        );
        Some(if self.batch_lost_result.load(Ordering::Relaxed) {
            Err(NfsError(wire::IO))
        } else if self.batch_invalid_counts.load(Ordering::Relaxed) {
            Ok(vec![1])
        } else {
            Ok(writes.iter().map(|(_, b)| b.len()).collect())
        })
    }
    fn setattr(&self, inode: u64, set: &FileSetAttributes) -> Result<()> {
        let mut ns = self.nodes.lock().unwrap();
        let n = ns.get_mut(&inode).ok_or(NfsError(wire::NOENT))?;
        if let Some(sz) = set.size {
            n.bytes.resize(sz as usize, 0);
            n.attrs.size = sz;
        }
        n.attrs.mode = set.mode.unwrap_or(n.attrs.mode);
        n.attrs.uid = set.uid.unwrap_or(n.attrs.uid);
        n.attrs.gid = set.gid.unwrap_or(n.attrs.gid);
        n.attrs.change += 1;
        Ok(())
    }
    fn commit(&self, _: u64, _: u64, _: u32) -> Result<()> {
        Ok(())
    }
    fn readlink(&self, inode: u64) -> Result<String> {
        Ok(self
            .nodes
            .lock()
            .unwrap()
            .get(&inode)
            .ok_or(NfsError(wire::NOENT))?
            .target
            .clone())
    }
    fn link(&self, inode: u64, dir: u64, name: &str) -> Result<()> {
        let mut ns = self.nodes.lock().unwrap();
        if ns[&dir].children.contains_key(name) {
            return Err(NfsError(wire::EXIST));
        }
        ns.get_mut(&dir)
            .unwrap()
            .children
            .insert(name.into(), inode);
        ns.get_mut(&inode).ok_or(NfsError(wire::NOENT))?.attrs.nlink += 1;
        Ok(())
    }
    fn open(&self, inode: u64) -> Result<()> {
        if self.open_calls.fetch_add(1, Ordering::SeqCst) + 1
            == self.fail_open_at.load(Ordering::SeqCst)
        {
            return Err(NfsError(wire::RESOURCE));
        }
        self.nodes
            .lock()
            .unwrap()
            .get_mut(&inode)
            .ok_or(NfsError(wire::NOENT))?
            .opens += 1;
        Ok(())
    }
    fn close(&self, inode: u64) -> Result<()> {
        let mut ns = self.nodes.lock().unwrap();
        let n = ns.get_mut(&inode).ok_or(NfsError(wire::NOENT))?;
        n.opens -= 1;
        if n.opens == 0 && n.attrs.nlink == 0 {
            ns.remove(&inode);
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
        rpc::read_record(&mut self.socket, 1024 * 1024)
            .unwrap()
            .unwrap()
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
