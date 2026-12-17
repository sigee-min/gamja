use crate::{format::*, model::*, object::ledger::OBJECT_OPERATIONS};
use ::model::{CachePadded, CommittedObject, DatasetId, OperationDecision, PreparedReceipt};
use contracts::files::{FileAttributes, FileKind, FileTime};
use contracts::{BlobPort, NamespacePort};
#[allow(clippy::disallowed_types)]
// Deliberate fail-closed panic fences for filesystem inode/namespace locks.
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use volume::kv::Database;

pub(crate) const INODE_SHARDS: usize = 64;
pub(crate) const OPENED_SHARDS: usize = 16;
/// Default ceiling on concurrently open inodes across all shards in one filesystem instance.
pub const MAX_OPEN_INODES: usize = 4096;

/// RAII guard holding the shared namespace lock and one exclusive parent-directory shard lock.
/// Fields drop in declaration order (inode shard first, namespace lock last).
pub(crate) struct DirectoryLockGuard<'a> {
    _inode: RwLockWriteGuard<'a, ()>,
    _namespace: RwLockReadGuard<'a, ()>,
}

/// RAII guard holding the shared namespace lock and up to two unique exclusive inode shard locks
/// acquired in strictly ascending shard order. Fields drop in reverse acquisition order.
pub(crate) struct DirectoryAndInodeLockGuard<'a> {
    _second_inode: Option<RwLockWriteGuard<'a, ()>>,
    _first_inode: RwLockWriteGuard<'a, ()>,
    _namespace: RwLockReadGuard<'a, ()>,
}

#[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fences for filesystem inode/namespace locks.
pub(crate) struct FsLocks {
    pub(crate) inodes: [CachePadded<RwLock<()>>; INODE_SHARDS],
    pub(crate) opened: [CachePadded<Mutex<HashMap<u64, u32>>>; OPENED_SHARDS],
    pub(crate) opened_count: AtomicUsize,
    pub(crate) max_open_inodes: AtomicUsize,
    pub(crate) namespace: RwLock<()>,
    pub(crate) recovery: RwLock<()>,
}

impl FsLocks {
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fences for filesystem inode/namespace locks.
    fn new() -> Self {
        Self {
            inodes: std::array::from_fn(|_| CachePadded::new(RwLock::new(()))),
            opened: std::array::from_fn(|_| CachePadded::new(Mutex::new(HashMap::new()))),
            opened_count: AtomicUsize::new(0),
            max_open_inodes: AtomicUsize::new(MAX_OPEN_INODES),
            namespace: RwLock::new(()),
            recovery: RwLock::new(()),
        }
    }

    #[inline]
    pub(crate) fn inode_shard(inode: u64) -> usize {
        (inode as usize) % INODE_SHARDS
    }

    /// Acquire shared namespace lock followed by the exclusive shard lock for `parent`,
    /// preserving the strict `namespace -> inodes` lock hierarchy.
    pub(crate) fn lock_directory_exclusive(&self, parent: u64) -> Result<DirectoryLockGuard<'_>> {
        let namespace = self.namespace.read().map_err(|_| Error::Resource)?;
        let inode = self.inodes[Self::inode_shard(parent)]
            .write()
            .map_err(|_| Error::Resource)?;
        Ok(DirectoryLockGuard {
            _inode: inode,
            _namespace: namespace,
        })
    }

    /// Acquire shared namespace lock followed by exclusive shard lock(s) for `parent` and `child`
    /// in strictly ascending shard index order without double-locking when both map to the same shard.
    pub(crate) fn lock_directory_and_inode_exclusive(
        &self,
        parent: u64,
        child: u64,
    ) -> Result<DirectoryAndInodeLockGuard<'_>> {
        let namespace = self.namespace.read().map_err(|_| Error::Resource)?;
        let a = Self::inode_shard(parent);
        let b = Self::inode_shard(child);
        let (first, second) = if a <= b { (a, b) } else { (b, a) };
        let first_inode = self.inodes[first].write().map_err(|_| Error::Resource)?;
        let second_inode = if first != second {
            Some(self.inodes[second].write().map_err(|_| Error::Resource)?)
        } else {
            None
        };
        Ok(DirectoryAndInodeLockGuard {
            _second_inode: second_inode,
            _first_inode: first_inode,
            _namespace: namespace,
        })
    }

    /// Acquire exclusive namespace lock for multi-parent or subtree-restructuring operations.
    pub(crate) fn lock_namespace_exclusive(&self) -> Result<RwLockWriteGuard<'_, ()>> {
        self.namespace.write().map_err(|_| Error::Resource)
    }
}

pub(crate) struct FsLifecycle {
    pub(crate) reclaim_allowed: AtomicBool,
    pub(crate) stages_active: AtomicUsize,
    pub(crate) inode_limit: std::sync::atomic::AtomicU64,
}

impl FsLifecycle {
    fn new(reclaim_allowed: bool) -> Self {
        Self {
            reclaim_allowed: AtomicBool::new(reclaim_allowed),
            stages_active: AtomicUsize::new(0),
            inode_limit: std::sync::atomic::AtomicU64::new(u64::MAX),
        }
    }
}

pub(crate) struct FsAdapters<B> {
    pub(crate) atomic_writer: Option<Arc<dyn crate::AtomicBlockWriter>>,
    pub(crate) native_reads: Option<crate::object::NativeReads<B>>,
    pub(crate) approval: Option<Arc<dyn crate::FilesApproval>>,
    pub(crate) track_dataset_bytes: bool,
}

impl<B> Default for FsAdapters<B> {
    fn default() -> Self {
        Self {
            atomic_writer: None,
            native_reads: None,
            approval: None,
            track_dataset_bytes: false,
        }
    }
}

pub struct FileSystem<M, B> {
    pub(crate) database: Database,
    pub(crate) allocator: Arc<M>,
    pub(crate) blob: Arc<B>,
    pub(crate) dataset: DatasetId,
    export_identity: [u8; 16],
    pub(crate) locks: FsLocks,
    pub(crate) lifecycle: FsLifecycle,
    pub(crate) adapters: FsAdapters<B>,
}

impl<M, B> FileSystem<M, B> {
    pub(crate) fn begin_write(&self) -> Result<volume::kv::WriteTransaction<'_>> {
        self.database.begin_write().map_err(backend)
    }

    pub(crate) fn begin_native_write(&self) -> Result<volume::kv::WriteTransaction<'_>> {
        self.database.begin_native_write().map_err(backend)
    }

    /// Enable atomic per-dataset logical byte counter updates (`QUOTA_DATASET_BYTES_PREFIX`)
    /// inside every filesystem mutation transaction.
    pub fn with_dataset_byte_accounting(mut self, enabled: bool) -> Self {
        self.adapters.track_dataset_bytes = enabled;
        self
    }

    pub(crate) fn stage_dataset_bytes_delta(
        &self,
        tx: &volume::kv::WriteTransaction<'_>,
        delta: i64,
    ) -> Result<()> {
        if !self.adapters.track_dataset_bytes || self.dataset == DatasetId::SYSTEM || delta == 0 {
            return Ok(());
        }
        let key = contracts::ops::quota_dataset_bytes_key(self.dataset);
        tx.with_raw_kv(|raw| volume::kv::stage_guarded_u64_delta(raw, &key, delta).map(drop))
            .map_err(backend)
    }

    /// Configure a stricter ceiling on concurrently open distinct inodes (capped by [`MAX_OPEN_INODES`]).
    pub fn set_max_open_inodes(&self, limit: usize) {
        self.locks
            .max_open_inodes
            .store(limit.min(MAX_OPEN_INODES), Ordering::Release);
    }

    /// Number of distinct inodes currently holding open references.
    pub fn open_inode_count(&self) -> usize {
        self.locks.opened_count.load(Ordering::Acquire)
    }

    #[inline]
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for opened-inode shards.
    pub(crate) fn opened_shard(&self, inode: u64) -> &Mutex<HashMap<u64, u32>> {
        &self.locks.opened[(inode as usize) & (OPENED_SHARDS - 1)]
    }
}

/// Read an existing filesystem's export identity without opening its recovery paths.
pub fn read_export_identity(database: &Database, dataset: DatasetId) -> Result<[u8; 16]> {
    let tx = database.begin_read().map_err(backend)?;
    let system = tx.open_table(SYSTEM).map_err(backend)?;
    export_identity_in(&system, dataset)
}

pub(crate) fn export_identity_in(
    table: &volume::kv::ReadOnlyTable<&str, u64>,
    dataset: DatasetId,
) -> Result<[u8; 16]> {
    if table.get("schema").map_err(backend)?.map(|v| v.value()) != Some(2)
        || table.get("dataset").map_err(backend)?.map(|v| v.value()) != Some(dataset.0)
    {
        return Err(corrupt("unsupported filesystem schema or dataset"));
    }
    let mut id = [0; 16];
    id[..8].copy_from_slice(
        &table
            .get("export_hi")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing export ID"))?
            .value()
            .to_be_bytes(),
    );
    id[8..].copy_from_slice(
        &table
            .get("export_lo")
            .map_err(backend)?
            .ok_or_else(|| corrupt("missing export ID"))?
            .value()
            .to_be_bytes(),
    );
    Ok(id)
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn initialize(
        database: Database,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
    ) -> Result<Self> {
        Self::initialize_with_commit(database, dataset, allocator, blob, |_| Ok(()))
    }

    /// Embedded-owner hook only: publish a catalogue entry in the same initial raw root.
    pub fn initialize_with_commit(
        database: Database,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
        publish: impl FnOnce(&volume::kv::WriteTransaction<'_>) -> Result<()>,
    ) -> Result<Self> {
        let tx = database.begin_native_write().map_err(backend)?;
        {
            let mut system = tx.open_table(SYSTEM).map_err(backend)?;
            if system.len().map_err(backend)? != 0 {
                return Err(Error::Exists);
            }
            system.insert("schema", 2).map_err(backend)?;
            system.insert("dataset", dataset.0).map_err(backend)?;
            system.insert("next_inode", 1).map_err(backend)?;
            system.insert("next_cookie", 0).map_err(backend)?;
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|e| Error::Storage(::model::Error::backend(e)))?;
            let mut cursor = ::model::binary::ByteCursor::new(&id);
            system
                .insert("export_hi", cursor.read_u64_be()?)
                .map_err(backend)?;
            system
                .insert("export_lo", cursor.read_u64_be()?)
                .map_err(backend)?;
            let now = FileTime::now();
            let root = Node {
                data_change: 1,
                base: None,
                base_visible: 0,
                attrs: FileAttributes {
                    inode: 1,
                    generation: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    change: 1,
                    atime: now,
                    mtime: now,
                    ctime: now,
                    exclusive_verifier: None,
                },
                parent: 1,
                target: String::new(),
            };
            let root_bytes = encode_node(&root)?;
            tx.open_table(NODES)
                .map_err(backend)?
                .insert(1, root_bytes.as_slice())
                .map_err(backend)?;
            tx.open_table(ENTRIES).map_err(backend)?;
            tx.open_table(COOKIES).map_err(backend)?;
            tx.open_table(BLOCKS).map_err(backend)?;
            tx.open_table(DECISIONS).map_err(backend)?;
            tx.open_table(STAGES).map_err(backend)?;
            tx.open_table(OBJECT_META).map_err(backend)?;
            tx.open_table(PREPARING).map_err(backend)?;
            tx.open_table(TRUNCATES).map_err(backend)?;
            tx.open_table(PROPERTIES).map_err(backend)?;
            tx.open_table(TREE_OWNERS).map_err(backend)?;
            tx.open_table(TREE_STAGES).map_err(backend)?;
            tx.open_table(RETIRED_TREES).map_err(backend)?;
            tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
        }
        publish(&tx)?;
        tx.commit().map_err(uncertain)?;
        let export_identity = read_export_identity(&database, dataset)?;
        Ok(Self {
            database,
            allocator,
            blob,
            dataset,
            export_identity,
            locks: FsLocks::new(),
            lifecycle: FsLifecycle::new(true),
            adapters: FsAdapters::default(),
        })
    }

    pub fn open_database(
        database: Database,
        dataset: DatasetId,
        allocator: Arc<M>,
        blob: Arc<B>,
    ) -> Result<Self> {
        let export_identity = {
            let tx = database.begin_read().map_err(backend)?;
            let id = export_identity_in(&tx.open_table(SYSTEM).map_err(backend)?, dataset)?;
            tx.open_table(NODES).map_err(backend)?;
            tx.open_table(ENTRIES).map_err(backend)?;
            tx.open_table(COOKIES).map_err(backend)?;
            tx.open_table(BLOCKS).map_err(backend)?;
            tx.open_table(DECISIONS).map_err(backend)?;
            tx.open_table(STAGES).map_err(backend)?;
            tx.open_table(OBJECT_META).map_err(backend)?;
            tx.open_table(PREPARING).map_err(backend)?;
            tx.open_table(TRUNCATES).map_err(backend)?;
            tx.open_table(PROPERTIES).map_err(backend)?;
            tx.open_table(TREE_OWNERS).map_err(backend)?;
            tx.open_table(TREE_STAGES).map_err(backend)?;
            tx.open_table(RETIRED_TREES).map_err(backend)?;
            tx.open_table(OBJECT_OPERATIONS).map_err(backend)?;
            id
        };
        let fs = Self {
            database,
            allocator,
            blob,
            dataset,
            export_identity,
            locks: FsLocks::new(),
            lifecycle: FsLifecycle::new(false),
            adapters: FsAdapters::default(),
        };
        fs.reconcile()?;
        Ok(fs)
    }

    /// Set before accepting NFS clients; old leases may not have been reclaimed yet.
    pub fn suspend_reclamation(&self) {
        self.lifecycle
            .reclaim_allowed
            .store(false, Ordering::Release);
    }
    /// Call only after the gateway's complete restart grace interval.
    pub fn resume_reclamation(&self) {
        self.lifecycle
            .reclaim_allowed
            .store(true, Ordering::Release);
    }

    pub fn root(&self) -> u64 {
        1
    }
    /// Immutable for this filesystem incarnation; validated before initialization/open returns.
    pub fn export_id(&self) -> Result<[u8; 16]> {
        Ok(self.export_identity)
    }
    pub(crate) fn raw_node(&self, inode: u64) -> Result<Node> {
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(NODES).map_err(backend)?;
        let node = decode_node(
            table
                .get(inode)
                .map_err(backend)?
                .ok_or(Error::Stale)?
                .value(),
        )?;
        if node.attrs.inode != inode {
            return Err(corrupt("inode identity mismatch"));
        }
        Ok(node)
    }
    pub(crate) fn node(&self, inode: u64) -> Result<Node> {
        let tx = self.database.begin_read().map_err(backend)?;
        self.node_at(&tx, inode)
    }

    pub(crate) fn node_at(&self, tx: &volume::kv::ReadTransaction, inode: u64) -> Result<Node> {
        if tx
            .open_table(STAGES)
            .map_err(backend)?
            .get(inode)
            .map_err(backend)?
            .is_some()
        {
            return Err(Error::Stale);
        }
        let table = tx.open_table(NODES).map_err(backend)?;
        let node = decode_node(
            table
                .get(inode)
                .map_err(backend)?
                .ok_or(Error::Stale)?
                .value(),
        )?;
        if node.attrs.inode != inode {
            return Err(corrupt("inode identity mismatch"));
        }
        if self.hidden_tree_node(tx, &node)? {
            return Err(Error::Stale);
        }
        Ok(node)
    }
    pub fn dataset_id(&self) -> DatasetId {
        self.dataset
    }
    pub fn getattr(&self, inode: u64) -> Result<FileAttributes> {
        let (tx, pending) = self.read_transaction_for_inode(inode)?;
        let (node, _) = self.projected_node_at(&tx, inode, pending)?;
        Ok(node.attrs)
    }
    pub fn parent(&self, inode: u64) -> Result<u64> {
        self.require_approval_healthy()?;
        let node = self.node(inode)?;
        if node.attrs.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok(node.parent)
    }
    pub fn readlink(&self, inode: u64) -> Result<String> {
        self.require_approval_healthy()?;
        let node = self.node(inode)?;
        if node.attrs.kind != FileKind::Symlink {
            return Err(Error::Invalid);
        }
        Ok(node.target)
    }

    pub(crate) fn finalize(&self, receipt: &PreparedReceipt) -> Result<()> {
        let object = CommittedObject {
            dataset_id: receipt.dataset_id,
            key: format!("filesystem/{}", receipt.operation_id.0),
            generation: 1,
            receipt: receipt.clone(),
        };
        self.blob
            .apply_decision(&OperationDecision::Committed(object))?;
        let tx = self.begin_write()?;
        tx.open_table(DECISIONS)
            .map_err(backend)?
            .remove(operation_key(receipt.dataset_id, receipt.operation_id).as_slice())
            .map_err(backend)?;
        tx.commit().map_err(uncertain)
    }

    pub fn reconcile(&self) -> Result<usize> {
        self.with_cow_barrier(crate::CowBarrierScope::Dataset, || {
            let _recovery = self
                .locks
                .recovery
                .try_write()
                .map_err(|_| Error::Resource)?;
            if self.lifecycle.stages_active.load(Ordering::Acquire) > 0 {
                return Err(Error::Resource);
            }
            self.recover_intents()?;
            self.recover_truncates()?;
            self.recover_stages()?;
            self.recover_trees()?;
            let mut cursor: Option<Vec<u8>> = None;
            let mut applied = 0;
            loop {
                let batch = {
                    let tx = self.database.begin_read().map_err(backend)?;
                    let table = tx.open_table(DECISIONS).map_err(backend)?;
                    tx.open_table(STAGES).map_err(backend)?;
                    tx.open_table(OBJECT_META).map_err(backend)?;
                    tx.open_table(PREPARING).map_err(backend)?;
                    tx.open_table(TRUNCATES).map_err(backend)?;
                    let lower = cursor
                        .as_deref()
                        .map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
                    let mut batch = Vec::new();
                    for row in table
                        .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
                        .map_err(backend)?
                        .take(128)
                    {
                        let (k, v) = row.map_err(backend)?;
                        batch.push((k.value().to_vec(), decode_receipt(v.value())?));
                    }
                    batch
                };
                if batch.is_empty() {
                    break;
                }
                for (key, receipt) in batch {
                    self.finalize(&receipt)?;
                    cursor = Some(key);
                    applied += 1;
                }
            }
            Ok(applied)
        })
    }

    pub fn scan_roots(
        &self,
        after: Option<[u8; 16]>,
        limit: usize,
    ) -> Result<Vec<([u8; 16], PreparedReceipt)>> {
        if limit == 0 || limit > 128 {
            return Err(Error::Invalid);
        }
        let tx = self.database.begin_read().map_err(backend)?;
        let table = tx.open_table(BLOCKS).map_err(backend)?;
        let lower = after.as_ref().map_or(std::ops::Bound::Unbounded, |k| {
            std::ops::Bound::Excluded(k.as_slice())
        });
        let mut result = Vec::with_capacity(limit);
        for row in table
            .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
            .map_err(backend)?
            .take(limit)
        {
            let (k, v) = row.map_err(backend)?;
            let key = k
                .value()
                .try_into()
                .map_err(|_| corrupt("invalid block key"))?;
            result.push((key, decode_receipt(v.value())?));
        }
        Ok(result)
    }
}
