use super::{
    Database, Error, Key, ReadOnlyTable, Result, Table, TableDefinition, Value,
    database::{TablePathCache, TablePaths, WRITE_SHARDS},
    encoding::{self, Registry},
    overlay_tx::OverlayWriter,
};
use crate::{CommitGuard, PageCursorIter, Scan, Snapshot, Transaction, budget::WriteCost};
use std::{
    cell::{Cell, RefCell, RefMut},
    ops::Bound,
    sync::Arc,
    time::Duration,
};

const NATIVE_WRITE_WAIT: Duration = Duration::from_secs(2);

pub trait RawKv {
    fn store_id(&self) -> [u8; 16];
    fn store_generation(&self) -> u64;
    fn get(&mut self, key: &[u8]) -> Result<Option<crate::Value>>;
    fn assert_absent(&mut self, key: &[u8]) -> Result<()>;
    fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()>;
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()>;
    fn delete(&mut self, key: &[u8]) -> Result<()>;
    fn scan_raw(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan>;
    fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>);
}

impl RawKv for OverlayWriter<'_> {
    fn store_id(&self) -> [u8; 16] {
        self.id()
    }
    fn store_generation(&self) -> u64 {
        self.generation()
    }
    fn get(&mut self, key: &[u8]) -> Result<Option<crate::Value>> {
        OverlayWriter::get(self, key)
    }
    fn assert_absent(&mut self, key: &[u8]) -> Result<()> {
        OverlayWriter::assert_absent(self, key)
    }
    fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()> {
        OverlayWriter::assert_eq(self, key, expected)
    }
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        OverlayWriter::put(self, key, value)
    }
    fn delete(&mut self, key: &[u8]) -> Result<()> {
        OverlayWriter::delete(self, key)
    }
    fn scan_raw(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        OverlayWriter::scan(self, &[], after, Bound::Unbounded, false, limit)
    }
    fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        OverlayWriter::attach_commit_guard(self, guard);
    }
}

impl RawKv for Transaction<'_> {
    fn store_id(&self) -> [u8; 16] {
        self.id()
    }
    fn store_generation(&self) -> u64 {
        self.generation()
    }
    fn get(&mut self, key: &[u8]) -> Result<Option<crate::Value>> {
        Transaction::get(self, key)
    }
    fn assert_absent(&mut self, key: &[u8]) -> Result<()> {
        if Transaction::get(self, key)?.is_some() {
            return Err(Error::Conflict("kv transaction precondition failed".into()));
        }
        Ok(())
    }
    fn assert_eq(&mut self, key: &[u8], expected: &[u8]) -> Result<()> {
        if Transaction::get(self, key)?.as_deref() != Some(expected) {
            return Err(Error::Conflict("kv transaction precondition failed".into()));
        }
        Ok(())
    }
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        Transaction::put(self, key, value)
    }
    fn delete(&mut self, key: &[u8]) -> Result<()> {
        Transaction::delete(self, key)
    }
    fn scan_raw(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        Transaction::scan(self, after, limit)
    }
    fn attach_commit_guard(&mut self, guard: Box<dyn CommitGuard>) {
        Transaction::attach_commit_guard(self, guard);
    }
}

pub(super) enum WriterBackend<'db> {
    Overlay(OverlayWriter<'db>),
    Native(Transaction<'db>),
}

impl WriterBackend<'_> {
    fn as_raw_kv_mut(&mut self) -> &mut dyn RawKv {
        match self {
            Self::Overlay(o) => o,
            Self::Native(t) => t,
        }
    }

    pub(super) fn get(&mut self, key: &[u8]) -> Result<Option<crate::Value>> {
        self.as_raw_kv_mut().get(key)
    }

    pub(super) fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.as_raw_kv_mut().put(key, value)
    }

    pub(super) fn delete(&mut self, key: &[u8]) -> Result<()> {
        self.as_raw_kv_mut().delete(key)
    }

    pub(super) fn scan(
        &mut self,
        prefix: &[u8],
        cursor: &[u8],
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Arc<Scan>> {
        match self {
            Self::Overlay(o) => o.scan(prefix, Some(cursor), opposite, reverse, limit),
            Self::Native(t) => {
                t.scan_prefix_bounded(prefix, Some(cursor), opposite, reverse, limit)
            }
        }
        .map(Arc::new)
    }

    pub(super) fn retain_bytes(&self, bytes: &[u8]) -> Result<crate::Value> {
        match self {
            Self::Overlay(o) => o.retain_bytes(bytes),
            Self::Native(t) => t.retain_bytes(bytes),
        }
    }

    fn write_budget(&self) -> (WriteCost, WriteCost) {
        match self {
            Self::Overlay(o) => (o.write_cost(), o.write_limit()),
            Self::Native(t) => (t.write_cost(), t.limits().write_limit()),
        }
    }

    fn read_registry(&mut self, key: &[u8]) -> Result<Option<Registry>> {
        match self {
            Self::Overlay(o) => o.get_with(key, Registry::decode),
            Self::Native(t) => t
                .get(key)?
                .map(|raw| Registry::decode(raw.as_slice()))
                .transpose(),
        }
    }

    fn read_shard_delta(&mut self, key: &[u8]) -> Result<i64> {
        match self {
            Self::Overlay(o) => Ok(o.get_with(key, encoding::decode_shard_delta)?.unwrap_or(0)),
            Self::Native(t) => match t.get(key)? {
                Some(raw) => encoding::decode_shard_delta(raw.as_slice()),
                None => Ok(0),
            },
        }
    }

    fn load_shard_deltas(&mut self, delta_prefix: &[u8]) -> Result<(i128, Vec<Vec<u8>>)> {
        match self {
            Self::Overlay(o) => o.load_shard_deltas(delta_prefix),
            Self::Native(t) => {
                if !t.may_contain_prefix(delta_prefix) {
                    return Ok((0, Vec::new()));
                }
                let mut sum = 0i128;
                let mut keys = Vec::new();
                PageCursorIter::from_fetcher(
                    delta_prefix,
                    WRITE_SHARDS,
                    |after: Option<&[u8]>, limit: usize| {
                        t.scan(Some(after.unwrap_or(delta_prefix)), limit)
                    },
                )
                .visit(|key, val| {
                    sum += encoding::decode_shard_delta(val)? as i128;
                    keys.push(key.to_vec());
                    Ok(())
                })?;
                Ok((sum, keys))
            }
        }
    }
}

pub(super) enum Source<'table, 'db> {
    Read(Arc<ReadContext>),
    Write(&'table RawWriter<'db>),
}

impl Source<'_, '_> {
    pub fn get(&self, key: &[u8]) -> Result<Option<crate::Value>> {
        match self {
            Self::Read(context) => context.snapshot.get(key),
            Self::Write(writer) => writer.transaction_ref()?.get(key),
        }
    }

    pub fn scan(
        &self,
        prefix: &[u8],
        cursor: &[u8],
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Arc<Scan>> {
        match self {
            Self::Read(context) => context
                .snapshot
                .scan_prefix_bounded(prefix, Some(cursor), opposite, reverse, limit)
                .map(Arc::new),
            Self::Write(writer) => writer
                .transaction_ref()?
                .scan(prefix, cursor, opposite, reverse, limit),
        }
    }

    pub fn retain(&self, bytes: &[u8]) -> Result<crate::Value> {
        match self {
            Self::Read(context) => context.snapshot.retain_bytes(bytes),
            Self::Write(writer) => writer.transaction_ref()?.retain_bytes(bytes),
        }
    }
}

pub struct ReadTransaction {
    context: Arc<ReadContext>,
}

pub(super) struct ReadContext {
    pub snapshot: Snapshot,
    pub namespace: Vec<u8>,
    table_paths: Option<TablePathCache>,
}

pub struct WriteTransaction<'db> {
    writer: Box<RawWriter<'db>>,
}

pub(super) struct RawWriter<'db> {
    pub backend: RefCell<WriterBackend<'db>>,
    pub namespace: Vec<u8>,
    pub tables: RefCell<Vec<TableState>>,
    policy: Option<Arc<dyn super::PublicationPolicy>>,
    pub failed: Cell<bool>,
    table_paths: Option<TablePathCache>,
    shard_idx: Option<usize>,
    // Drop backend before releasing write locks.
    #[allow(clippy::disallowed_types)]
    _shard_guard: Option<std::sync::MutexGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)]
    _shared_guard: Option<std::sync::RwLockReadGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)]
    _exclusive_guard: Option<std::sync::RwLockWriteGuard<'db, ()>>,
}

pub(super) struct TableState {
    pub name: String,
    pub prefix: Vec<u8>,
    pub registry_key: Vec<u8>,
    pub delta_prefix: Vec<u8>,
    pub stale_delta_keys: Vec<Vec<u8>>,
    pub initial_rows: u64,
    pub registry: Registry,
    pub dirty: bool,
    pub opened: bool,
}

impl Database {
    fn wrap_write<'db>(
        &self,
        backend: WriterBackend<'db>,
        shard_idx: Option<usize>,
        _shard_guard: Option<std::sync::MutexGuard<'db, ()>>,
        _shared_guard: Option<std::sync::RwLockReadGuard<'db, ()>>,
        _exclusive_guard: Option<std::sync::RwLockWriteGuard<'db, ()>>,
    ) -> WriteTransaction<'db> {
        WriteTransaction {
            writer: Box::new(RawWriter {
                policy: self.store.inner.admission_policy.get().cloned(),
                backend: RefCell::new(backend),
                namespace: self.namespace.clone(),
                tables: RefCell::new(Vec::new()),
                failed: Cell::new(false),
                table_paths: Some(self.table_paths.clone()),
                shard_idx,
                _shard_guard,
                _shared_guard,
                _exclusive_guard,
            }),
        }
    }

    pub fn read_from_snapshot(snapshot: Snapshot, namespace: &[u8]) -> Result<ReadTransaction> {
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot,
                namespace: encoding::namespace(namespace)?,
                table_paths: None,
            }),
        })
    }

    pub fn begin_read_at(&self, snapshot: Snapshot) -> Result<ReadTransaction> {
        if !snapshot.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "snapshot belongs to another native owner".into(),
            ));
        }
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot,
                namespace: self.namespace.clone(),
                table_paths: Some(self.table_paths.clone()),
            }),
        })
    }

    pub fn begin_read(&self) -> Result<ReadTransaction> {
        self.begin_read_at(self.store.snapshot()?)
    }

    pub fn begin_write_for(&self, shard_key: u64) -> Result<WriteTransaction<'_>> {
        self.begin_write_for_with_snapshot(shard_key, |_| Ok(()))
            .map(|(tx, ())| tx)
    }

    pub fn begin_write_for_with_snapshot<T>(
        &self,
        shard_key: u64,
        inspect: impl FnOnce(&Snapshot) -> Result<T>,
    ) -> Result<(WriteTransaction<'_>, T)> {
        let shared_guard = self
            .exclusive_lock
            .read()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let shard_idx = (shard_key.wrapping_mul(0x9e37_79b9_7f4a_7c15) as usize) % WRITE_SHARDS;
        let shard_guard = self.write_shards[shard_idx]
            .lock()
            .map_err(|_| Error::Conflict("native database shard write lock poisoned".into()))?;
        let overlay_guard = self.store.begin_overlay_write_wait(NATIVE_WRITE_WAIT)?;
        let snapshot = self.store.snapshot()?;
        let observed = inspect(&snapshot)?;
        let overlay = OverlayWriter::new(
            &self.store,
            snapshot,
            self.publisher.as_deref(),
            overlay_guard,
        )?;
        Ok((
            self.wrap_write(
                WriterBackend::Overlay(overlay),
                Some(shard_idx),
                Some(shard_guard),
                Some(shared_guard),
                None,
            ),
            observed,
        ))
    }

    pub fn begin_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .exclusive_lock
            .write()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let overlay_guard = self.store.begin_overlay_write_wait(NATIVE_WRITE_WAIT)?;
        let snapshot = self.store.snapshot()?;
        let overlay = OverlayWriter::new(
            &self.store,
            snapshot,
            self.publisher.as_deref(),
            overlay_guard,
        )?;
        Ok(self.wrap_write(
            WriterBackend::Overlay(overlay),
            None,
            None,
            None,
            Some(guard),
        ))
    }

    pub fn begin_native_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .exclusive_lock
            .write()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let tx = self.store.begin_write_wait(NATIVE_WRITE_WAIT)?;
        Ok(self.wrap_write(WriterBackend::Native(tx), None, None, None, Some(guard)))
    }

    pub fn adopt_native_write<'db>(&self, tx: Transaction<'db>) -> Result<WriteTransaction<'db>> {
        if !tx.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "native writer belongs to another owner".into(),
            ));
        }
        Ok(self.wrap_write(WriterBackend::Native(tx), None, None, None, None))
    }
}

impl ReadTransaction {
    pub fn native_snapshot(&self) -> &Snapshot {
        &self.context.snapshot
    }

    pub fn into_snapshot(self) -> Result<Snapshot> {
        Arc::try_unwrap(self.context)
            .map(|context| context.snapshot)
            .map_err(|_| Error::Conflict("typed read guards still retain the snapshot".into()))
    }

    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<ReadOnlyTable<K, V>> {
        let paths = TablePaths::resolve(
            self.context.table_paths.as_ref(),
            &self.context.namespace,
            definition.name(),
        )?;
        let registry = self
            .context
            .snapshot
            .get_with(&paths.registry_key, Registry::decode)?
            .ok_or_else(|| Error::corruption("native table does not exist"))?;
        registry.verify::<K, V>()?;
        let prefix = Arc::new(self.context.snapshot.retain_bytes(&paths.prefix)?);
        Ok(ReadOnlyTable::raw(
            self.context.clone(),
            Arc::clone(&paths.registry_key),
            prefix,
            Arc::clone(&paths.delta_prefix),
            registry,
        ))
    }
}

impl<'db> WriteTransaction<'db> {
    pub(super) fn guard_replacement(&self, image: contracts::storage::Replacement) -> Result<()> {
        let mut backend = self.writer.transaction_ref()?;
        self.writer.run_failable(|| {
            if let WriterBackend::Native(tx) = &mut *backend
                && let Some(expected) = tx.projection_image
            {
                if (expected.dataset, expected.previous, expected.next)
                    != (image.dataset, image.previous, image.next)
                {
                    return Err(Error::corruption(
                        "checkpoint differs from approved replacement",
                    ));
                }
            } else if let Some(policy) = self.writer.policy.as_ref() {
                let raw = backend.as_raw_kv_mut();
                if let Some(guard) = policy.enroll(raw.store_id(), image)? {
                    raw.attach_commit_guard(guard);
                }
            }
            Ok(())
        })
    }

    pub fn with_raw_kv<T>(&self, operation: impl FnOnce(&mut dyn RawKv) -> Result<T>) -> Result<T> {
        let mut backend = self.writer.transaction_ref()?;
        self.writer
            .run_failable(|| operation(backend.as_raw_kv_mut()))
    }

    pub fn with_native<T>(
        &self,
        operation: impl FnOnce(&mut Transaction<'db>) -> Result<T>,
    ) -> Result<T> {
        let mut backend = self.writer.transaction_ref()?;
        let WriterBackend::Native(transaction) = &mut *backend else {
            return Err(Error::InvalidArgument(
                "with_native requires Database::begin_native_write or adopt_native_write".into(),
            ));
        };
        self.writer.run_failable(|| operation(transaction))
    }

    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<'_, K, V>,
    ) -> Result<Table<'_, 'db, K, V>> {
        let index = self.writer.open::<K, V>(definition.name())?;
        Ok(Table::raw(&self.writer, index))
    }

    pub fn commit_checked(self) -> Result<bool> {
        self.writer.commit_checked()
    }

    pub fn commit(self) -> Result<()> {
        if self.writer.commit_checked()? {
            Ok(())
        } else {
            Err(Error::Conflict("kv transaction precondition failed".into()))
        }
    }

    pub fn into_staged_native(self) -> Result<Transaction<'db>> {
        self.writer.into_staged_native()
    }

    pub fn native_commit_budget(&self) -> Result<(WriteCost, WriteCost)> {
        let backend = self.writer.transaction_ref()?;
        let tables =
            self.writer.tables.try_borrow().map_err(|_| {
                Error::ResourceExhausted("native table registry is borrowed".into())
            })?;
        let registries =
            tables
                .iter()
                .filter(|state| state.dirty)
                .fold(WriteCost::default(), |cost, state| {
                    let delta_bytes: usize = state.stale_delta_keys.iter().map(Vec::len).sum();
                    cost + WriteCost {
                        operations: 1 + state.stale_delta_keys.len(),
                        bytes: state.registry_key.len()
                            + state.registry.encoded_len()
                            + delta_bytes,
                    }
                });
        let (used, limit) = backend.write_budget();
        Ok((used + registries, limit))
    }
}

impl<'db> RawWriter<'db> {
    fn run_failable<T>(&self, f: impl FnOnce() -> Result<T>) -> Result<T> {
        struct PanicFence<'a>(&'a Cell<bool>, bool);
        impl Drop for PanicFence<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.set(true);
                }
            }
        }
        let mut fence = PanicFence(&self.failed, true);
        let result = f();
        fence.1 = result.is_err();
        result
    }

    fn stage_dirty_registries(
        backend: &mut WriterBackend<'_>,
        tables: &[TableState],
    ) -> Result<()> {
        for state in tables {
            if state.dirty {
                let encoded = state.registry.encode()?;
                backend.put(&state.registry_key, &encoded)?;
                for delta_key in &state.stale_delta_keys {
                    backend.delete(delta_key)?;
                }
            }
        }
        Ok(())
    }

    fn stage_sharded_row_deltas(
        backend: &mut WriterBackend<'_>,
        tables: &[TableState],
        shard_idx: usize,
    ) -> Result<()> {
        for state in tables {
            let delta = state.registry.rows as i128 - state.initial_rows as i128;
            if delta == 0 {
                continue;
            }
            let delta_key = encoding::shard_delta_key(&state.delta_prefix, shard_idx);
            let prev = backend.read_shard_delta(&delta_key)?;
            let next = (prev as i128)
                .checked_add(delta)
                .and_then(|v| i64::try_from(v).ok())
                .ok_or_else(|| Error::corruption("native shard row count overflow"))?;
            if next == 0 {
                backend.delete(&delta_key)?;
            } else {
                backend.put(&delta_key, &next.to_be_bytes())?;
            }
        }
        Ok(())
    }

    fn commit_checked(self) -> Result<bool> {
        let Self {
            backend,
            tables,
            failed,
            shard_idx,
            _shard_guard,
            _shared_guard,
            _exclusive_guard,
            ..
        } = self;
        let mut backend = backend.into_inner();
        let tables = tables.into_inner();
        if failed.get() {
            if let WriterBackend::Native(tx) = backend {
                tx.abort()?;
            }
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        if let Some(shard_idx) = shard_idx {
            Self::stage_sharded_row_deltas(&mut backend, &tables, shard_idx)?;
        } else {
            Self::stage_dirty_registries(&mut backend, &tables)?;
        }
        let committed = match backend {
            WriterBackend::Overlay(overlay) => overlay.commit()?,
            WriterBackend::Native(tx) => {
                tx.commit()?;
                true
            }
        };
        drop(_shard_guard);
        drop(_shared_guard);
        drop(_exclusive_guard);
        Ok(committed)
    }

    fn into_staged_native(self) -> Result<Transaction<'db>> {
        let mut backend = self.backend.into_inner();
        if !matches!(backend, WriterBackend::Native(_)) {
            return Err(Error::InvalidArgument(
                "into_staged_native requires Database::begin_native_write or adopt_native_write"
                    .into(),
            ));
        }
        if self.failed.get() {
            if let WriterBackend::Native(tx) = backend {
                tx.abort()?;
            }
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        let tables = self.tables.into_inner();
        Self::stage_dirty_registries(&mut backend, &tables)?;
        match backend {
            WriterBackend::Native(tx) => Ok(tx),
            WriterBackend::Overlay(_) => unreachable!(),
        }
    }

    pub fn transaction_ref(&self) -> Result<RefMut<'_, WriterBackend<'db>>> {
        if self.failed.get() {
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        self.backend.try_borrow_mut().map_err(|_| {
            Error::ResourceExhausted("native table transaction is already borrowed".into())
        })
    }

    fn open<K: Key + 'static, V: Value + 'static>(&self, name: &str) -> Result<usize> {
        let mut tables = self
            .tables
            .try_borrow_mut()
            .map_err(|_| Error::ResourceExhausted("native table registry is borrowed".into()))?;
        if let Some((index, state)) = tables
            .iter_mut()
            .enumerate()
            .find(|(_, state)| state.name == name)
        {
            state.registry.verify::<K, V>()?;
            if state.opened {
                return Err(Error::Conflict(
                    "native table is already open for writing".into(),
                ));
            }
            state.opened = true;
            return Ok(index);
        }
        if tables.len() >= encoding::MAX_TABLES {
            return Err(Error::ResourceExhausted(
                "native transaction table limit reached".into(),
            ));
        }
        let mut backend = self.transaction_ref()?;
        let paths = TablePaths::resolve(self.table_paths.as_ref(), &self.namespace, name)?;
        let registry_key = (*paths.registry_key).clone();
        let prefix = (*paths.prefix).clone();
        let delta_prefix = (*paths.delta_prefix).clone();
        let (registry, stale_delta_keys) =
            if let Some(mut registry) = backend.read_registry(&registry_key)? {
                registry.verify::<K, V>()?;
                let (delta_sum, stale_delta_keys) = backend.load_shard_deltas(&delta_prefix)?;
                registry.rows = encoding::combine_row_count(registry.rows, delta_sum)?;
                (registry, stale_delta_keys)
            } else {
                let registry = Registry::new::<K, V>()?;
                let encoded = registry.encode()?;
                backend.put(&registry_key, &encoded)?;
                (registry, Vec::new())
            };
        let index = tables.len();
        tables.push(TableState {
            name: name.to_owned(),
            prefix,
            registry_key,
            delta_prefix,
            stale_delta_keys,
            initial_rows: registry.rows,
            registry,
            dirty: false,
            opened: true,
        });
        Ok(index)
    }
}
