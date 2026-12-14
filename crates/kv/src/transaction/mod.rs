mod backend;
mod counter;
mod overlay_tx;

use crate::{
    Database, Error, Key, Result, TableDefinition, Value,
    database::{TablePathCache, TablePaths, WRITE_SHARDS},
    encoding::{self, Registry},
    table::{ReadOnlyTable, Table},
};
pub use backend::RawKv;
pub(crate) use backend::Source;
#[cfg(test)]
pub(crate) use backend::source_scan_calls;
use backend::{CallbackGuard, KvWriteOps, WriterBackend};
pub use counter::{
    check_guarded_u64_delta_preflight, clear_guarded_counter_failures,
    inject_next_guarded_counter_failure, stage_guarded_u64_delta,
};
use overlay_tx::OverlayWriter;
pub(crate) use overlay_tx::ScanBatch;
use std::{
    cell::{Cell, RefCell, RefMut},
    sync::Arc,
    time::Duration,
};
use volume::budget::WriteCost;

const NATIVE_WRITE_WAIT: Duration = Duration::from_secs(2);

pub struct ReadTransaction {
    context: Arc<ReadContext>,
}

pub(crate) struct ReadContext {
    pub snapshot: volume::Snapshot,
    pub namespace: Vec<u8>,
    table_paths: Option<TablePathCache>,
}

pub struct WriteTransaction<'db> {
    writer: Box<RawWriter<'db>>,
}

pub(crate) struct RawWriter<'db> {
    pub backend: RefCell<WriterBackend<'db>>,
    pub namespace: Vec<u8>,
    pub tables: RefCell<Vec<TableState>>,
    pub failed: Cell<bool>,
    table_paths: Option<TablePathCache>,
    shard_idx: Option<usize>,
    // Drop the writer backend and guards before releasing exclusive/shard write locks.
    #[allow(clippy::disallowed_types)]
    _shard_guard: Option<std::sync::MutexGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Held across transaction lifetime until backend drops.
    _shared_guard: Option<std::sync::RwLockReadGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Held across exclusive CoW transaction until drop.
    _exclusive_guard: Option<std::sync::RwLockWriteGuard<'db, ()>>,
}

struct WriterParts<'db> {
    backend: WriterBackend<'db>,
    namespace: Vec<u8>,
    table_paths: Option<TablePathCache>,
    shard_idx: Option<usize>,
    #[allow(clippy::disallowed_types)] // Shard write lock guard transferred to RawWriter.
    shard_guard: Option<std::sync::MutexGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Shared CoW lock guard transferred to RawWriter.
    shared_guard: Option<std::sync::RwLockReadGuard<'db, ()>>,
    #[allow(clippy::disallowed_types)] // Exclusive CoW lock guard transferred to RawWriter.
    exclusive_guard: Option<std::sync::RwLockWriteGuard<'db, ()>>,
}

pub(crate) struct TableState {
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
    /// Read an already admitted immutable root, including during exclusive maintenance.
    /// Opening typed tables still verifies their persisted registries and codecs.
    pub fn read_from_snapshot(
        snapshot: volume::Snapshot,
        namespace: &[u8],
    ) -> Result<ReadTransaction> {
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot,
                namespace: encoding::namespace(namespace)?,
                table_paths: None,
            }),
        })
    }

    /// Consume one already-admitted view from this exact native owner, without cloning its permit.
    pub fn begin_read_at(&self, snapshot: volume::Snapshot) -> Result<ReadTransaction> {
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
        Ok(ReadTransaction {
            context: Arc::new(ReadContext {
                snapshot: self.store.snapshot()?,
                namespace: self.namespace.clone(),
                table_paths: Some(self.table_paths.clone()),
            }),
        })
    }

    /// Begin a sharded WAL-backed KV write transaction (`Store::commit_kv_ops` on commit).
    /// Disjoint `shard_key` values run concurrently over `OverlayWal` without global contention.
    pub fn begin_write_for(&self, shard_key: u64) -> Result<WriteTransaction<'_>> {
        self.begin_write_for_with_snapshot(shard_key, |_| Ok(()))
            .map(|(tx, ())| tx)
    }

    /// Inspect the exact starting snapshot under the shard and overlay writer guards.
    pub fn begin_write_for_with_snapshot<T>(
        &self,
        shard_key: u64,
        inspect: impl FnOnce(&volume::Snapshot) -> Result<T>,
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
        let overlay = OverlayWriter::new(&self.store, snapshot, overlay_guard)?;
        Ok((
            WriteTransaction {
                writer: Box::new(RawWriter::new(WriterParts {
                    backend: WriterBackend::Overlay(overlay),
                    namespace: self.namespace.clone(),
                    table_paths: Some(self.table_paths.clone()),
                    shard_idx: Some(shard_idx),
                    shard_guard: Some(shard_guard),
                    shared_guard: Some(shared_guard),
                    exclusive_guard: None,
                })),
            },
            observed,
        ))
    }

    /// Begin a WAL-backed KV write transaction (`Store::commit_kv_ops` on commit).
    pub fn begin_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .exclusive_lock
            .write()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let overlay_guard = self.store.begin_overlay_write_wait(NATIVE_WRITE_WAIT)?;
        let snapshot = self.store.snapshot()?;
        let overlay = OverlayWriter::new(&self.store, snapshot, overlay_guard)?;
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Overlay(overlay),
                namespace: self.namespace.clone(),
                table_paths: Some(self.table_paths.clone()),
                shard_idx: None,
                shard_guard: None,
                shared_guard: None,
                exclusive_guard: Some(guard),
            })),
        })
    }

    /// Begin a physical CoW `volume::Transaction` for callers composing with `NativeBlob`
    /// (`with_native`, `into_staged_native`, `native_commit_budget`).
    pub fn begin_native_write(&self) -> Result<WriteTransaction<'_>> {
        let guard = self
            .exclusive_lock
            .write()
            .map_err(|_| Error::Conflict("native database write lock poisoned".into()))?;
        let tx = self.store.begin_write_wait(NATIVE_WRITE_WAIT)?;
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Native(tx),
                namespace: self.namespace.clone(),
                table_paths: Some(self.table_paths.clone()),
                shard_idx: None,
                shard_guard: None,
                shared_guard: None,
                exclusive_guard: Some(guard),
            })),
        })
    }

    /// Start typed staging in this namespace using the same admitted native writer.
    pub fn adopt_native_write<'db>(
        &self,
        tx: volume::Transaction<'db>,
    ) -> Result<WriteTransaction<'db>> {
        if !tx.belongs_to(&self.store) {
            return Err(Error::InvalidArgument(
                "native writer belongs to another owner".into(),
            ));
        }
        Ok(WriteTransaction {
            writer: Box::new(RawWriter::new(WriterParts {
                backend: WriterBackend::Native(tx),
                namespace: self.namespace.clone(),
                table_paths: Some(self.table_paths.clone()),
                shard_idx: None,
                shard_guard: None,
                shared_guard: None,
                exclusive_guard: None,
            })),
        })
    }
}

impl ReadTransaction {
    pub fn native_snapshot(&self) -> &volume::Snapshot {
        &self.context.snapshot
    }

    /// All typed tables/ranges must drop before returning the one owned view to a body reader.
    pub fn into_snapshot(self) -> Result<volume::Snapshot> {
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
        // Authoritative per-view check: the registry read covers CoW root and WAL overlay.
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
    /// Execute a raw KV mutation callback over either `OverlayWriter` (`begin_write` /
    /// `begin_write_for`) or `volume::Transaction` (`begin_native_write`).
    pub fn with_raw_kv<T>(&self, operation: impl FnOnce(&mut dyn RawKv) -> Result<T>) -> Result<T> {
        let mut backend = self.writer.transaction_ref()?;
        let mut callback = CallbackGuard {
            failed: &self.writer.failed,
            armed: true,
        };
        let result = operation(backend.as_raw_kv_mut());
        callback.armed = result.is_err();
        result
    }

    /// Trusted native-pool participants only. Do not mutate this facade's table keys
    /// directly or wait for client input; table registry row counts are maintained here.
    pub fn with_native<T>(
        &self,
        operation: impl FnOnce(&mut volume::Transaction<'db>) -> Result<T>,
    ) -> Result<T> {
        let mut backend = self.writer.transaction_ref()?;
        let WriterBackend::Native(transaction) = &mut *backend else {
            return Err(Error::InvalidArgument(
                "with_native requires Database::begin_native_write or adopt_native_write".into(),
            ));
        };
        let mut callback = CallbackGuard {
            failed: &self.writer.failed,
            armed: true,
        };
        let result = operation(transaction);
        callback.armed = result.is_err();
        result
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
        self.writer.commit()
    }

    /// Stage dirty table registries and return the writer without publishing its root.
    pub fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        self.writer.into_staged_native()
    }

    /// Logical charges at this point plus the registry puts deferred to commit.
    /// This budget does not estimate physical COW pages or temporary allocations.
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
    fn new(parts: WriterParts<'db>) -> Self {
        Self {
            backend: RefCell::new(parts.backend),
            namespace: parts.namespace,
            tables: RefCell::new(Vec::new()),
            failed: Cell::new(false),
            table_paths: parts.table_paths,
            shard_idx: parts.shard_idx,
            _shard_guard: parts.shard_guard,
            _shared_guard: parts.shared_guard,
            _exclusive_guard: parts.exclusive_guard,
        }
    }

    fn stage_dirty_registries(backend: &mut dyn KvWriteOps, tables: &[TableState]) -> Result<()> {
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
        backend: &mut dyn KvWriteOps,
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
            return backend.abort_failed().map(|()| false);
        }
        if let Some(shard_idx) = shard_idx {
            Self::stage_sharded_row_deltas(&mut *backend, &tables, shard_idx)?;
        } else {
            Self::stage_dirty_registries(&mut *backend, &tables)?;
        }
        let committed = backend.commit_backend_checked()?;
        drop(_shard_guard);
        drop(_shared_guard);
        drop(_exclusive_guard);
        Ok(committed)
    }

    fn commit(self) -> Result<()> {
        if self.commit_checked()? {
            Ok(())
        } else {
            Err(Error::Conflict("kv transaction precondition failed".into()))
        }
    }

    fn into_staged_native(self) -> Result<volume::Transaction<'db>> {
        let WriterBackend::Native(mut transaction) = self.backend.into_inner() else {
            return Err(Error::InvalidArgument(
                "into_staged_native requires Database::begin_native_write or adopt_native_write"
                    .into(),
            ));
        };
        if self.failed.get() {
            transaction.abort()?;
            return Err(Error::Conflict("native facade transaction failed".into()));
        }
        let tables = self.tables.into_inner();
        Self::stage_dirty_registries(&mut transaction, &tables)?;
        Ok(transaction)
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
