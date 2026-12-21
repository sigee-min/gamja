//! Sharded epoch-validated table schema catalog, DDL lock, and schema lookup operations.

use super::ddl::lifecycle::{check_visible, dropping_key};
use super::registry::{WRITE_LOCK_SHARDS, write_lock_shard_index};
use crate::{
    engine::{TableEngine, store_io, write_tx::TableWriteTx},
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{TableConflict, TableGeneration, TableId, TableName, TableSchema, decode_table_schema},
};
use model::{CachePadded, Error, Result, cache::ShardedCache};
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

// Evicted entries reload from the caller's snapshot.
const CATALOG_CAPACITY: usize = 4096;

#[derive(Clone)]
struct CachedTableSchema {
    schema: Arc<TableSchema>,
    digest: Option<blake3::Hash>,
    verified_snap_gen: u64,
    tree_verified: bool,
    ddl_epoch: u64,
}

// A follower can receive an overlay revision without advancing its tree
// generation or entering this handle's DDL lock. Validate the actual frame.
fn schema_digest(schema: &TableSchema) -> Option<blake3::Hash> {
    contracts::table::encode_table_schema(schema)
        .ok()
        .map(|bytes| blake3::hash(&bytes))
}

/// Bound standalone lookups before they can exhaust read views during a
/// hot-table burst. The counter lock is never held during snapshot I/O.
#[derive(Default)]
struct LookupGate {
    active: Mutex<usize>,
    available: Condvar,
}

struct LookupPermit<'a>(&'a LookupGate);

impl LookupGate {
    fn acquire(&self, limit: usize) -> LookupPermit<'_> {
        let mut active = self.active.lock();
        self.available
            .wait_while(&mut active, |count| *count >= limit);
        *active += 1;
        LookupPermit(self)
    }
}

impl Drop for LookupPermit<'_> {
    fn drop(&mut self) {
        *self.0.active.lock() -= 1;
        self.0.available.notify_one();
    }
}

/// Cohesive schema catalog subsystem: bounded schema cache, DDL serialization lock,
/// and epoch/generation validation state.
#[derive(Clone)]
pub(super) struct SchemaCatalog {
    schemas: Arc<ShardedCache<TableId, CachedTableSchema>>,
    lookup_gates: Arc<[CachePadded<LookupGate>; WRITE_LOCK_SHARDS]>,
    ddl_lock: Arc<Mutex<()>>,
    ddl_epoch: Arc<CachePadded<AtomicU64>>,
    ddl_gen: Arc<CachePadded<AtomicU64>>,
    coverage_start: Arc<CachePadded<AtomicU64>>,
    known_gen: Arc<CachePadded<AtomicU64>>,
}

impl SchemaCatalog {
    pub(super) fn new() -> Self {
        Self {
            schemas: Arc::new(ShardedCache::new(CATALOG_CAPACITY)),
            lookup_gates: Arc::new(std::array::from_fn(|_| {
                CachePadded::new(LookupGate::default())
            })),
            ddl_lock: Arc::new(Mutex::new(())),
            ddl_epoch: Arc::new(CachePadded::new(AtomicU64::new(0))),
            ddl_gen: Arc::new(CachePadded::new(AtomicU64::new(0))),
            coverage_start: Arc::new(CachePadded::new(AtomicU64::new(0))),
            known_gen: Arc::new(CachePadded::new(AtomicU64::new(0))),
        }
    }

    #[inline]
    pub(super) fn lock_ddl(&self) -> MutexGuard<'_, ()> {
        self.ddl_lock.lock()
    }

    pub(super) fn peek_is_platform(&self, table_id: TableId) -> bool {
        self.schemas
            .get(&table_id)
            .is_some_and(|entry| entry.schema.is_platform_managed())
    }

    pub(super) fn record_upserted(&self, schema: &TableSchema, commit_gen: u64) {
        let arc = Arc::new(schema.clone());
        self.ddl_gen.fetch_max(commit_gen, Ordering::AcqRel);
        let ddl_epoch = self
            .ddl_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        self.schemas.insert(
            schema.id,
            CachedTableSchema {
                schema: arc,
                digest: schema_digest(schema),
                verified_snap_gen: commit_gen,
                // A replicated commit may still be in the overlay.
                tree_verified: false,
                ddl_epoch,
            },
        );
        // Advance `known_gen` last so concurrent callers observing `commit_gen` via
        // Acquire-load of `known_gen` are guaranteed to observe the bumped `ddl_epoch`
        // and updated `schemas` map.
        self.known_gen.fetch_max(commit_gen, Ordering::AcqRel);
    }

    pub(super) fn begin_delete(&self, table_id: TableId) {
        // Bump DDL epoch and clear cached schema before committing deletion so
        // concurrent readers/writers cannot re-populate a stale cache entry across commit.
        self.ddl_epoch.fetch_add(1, Ordering::AcqRel);
        self.schemas.remove(&table_id);
    }

    pub(super) fn finish_delete(&self, table_id: TableId, commit_gen: u64) {
        // Advance `ddl_gen` and `ddl_epoch` and evict cached entries before advancing
        // `known_gen` so no caller observing `known_gen >= commit_gen` can hit a stale
        // pre-delete entry inserted during the commit window.
        self.ddl_gen.fetch_max(commit_gen, Ordering::AcqRel);
        self.ddl_epoch.fetch_add(1, Ordering::AcqRel);
        self.schemas.remove(&table_id);
        self.known_gen.fetch_max(commit_gen, Ordering::AcqRel);
    }

    /// Only an owned CoW commit proves that the tree advanced without DDL.
    pub(super) fn note_local_cow_commit(&self, pre_gen: u64, commit_gen: u64) {
        let known = self.known_gen.load(Ordering::Acquire);
        if known.max(pre_gen).checked_add(1) != Some(commit_gen) {
            return;
        }
        // A cold catalog or a gap starts a new interval. Publish its lower bound
        // first so even late refills from historical snapshots cannot bridge it.
        if pre_gen > known {
            self.coverage_start.fetch_max(pre_gen, Ordering::AcqRel);
        }
        self.known_gen.fetch_max(commit_gen, Ordering::AcqRel);
    }

    fn lookup_entry(
        &self,
        snap_gen: u64,
        table_id: TableId,
    ) -> (u64, Option<CachedTableSchema>, Option<CachedTableSchema>) {
        // Acquire-load `known_gen` before `ddl_epoch` and `schemas` to pair with the
        // Release order in `record_upserted` / `finish_delete`.
        let known_gen = self.known_gen.load(Ordering::Acquire);
        let ddl_epoch = self.ddl_epoch.load(Ordering::Acquire);
        if let Some(entry) = self.schemas.get(&table_id) {
            if entry.ddl_epoch == ddl_epoch
                && snap_gen >= entry.verified_snap_gen
                && (snap_gen == entry.verified_snap_gen
                    || (snap_gen <= known_gen
                        && entry.verified_snap_gen >= self.coverage_start.load(Ordering::Acquire)))
            {
                return (ddl_epoch, None, Some(entry));
            }
            return (ddl_epoch, Some(entry), None);
        }
        (ddl_epoch, None, None)
    }

    fn evict_on_not_found(
        &self,
        table_id: TableId,
        snap_gen: u64,
        cached: Option<CachedTableSchema>,
    ) {
        // Only evict when the snapshot is at least as new as the cached entry;
        // historical `as_of` snapshots before `create_table` must not evict live schemas.
        if cached.is_some_and(|entry| snap_gen >= entry.verified_snap_gen) {
            let _ = self.schemas.try_update_entry(table_id, |slot| {
                if slot
                    .as_ref()
                    .is_some_and(|entry| snap_gen >= entry.verified_snap_gen)
                {
                    *slot = None;
                    Ok(())
                } else {
                    Err(())
                }
            });
        }
    }

    fn is_live_epoch(&self, snap_gen: u64, ddl_epoch: u64) -> bool {
        self.ddl_epoch.load(Ordering::Acquire) == ddl_epoch
            && snap_gen >= self.ddl_gen.load(Ordering::Acquire)
    }

    fn populate_live_epoch(
        &self,
        table_id: TableId,
        snap_gen: u64,
        ddl_epoch: u64,
        schema: &Arc<TableSchema>,
        tree_verified: bool,
    ) {
        let digest = schema_digest(schema);
        // At equal generation only certify the existing Arc, never replace a winner.
        let _ = self.schemas.try_update_entry(table_id, |slot| {
            if !self.is_live_epoch(snap_gen, ddl_epoch) {
                return Err(());
            }
            if let Some(cur) = slot.as_mut() {
                if cur.verified_snap_gen > snap_gen {
                    return Err(());
                }
                if cur.ddl_epoch == ddl_epoch && cur.verified_snap_gen == snap_gen {
                    if tree_verified && Arc::ptr_eq(&cur.schema, schema) {
                        cur.tree_verified = true;
                        return Ok(());
                    }
                    return Err(());
                }
            }
            *slot = Some(CachedTableSchema {
                digest,
                schema: Arc::clone(schema),
                verified_snap_gen: snap_gen,
                tree_verified,
                ddl_epoch,
            });
            Ok(())
        });
    }

    fn read_schema(snap: &volume::Snapshot, table_id: TableId) -> Result<Option<TableSchema>> {
        snap.get_with(&keys::meta_key(table_id, b"schema")?, decode_table_schema)
    }

    // Only an exact frame match proves ownership and index configuration
    // across peer overlay writes.
    pub(super) fn verified_schema(
        &self,
        id: TableId,
        digest: Option<blake3::Hash>,
    ) -> Option<Arc<TableSchema>> {
        let digest = digest?;
        let entry = self.schemas.get(&id)?;
        (entry.digest == Some(digest)).then_some(entry.schema)
    }

    fn lookup_schema(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
        tx: Option<&TableWriteTx>,
        bridge: &super::bridge::BridgeSlot,
    ) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        check_visible(snap, table_id)?;
        let snap_gen = snap.generation();
        let (ddl_epoch, cached, hit) = self.lookup_entry(snap_gen, table_id);
        let key = keys::meta_key(table_id, b"schema")?;
        let hit = hit.filter(|entry| !entry.schema.is_platform_managed());
        // Replicated lookups validate the snapshot frame once, even on hits:
        // peer publications do not participate in this catalog's DDL epoch.
        // Only standalone lookups can certify and reuse an immutable tree hit.
        let from_tree = bridge.is_standalone()
            && tx.is_none_or(|tx| !tx.staged.contains_key(&key))
            && snap.key_uses_tree(&key)?;
        if let Some(entry) = &hit
            && from_tree
            && entry.tree_verified
            && entry.verified_snap_gen == snap_gen
        {
            return Ok(Arc::clone(&entry.schema));
        }
        let resolve = |raw: &[u8]| -> Result<_> {
            if let Some(entry) = hit
                && entry.digest == Some(blake3::hash(raw))
            {
                if from_tree {
                    self.populate_live_epoch(table_id, snap_gen, ddl_epoch, &entry.schema, true);
                }
                return Ok(entry.schema);
            }
            let schema = Arc::new(decode_table_schema(raw)?);
            self.populate_live_epoch(table_id, snap_gen, ddl_epoch, &schema, from_tree);
            Ok(schema)
        };
        let schema = match tx {
            Some(tx) => tx.with_value(&key, resolve)?,
            None => snap.get_with(&key, resolve)?,
        };
        schema.ok_or_else(|| {
            // Absent keys never invoke the value callback.
            self.evict_on_not_found(table_id, snap_gen, cached);
            Error::NotFound
        })
    }
}

const TABLE_DIRECTORY_TAG: &[u8] = b"tables/";

pub(super) fn table_directory_prefix() -> Result<Vec<u8>> {
    keys::global_meta_key(TABLE_DIRECTORY_TAG)
}

pub(super) fn global_table_id_key(table_id: TableId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(15);
    suffix.extend_from_slice(TABLE_DIRECTORY_TAG);
    suffix.extend_from_slice(&table_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}

pub(crate) fn global_table_name_key(name: &str) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(12 + name.len());
    suffix.extend_from_slice(b"table_names/");
    suffix.extend_from_slice(name.as_bytes());
    keys::global_meta_key(&suffix)
}

pub(super) fn bound_table_id(snap: &volume::Snapshot, name: &str) -> Result<TableId> {
    snap.get_with(&global_table_name_key(name)?, decode_name_binding)?
        .ok_or(Error::NotFound)
}

fn decode_name_binding(raw: &[u8]) -> Result<TableId> {
    if raw.len() != 8 {
        return Err(Error::corruption("invalid table_name id pointer"));
    }
    let id = TableId(model::binary::read_u64_be(raw)?);
    id.validate()?;
    Ok(id)
}

pub(crate) fn global_table_generation_key(table_id: TableId) -> Result<Vec<u8>> {
    let mut suffix = Vec::with_capacity(26);
    suffix.extend_from_slice(b"table_generations/");
    suffix.extend_from_slice(&table_id.get().to_be_bytes());
    keys::global_meta_key(&suffix)
}

impl TableEngine {
    /// Looks up a table schema by `TableId` (cached in memory, verified against `volume::Snapshot`).
    pub fn get_table_schema(&self, table_id: TableId) -> Result<Arc<TableSchema>> {
        table_id.validate()?;
        // Writers prepare before joining the combiner. Leave half the read
        // budget for transactions and other readers during a same-shard burst.
        // Callers borrowing a transaction snapshot never wait on this gate.
        let limit = (self.store.limits().max_read_views / 2).max(1);
        let _permit =
            self.schema_catalog.lookup_gates[write_lock_shard_index(table_id)].acquire(limit);
        let snap = self.store.snapshot()?;
        self.get_table_schema_from_snap(&snap, table_id)
    }

    pub(crate) fn verify_schema_fence(&self, schema: &TableSchema) -> Result<()> {
        if self.schema_fences.is_empty() {
            return Ok(());
        }
        let Some((_, expected)) = self.schema_fences.iter().find(|(tid, _)| *tid == schema.id)
        else {
            return Err(Error::Conflict(
                format!(
                    "table '{}' ({}) is not in the authorized schema fence set",
                    schema.name, schema.id.0
                )
                .into(),
            ));
        };
        let actual = schema.incarnation_fingerprint();
        if actual != *expected {
            return Err(contracts::table::schema_incarnation_mismatch(
                &schema.name,
                schema.id,
                *expected,
                actual,
            ));
        }
        Ok(())
    }

    // Replicated DDL can change the overlay without advancing the tree generation
    // or the follower's local DDL epoch. A cache hit cannot authorize a point read.
    pub(super) fn point_read_schema(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<TableSchema> {
        check_visible(snap, table_id)?;
        let schema = SchemaCatalog::read_schema(snap, table_id)?.ok_or(Error::NotFound)?;
        self.verify_schema_fence(&schema)?;
        Ok(schema)
    }

    pub(super) fn validate_plan(
        &self,
        snap: &volume::Snapshot,
        prepared: &TableSchema,
    ) -> Result<()> {
        if self.point_read_schema(snap, prepared.id)? != *prepared {
            return Err(Error::conflict("table schema changed after preparation"));
        }
        Ok(())
    }

    pub(crate) fn get_table_schema_from_snap(
        &self,
        snap: &volume::Snapshot,
        table_id: TableId,
    ) -> Result<Arc<TableSchema>> {
        let schema = self
            .schema_catalog
            .lookup_schema(snap, table_id, None, &self.bridge)?;
        self.verify_schema_fence(&schema)?;
        Ok(schema)
    }

    pub(super) fn prepared_write_schema(
        &self,
        tx: &TableWriteTx,
        prepared: &TableSchema,
    ) -> Result<Arc<TableSchema>> {
        let schema = self.get_table_schema_for_write(tx, prepared.id)?;
        if *schema != *prepared {
            return Err(Error::Conflict("table schema changed before write".into()));
        }
        Ok(schema)
    }

    pub(crate) fn get_table_schema_for_write(
        &self,
        tx: &TableWriteTx,
        table_id: TableId,
    ) -> Result<Arc<TableSchema>> {
        let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        let schema = self
            .schema_catalog
            .lookup_schema(snap, table_id, Some(tx), &self.bridge)?;
        self.verify_schema_fence(&schema)?;
        Ok(schema)
    }

    /// Looks up the catalog generation metadata for `table_id`, if recorded.
    pub fn get_table_generation(&self, table_id: TableId) -> Result<Option<TableGeneration>> {
        table_id.validate()?;
        let snap = self.store.snapshot()?;
        check_visible(&snap, table_id)?;
        snap.get_with(
            &global_table_generation_key(table_id)?,
            TableGeneration::decode,
        )
    }

    /// Looks up a table schema by validated `TableName` on `main`.
    pub fn get_table_schema_by_name(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        self.resolve_name(&self.store.snapshot()?, name)
    }

    // Hidden generations share the same schema name. Only the directory pointer
    // in this snapshot identifies the active generation, including peer swaps.
    fn resolve_name(&self, snap: &volume::Snapshot, name: &TableName) -> Result<Arc<TableSchema>> {
        super::ddl::publication::check_name(snap, name.as_str())?;
        let id = bound_table_id(snap, name.as_str())?;
        let schema = self.point_read_schema(snap, id)?;
        if schema.id != id || schema.name != name.as_str() {
            return Err(Error::corruption(
                "table name binding disagrees with schema",
            ));
        }
        Ok(Arc::new(schema))
    }

    /// Looks up a table schema by validated `TableName` respecting a branch / `as_of` selector.
    ///
    /// Forked branches observe the `TableName -> TableId` generation binding captured at fork time.
    pub fn get_table_schema_by_name_selector(
        &self,
        name: &TableName,
        selector: Option<&BranchSelector>,
    ) -> Result<Arc<TableSchema>> {
        if branch::is_main_latest_selector(selector) {
            return self.get_table_schema_by_name(name);
        }
        let sel = selector.ok_or_else(|| Error::InvalidArgument("missing selector".into()))?;
        let snap = self.store.snapshot()?;
        let view = branch::View::open(&snap, sel)?;
        let raw_id = view
            .get_key(&snap, &global_table_name_key(name.as_str())?)?
            .ok_or(Error::NotFound)?;
        let id = decode_name_binding(&raw_id)?;
        if view.get_key(&snap, &dropping_key(id)?)?.is_some() {
            return Err(Error::NotFound);
        }
        let raw_schema = view
            .get_key(&snap, &keys::meta_key(id, b"schema")?)?
            .ok_or(Error::NotFound)?;
        Ok(Arc::new(decode_table_schema(&raw_schema)?))
    }

    /// Lists all active name-bound table schemas in ascending `TableId` order.
    ///
    /// Unbound hidden staging/draining generation tables are never returned.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        self.list_tables_from_snap(&self.store.snapshot()?)
    }

    /// Lists all active name-bound table schemas from an existing immutable snapshot
    /// in ascending `TableId` order.
    pub fn list_tables_from_snap(&self, snap: &volume::Snapshot) -> Result<Vec<TableSchema>> {
        super::ddl::publication::check_list(snap)?;
        let prefix = keys::global_meta_key(b"table_names/")?;
        let mut out = Vec::new();
        store_io::scan_snapshot_prefix(snap, &prefix, None, true, |_k, v| {
            let id = decode_name_binding(v)?;
            if snap.get(&dropping_key(id)?)?.is_none()
                && let Some(schema) =
                    snap.get_with(&global_table_id_key(id)?, decode_table_schema)?
            {
                out.push(schema);
            }
            Ok(true)
        })?;
        out.sort_unstable_by_key(|s| s.id);
        Ok(out)
    }

    /// Lists every persisted table schema including unbound hidden generation tables.
    ///
    /// Intended strictly for internal `TableId` floor calculations and maintenance.
    pub fn list_all_tables_including_hidden(&self) -> Result<Vec<TableSchema>> {
        let mut out = Vec::new();
        self.visit_tables_including_hidden(|schema| {
            out.push(schema);
            Ok(())
        })?;
        Ok(out)
    }

    /// Stream the physical catalog in TableId order, independently of name bindings.
    pub(super) fn visit_tables_including_hidden(
        &self,
        mut visit: impl FnMut(TableSchema) -> Result<()>,
    ) -> Result<()> {
        let snap = self.store.snapshot()?;
        let prefix = table_directory_prefix()?;
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_k, v| {
            visit(decode_table_schema(v)?)?;
            Ok(true)
        })
    }
}
