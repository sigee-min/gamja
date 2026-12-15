//! Sharded epoch-validated table schema catalog, DDL lock, and schema lookup operations.

use super::ddl::lifecycle::{check_drop, check_visible, dropping_key};
use super::registry::{WRITE_LOCK_SHARDS, write_lock_shard_index};
use crate::{
    engine::{TableEngine, store_io, write_tx::TableWriteTx},
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        TableConflict, TableGeneration, TableId, TableName, TableSchema,
        decode_persisted_table_schema,
    },
};
use model::{CachePadded, Error, Result, cache::ShardedCache};
use parking_lot::{Condvar, Mutex, MutexGuard};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

// Evicted entries reload from the caller's snapshot.
const CATALOG_CAPACITY: usize = 4096;

#[cfg_attr(not(test), derive(Clone))]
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
    #[cfg(test)]
    snap_lookups: Arc<CachePadded<AtomicU64>>,
    #[cfg(test)]
    write_lookups: Arc<CachePadded<AtomicU64>>,
    #[cfg(test)]
    write_hits: Arc<CachePadded<AtomicU64>>,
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
            #[cfg(test)]
            snap_lookups: Arc::new(CachePadded::new(AtomicU64::new(0))),
            #[cfg(test)]
            write_lookups: Arc::new(CachePadded::new(AtomicU64::new(0))),
            #[cfg(test)]
            write_hits: Arc::new(CachePadded::new(AtomicU64::new(0))),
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

    #[cfg(test)]
    fn lookup_cached(
        &self,
        snap_gen: u64,
        table_id: TableId,
    ) -> (u64, Option<CachedTableSchema>, Option<Arc<TableSchema>>) {
        let (epoch, miss, hit) = self.lookup_entry(snap_gen, table_id);
        (epoch, miss, hit.map(|entry| entry.schema))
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

    #[cfg(test)]
    pub(super) fn current_ddl_epoch(&self) -> u64 {
        self.ddl_epoch.load(Ordering::Acquire)
    }

    fn read_schema(snap: &volume::Snapshot, table_id: TableId) -> Result<Option<TableSchema>> {
        snap.get_with(
            &keys::meta_key(table_id, b"schema")?,
            decode_persisted_table_schema,
        )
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
        check_drop(snap, table_id)?;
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
            #[cfg(test)]
            if tx.is_some() {
                self.write_hits.fetch_add(1, Ordering::AcqRel);
            }
            return Ok(Arc::clone(&entry.schema));
        }
        let resolve = |raw: &[u8]| -> Result<_> {
            if let Some(entry) = hit
                && entry.digest == Some(blake3::hash(raw))
            {
                if from_tree {
                    self.populate_live_epoch(table_id, snap_gen, ddl_epoch, &entry.schema, true);
                }
                #[cfg(test)]
                if tx.is_some() {
                    self.write_hits.fetch_add(1, Ordering::AcqRel);
                }
                return Ok(entry.schema);
            }
            #[cfg(test)]
            self.record_lookup(tx.is_some());
            let schema = Arc::new(decode_persisted_table_schema(raw)?);
            // Only platform-owned tables participate in checkpointed migrations.
            if schema.is_platform_managed() {
                super::platform_migration::check_migration(snap, table_id, tx.is_some())?;
            }
            self.populate_live_epoch(table_id, snap_gen, ddl_epoch, &schema, from_tree);
            Ok(schema)
        };
        let schema = match tx {
            Some(tx) => tx.with_value(&key, resolve)?,
            None => snap.get_with(&key, resolve)?,
        };
        schema.ok_or_else(|| {
            // Absent keys never invoke the value callback.
            #[cfg(test)]
            self.record_lookup(tx.is_some());
            self.evict_on_not_found(table_id, snap_gen, cached);
            Error::NotFound
        })
    }

    #[cfg(test)]
    fn record_lookup(&self, write: bool) {
        let counter = if write {
            &self.write_lookups
        } else {
            &self.snap_lookups
        };
        counter.fetch_add(1, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(super) fn snap_lookups(&self) -> u64 {
        self.snap_lookups.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn write_lookups(&self) -> u64 {
        self.write_lookups.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn write_hits(&self) -> u64 {
        self.write_hits.load(Ordering::Acquire)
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
            return Err(Error::Conflict(
                format!(
                    "table '{}' ({}) schema mismatch: expected incarnation {expected:#018x}, got {actual:#018x}",
                    schema.name, schema.id.0
                )
                .into(),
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
        let schema = self.bound_schema(snap, name)?;
        super::platform_migration::check_migration(snap, schema.id, false)?;
        Ok(schema)
    }

    pub(super) fn schema_for_ensure(&self, name: &TableName) -> Result<Arc<TableSchema>> {
        let snap = self.store.snapshot()?;
        self.bound_schema(&snap, name)
    }

    fn bound_schema(&self, snap: &volume::Snapshot, name: &TableName) -> Result<Arc<TableSchema>> {
        super::ddl::publication::check_name(snap, name.as_str())?;
        let id = bound_table_id(snap, name.as_str())?;
        super::ddl::lifecycle::check_drop(snap, id)?;
        let schema = SchemaCatalog::read_schema(snap, id)?.ok_or(Error::NotFound)?;
        self.verify_schema_fence(&schema)?;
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
        super::platform_migration::check_migration(&snap, id, false)?;
        if view.get_key(&snap, &dropping_key(id)?)?.is_some() {
            return Err(Error::NotFound);
        }
        let raw_schema = view
            .get_key(&snap, &keys::meta_key(id, b"schema")?)?
            .ok_or(Error::NotFound)?;
        Ok(Arc::new(decode_persisted_table_schema(&raw_schema)?))
    }

    /// Lists all active name-bound table schemas in ascending `TableId` order.
    ///
    /// Unbound hidden staging/draining generation tables are never returned.
    pub fn list_tables(&self) -> Result<Vec<TableSchema>> {
        let snap = self.store.snapshot()?;
        super::ddl::publication::check_list(&snap)?;
        let prefix = keys::global_meta_key(b"table_names/")?;
        let mut out = Vec::new();
        store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_k, v| {
            let id = decode_name_binding(v)?;
            if snap.get(&dropping_key(id)?)?.is_none()
                && let Some(schema) =
                    snap.get_with(&global_table_id_key(id)?, decode_persisted_table_schema)?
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
            visit(decode_persisted_table_schema(v)?)?;
            Ok(true)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{del, get, put, simple_schema, temp_engine, tkey};
    use contracts::table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, CommitTransactReq,
        DeleteItemReq, PartitionId, PrepareTransactReq, ReturnValues, TablePort, TransactId,
        TransactWriteAction, TransactWriteReq, TtlSpec, UpdateExpr, UpdateItemReq,
        encode_table_schema,
    };
    use std::collections::BTreeMap;

    thread_local! {
        static ENTRY_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    impl Clone for CachedTableSchema {
        fn clone(&self) -> Self {
            ENTRY_COPIES.set(ENTRY_COPIES.get() + 1);
            Self {
                schema: Arc::clone(&self.schema),
                digest: self.digest,
                verified_snap_gen: self.verified_snap_gen,
                tree_verified: self.tree_verified,
                ddl_epoch: self.ddl_epoch,
            }
        }
    }

    #[test]
    fn post_ddl_sweep_copies_only_the_requested_entries() {
        for n in [128, 256] {
            let catalog = SchemaCatalog::new();
            let schemas: Vec<_> = (1..=n)
                .map(|id| {
                    Arc::new(simple_schema(
                        TableId(id),
                        &format!("orders-{id}"),
                        "pk",
                        false,
                    ))
                })
                .collect();
            let epoch = catalog.current_ddl_epoch();
            for schema in &schemas {
                catalog.populate_live_epoch(schema.id, 1, epoch, schema, true);
                assert!(catalog.lookup_cached(1, schema.id).2.is_some());
            }

            let revised = simple_schema(schemas[0].id, &schemas[0].name, "new_pk", false);
            catalog.record_upserted(&revised, 2);
            ENTRY_COPIES.set(0);
            let mut misses = 0;
            for schema in &schemas {
                let (epoch, _, hit) = catalog.lookup_cached(2, schema.id);
                if hit.is_none() {
                    misses += 1;
                    catalog.populate_live_epoch(schema.id, 2, epoch, schema, true);
                }
            }
            let copies = ENTRY_COPIES.get();
            eprintln!("tables={n} misses={misses} entry_copies={copies}");
            assert_eq!(misses, n - 1);
            assert!(copies <= 2 * n as usize);
            for schema in &schemas {
                assert!(catalog.lookup_cached(2, schema.id).2.is_some());
            }
        }
    }

    #[test]
    fn name_binding_requires_exactly_one_table_id() -> Result<()> {
        assert!(decode_name_binding(&[1; 7]).is_err());
        assert!(decode_name_binding(&[1; 9]).is_err());
        assert_eq!(decode_name_binding(&42u64.to_be_bytes())?, TableId(42));
        Ok(())
    }

    fn assert_binding(engine: &TableEngine, name: &TableName, id: TableId) -> Result<()> {
        let schema = engine.get_table_schema_by_name(name)?;
        assert_eq!(schema.id, id);
        assert_eq!(engine.list_tables()?, vec![schema.as_ref().clone()]);
        Ok(())
    }

    #[test]
    fn durable_binding_survives_hidden_revisions_and_peer_swaps() -> Result<()> {
        use crate::test_support::{K4TableCluster, assert_zero_residual_storage};
        use contracts::table::{StreamSpecification, StreamViewType, TableSchemaUpdate};

        let mut cluster = K4TableCluster::new("binding_authority")?;
        let name = TableName::parse("orders")?;
        for round in 0..2 {
            let old = TableId(200 + round * 3);
            let next = TableId(old.get() + 1);
            let fresh = TableId(old.get() + 2);
            for (writer, peer) in cluster
                .primary_engines
                .iter()
                .zip(&cluster.follower_engines)
            {
                writer.create_table(&simple_schema(old, name.as_str(), "pk", false))?;
                // Each approved mutation must already be visible on the follower.
                assert_binding(peer, &name, old)?;
                writer.create_hidden_generation_table(
                    &simple_schema(next, name.as_str(), "pk", false),
                    &TableGeneration {
                        n: next.get(),
                        provider_fingerprint: "orders".into(),
                        activated_at_ms: None,
                    },
                )?;
                assert_eq!(peer.get_table_schema(next)?.schema_version, 0);
                assert_binding(writer, &name, old)?;
                writer.update_table_schema(
                    next,
                    0,
                    &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                        enabled: true,
                        view_type: Some(StreamViewType::OldImage),
                        label_ms: 1_700_000_001_000,
                    }),
                )?;
                assert_binding(writer, &name, old)?;
                assert_binding(peer, &name, old)?;
                assert_eq!(
                    peer.get_table_generation(next)?.unwrap().activated_at_ms,
                    None
                );
                writer.swap_table_name_binding(&name, old, next, &|| 1_500)?;
                assert_binding(peer, &name, next)?;
                assert_eq!(peer.get_table_schema_by_name(&name)?.schema_version, 1);
                assert_binding(writer, &name, next)?;
            }
            if round == 0 {
                cluster.promote();
            } else {
                cluster.restart();
            }
            for engine in cluster
                .primary_engines
                .iter()
                .chain(&cluster.follower_engines)
            {
                assert_binding(engine, &name, next)?;
                assert_eq!(
                    engine.get_table_generation(next)?.unwrap().activated_at_ms,
                    Some(1_500)
                );
            }
            for writer in &cluster.primary_engines {
                assert!(!writer.unbind_table_name_if(&name, old)?);
                assert_binding(writer, &name, next)?;
                // Resume a cold lookup on its captured snapshot after unbinding.
                let prior = writer.store.snapshot()?;
                assert!(writer.unbind_table_name_if(&name, next)?);
                assert_eq!(writer.resolve_name(&prior, &name)?.id, next);
                assert!(matches!(
                    writer.get_table_schema_by_name(&name),
                    Err(Error::NotFound)
                ));
                assert!(writer.list_tables()?.is_empty());
                assert!(matches!(
                    writer.bind_table_name_for_generation(&name, next, &|| 2_000),
                    Err(Error::Conflict(_))
                ));
                assert!(matches!(
                    writer.get_table_schema_by_name(&name),
                    Err(Error::NotFound)
                ));
                writer.create_hidden_generation_table(
                    &simple_schema(fresh, name.as_str(), "pk", false),
                    &TableGeneration {
                        n: fresh.get(),
                        provider_fingerprint: "orders".into(),
                        activated_at_ms: None,
                    },
                )?;
                writer.bind_table_name_for_generation(&name, fresh, &|| 2_500)?;
                assert_eq!(writer.resolve_name(&prior, &name)?.id, next);
                drop(prior);
                writer.delete_hidden_generation_table(old)?;
                writer.delete_hidden_generation_table(next)?;
                assert_binding(writer, &name, fresh)?;
                writer.delete_table(fresh)?;
            }
            cluster.restart();
            for engine in cluster
                .primary_engines
                .iter()
                .chain(&cluster.follower_engines)
            {
                assert!(matches!(
                    engine.get_table_schema_by_name(&name),
                    Err(Error::NotFound)
                ));
                assert!(engine.list_all_tables_including_hidden()?.is_empty());
                assert_eq!(engine.get_table_generation(next)?, None);
                assert_eq!(engine.get_table_generation(fresh)?, None);
            }
            for stores in [&cluster.primary_stores, &cluster.follower_stores] {
                assert_zero_residual_storage(stores, &[old, next, fresh], &cluster.slab)?;
            }
        }
        Ok(())
    }

    #[test]
    fn only_contiguous_local_commits_extend_coverage() {
        let catalog = SchemaCatalog::new();
        let id = TableId(1);
        let schema = Arc::new(simple_schema(id, "orders", "pk", false));
        let epoch = catalog.current_ddl_epoch();
        catalog.populate_live_epoch(id, 2, epoch, &schema, true);
        catalog.note_local_cow_commit(4, 5);
        assert!(catalog.lookup_cached(5, id).2.is_none());
        catalog.populate_live_epoch(id, 5, epoch, &schema, true);
        catalog.note_local_cow_commit(5, 6);
        catalog.note_local_cow_commit(5, 7);
        assert!(Arc::ptr_eq(
            &schema,
            &catalog.lookup_cached(7, id).2.unwrap()
        ));
        catalog.note_local_cow_commit(6, 9);
        assert!(catalog.lookup_cached(9, id).2.is_none());
        catalog.note_local_cow_commit(9, 10);
        assert!(catalog.lookup_cached(10, id).2.is_none());
        catalog.populate_live_epoch(id, 9, epoch, &schema, true);
        assert!(catalog.lookup_cached(10, id).2.is_some());
        catalog.note_local_cow_commit(u64::MAX, u64::MAX);
        assert!(catalog.lookup_cached(u64::MAX, id).2.is_none());
    }

    fn interleave_peer_revision(
        writer: &TableEngine,
        follower: &TableEngine,
        a: TableId,
        b: TableId,
    ) -> Result<()> {
        use crate::engine::{
            WriteContext, WriteOpKind,
            cdc_gate::CdcEmission,
            projection::{ItemTransition, RowPreimage, apply_item_transition},
        };
        use crate::test_support::ReplicatedTableKvBridge;
        use contracts::table::{StreamSpecification, StreamViewType, TableSchemaUpdate};

        writer.create_table(&simple_schema(a, "orders", "pk", false))?;
        writer.store.flush_delta_overlay()?;
        writer.create_table(&simple_schema(b, "items", "pk", false))?;
        let warm = writer.get_table_schema(a)?;
        put(writer, b, item_pk("pk", "control", "local"))?;
        assert!(Arc::ptr_eq(&warm, &writer.get_table_schema(a)?));
        let peer = TableEngine::with_bridge_for_test(
            Arc::clone(&writer.store),
            ReplicatedTableKvBridge::primary(
                Arc::clone(&writer.store),
                Arc::clone(&follower.store),
            ),
        );
        let ctx = WriteContext {
            table_id: b,
            kind: WriteOpKind::PutItem,
        };
        writer.bridge.before_write(&ctx)?;
        writer.execute_write_tx(b, &ctx, |tx| {
            let schema = writer.get_table_schema_for_write(tx, b)?;
            apply_item_transition(
                tx,
                ItemTransition {
                    schema: &schema,
                    partition_id: writer.default_partition_id,
                    key: &tkey("paused", None),
                    old: &RowPreimage::default(),
                    new_item: Some(&item_pk("pk", "paused", "approved")),
                    preencoded_raw: None,
                    timestamp_ms: 1_700_000_001_001,
                    cdc: CdcEmission::DemandGated,
                },
            )?;
            let revised = peer.update_table_schema(
                a,
                0,
                &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                    enabled: true,
                    view_type: Some(StreamViewType::OldImage),
                    label_ms: 1_700_000_001_000,
                }),
            )?;
            assert_eq!(
                follower.point_read_schema(&follower.store.snapshot()?, a)?,
                revised
            );
            assert!(get(follower, b, tkey("paused", None), true)?.is_none());
            // The replicated bridge stages DDL in the overlay. Publish it to the
            // tree while B still owns its original snapshot.
            writer.store.flush_delta_overlay()?;
            assert!(writer.store.generation()? > tx.snapshot_ref().unwrap().generation());
            Ok(())
        })?;
        writer
            .bridge
            .after_commit(&ctx, writer.store.generation()?)?;
        let stored = writer.point_read_schema(&writer.store.snapshot()?, a)?;
        assert!(stored.stream_enabled());
        assert_eq!(*writer.get_table_schema(a)?, stored);
        assert_eq!(
            get(follower, b, tkey("paused", None), true)?,
            Some(item_pk("pk", "paused", "approved"))
        );
        Ok(())
    }

    #[test]
    fn unrelated_write_cannot_certify_peer_ddl() -> Result<()> {
        use crate::test_support::{K4TableCluster, assert_zero_residual_storage};
        let mut cluster = K4TableCluster::new("schema_peer_gap")?;
        for round in 0..2 {
            let a = TableId(300 + round * 2);
            let b = TableId(a.get() + 1);
            for (writer, follower) in cluster
                .primary_engines
                .iter()
                .zip(&cluster.follower_engines)
            {
                interleave_peer_revision(writer, follower, a, b)?;
            }
            if round == 0 {
                cluster.promote();
            } else {
                cluster.restart();
            }
            for engine in cluster
                .primary_engines
                .iter()
                .chain(&cluster.follower_engines)
            {
                let schema = engine.get_table_schema(a)?;
                assert!(schema.stream_enabled());
                assert_eq!(schema.schema_version, 1);
                assert_eq!(
                    get(engine, b, tkey("paused", None), true)?,
                    Some(item_pk("pk", "paused", "approved"))
                );
            }
            for writer in &cluster.primary_engines {
                writer.delete_table(a)?;
                writer.delete_table(b)?;
            }
            cluster.restart();
            for stores in [&cluster.primary_stores, &cluster.follower_stores] {
                assert_zero_residual_storage(stores, &[a, b], &cluster.slab)?;
            }
        }
        Ok(())
    }

    #[test]
    fn stale_duplicate_and_missing_snapshots_preserve_the_winning_entry() {
        let catalog = SchemaCatalog::new();
        let id = TableId(1);
        let old = Arc::new(simple_schema(id, "orders", "pk", false));
        let prior_epoch = catalog.current_ddl_epoch();
        catalog.record_upserted(&old, 2);
        let epoch = catalog.current_ddl_epoch();
        let (_, stale, _) = catalog.lookup_cached(3, id);
        let winner = Arc::new(simple_schema(id, "orders", "new_pk", false));
        catalog.populate_live_epoch(id, 4, epoch, &winner, true);
        catalog.populate_live_epoch(id, 5, prior_epoch, &old, true);
        catalog.populate_live_epoch(id, 4, epoch, &old, true);
        catalog.populate_live_epoch(id, 3, epoch, &old, true);
        catalog.evict_on_not_found(id, 3, stale);
        assert!(Arc::ptr_eq(
            &catalog.lookup_cached(4, id).2.unwrap(),
            &winner
        ));
        let (_, cached, hit) = catalog.lookup_cached(5, id);
        assert!(hit.is_none());
        catalog.evict_on_not_found(id, 5, cached);
        catalog.populate_live_epoch(id, 1, epoch, &old, true);
        assert!(catalog.lookup_cached(1, id).2.is_none());
    }

    fn item_pk(pk_attr: &str, pk_val: &str, val: &str) -> contracts::table::Item {
        BTreeMap::from([
            (pk_attr.into(), AttributeValue::S(pk_val.into())),
            ("val".into(), AttributeValue::S(val.into())),
        ])
    }

    fn update_val_req(table_id: TableId, pk: &str, new_val: &str) -> UpdateItemReq {
        UpdateItemReq {
            table_id,
            key: tkey(pk, None),
            update: UpdateExpr {
                expression: "SET #v = :v".into(),
                expr_attr_names: BTreeMap::from([("#v".into(), "val".into())]),
                expr_attr_values: BTreeMap::from([(
                    ":v".into(),
                    AttributeValue::S(new_val.into()),
                )]),
            },
            condition: None,
            return_values: ReturnValues::None,
        }
    }

    fn batch_put_req(table_id: TableId, pk_attr: &str, entries: &[(&str, &str)]) -> BatchWriteReq {
        BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id,
                ops: entries
                    .iter()
                    .map(|(k, v)| BatchWriteOp::Put(item_pk(pk_attr, k, v)))
                    .collect(),
            }],
        }
    }

    fn run_all_write_ops(engine: &TableEngine, tid: TableId, tx_seed: u8) -> Result<()> {
        for i in 0..3 {
            put(
                engine,
                tid,
                item_pk("pk", &format!("p-{tx_seed}-{i}"), "v1"),
            )?;
        }
        for i in 0..2 {
            engine.update_item(&update_val_req(tid, &format!("p-{tx_seed}-{i}"), "v2"))?;
        }
        del(engine, tid, tkey(&format!("p-{tx_seed}-2"), None))?;
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(item_pk("pk", &format!("b-{tx_seed}-1"), "bv1")),
                    BatchWriteOp::Delete(tkey(&format!("p-{tx_seed}-1"), None)),
                ],
            }],
        })?;
        engine.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: tid,
                    item: item_pk("pk", &format!("t-{tx_seed}-1"), "tv1"),
                    condition: None,
                }
                .into(),
                TransactWriteAction::Put {
                    table_id: tid,
                    item: item_pk("pk", &format!("t-{tx_seed}-2"), "tv2"),
                    condition: None,
                }
                .into(),
            ],
        })?;
        let tx_id = TransactId([tx_seed; 16]);
        let partition_id = PartitionId(1);
        let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
        engine.attach_decisions(decisions.clone())?;
        decisions.reserve(tx_id, tid, partition_id);
        engine.prepare_transact_item(&PrepareTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_id),
            tx_id,
            partition_id,
            action: TransactWriteAction::Put {
                table_id: tid,
                item: item_pk("pk", &format!("2pc-{tx_seed}"), "committed"),
                condition: None,
            }
            .into(),
        })?;
        decisions.finish(tx_id, contracts::table::decision::Outcome::Commit);
        engine.commit_transact(&CommitTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_id),
            table_id: tid,
            tx_id,
            partition_id,
        })?;
        Ok(())
    }

    #[test]
    fn write_paths_hit_schema_catalog_without_btree_rereads() -> Result<()> {
        let (_dir, store, engine) = temp_engine("schema-write-cache-hits.img")?;
        let tid = TableId(81);
        engine.create_table(&simple_schema(tid, "orders", "pk", false))?;

        // 3 puts + 2 updates + 1 delete + 1 batch + 2 transact actions + 1 prepare + 1 commit = 11 hits.
        run_all_write_ops(&engine, tid, 1)?;
        assert_eq!(engine.schema_catalog.write_lookups(), 0);
        assert_eq!(engine.schema_catalog.snap_lookups(), 0);
        assert_eq!(engine.schema_catalog.write_hits(), 11);

        // Cold reopened engine warms up on a single B-tree lookup via `batch_write`
        // (which skips `prepare_*`), then hits the lock-free cache on every subsequent write.
        let reopened = TableEngine::new_for_test(Arc::clone(&store));
        reopened.batch_write(&batch_put_req(tid, "pk", &[("warm", "1")]))?;
        assert_eq!(reopened.schema_catalog.write_lookups(), 1);
        assert_eq!(reopened.schema_catalog.write_hits(), 0);

        run_all_write_ops(&reopened, tid, 2)?;
        assert_eq!(reopened.schema_catalog.write_lookups(), 1);
        assert_eq!(reopened.schema_catalog.snap_lookups(), 0);
        assert_eq!(reopened.schema_catalog.write_hits(), 11);

        assert_eq!(
            get(&reopened, tid, tkey("2pc-2", None), true)?
                .and_then(|item| item.get("val").cloned()),
            Some(AttributeValue::S("committed".into()))
        );
        Ok(())
    }

    #[test]
    fn write_paths_reflect_delete_table_and_ddl_updates_immediately() -> Result<()> {
        let (_dir, store, engine) = temp_engine("schema-write-cache-ddl.img")?;
        let tid = TableId(82);
        engine.create_table(&simple_schema(tid, "items-v1", "pk_v1", false))?;
        put(&engine, tid, item_pk("pk_v1", "k1", "v1"))?;
        assert_eq!(engine.schema_catalog.write_lookups(), 0);
        assert_eq!(engine.schema_catalog.write_hits(), 1);

        // Warm a second independent engine on the same store to verify cross-engine staleness fencing.
        let peer = TableEngine::new_for_test(Arc::clone(&store));
        peer.batch_write(&batch_put_req(tid, "pk_v1", &[("k2", "v1")]))?;
        assert_eq!(peer.schema_catalog.write_lookups(), 1);
        peer.batch_write(&batch_put_req(tid, "pk_v1", &[("k3", "v1")]))?;
        assert_eq!(peer.schema_catalog.write_lookups(), 1);
        assert_eq!(peer.schema_catalog.write_hits(), 1);

        // Deleting the table must immediately fail closed with NotFound across every write path.
        engine.delete_table(tid)?;
        assert!(matches!(
            put(&engine, tid, item_pk("pk_v1", "k4", "v1")),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            engine.update_item(&update_val_req(tid, "k1", "v2")),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            engine.delete_item(&DeleteItemReq {
                table_id: tid,
                key: tkey("k1", None),
                condition: None,
                return_values: ReturnValues::None,
            }),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            engine.batch_write(&batch_put_req(tid, "pk_v1", &[("k4", "v1")])),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            engine.transact_write(&TransactWriteReq {
                client_request_token: None,
                items: vec![
                    TransactWriteAction::Put {
                        table_id: tid,
                        item: item_pk("pk_v1", "k4", "v1"),
                        condition: None,
                    }
                    .into()
                ],
            }),
            Err(Error::NotFound)
        ));
        let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
        engine.attach_decisions(decisions.clone())?;
        decisions.reserve(TransactId([9; 16]), tid, PartitionId(1));
        assert!(matches!(
            engine.prepare_transact_item(&PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(TransactId([9u8; 16])),
                tx_id: TransactId([9u8; 16]),
                partition_id: PartitionId(1),
                action: TransactWriteAction::Put {
                    table_id: tid,
                    item: item_pk("pk_v1", "k4", "v1"),
                    condition: None,
                }
                .into(),
            }),
            Err(Error::NotFound)
        ));
        // Peer engine also fails closed immediately despite having cached `tid` earlier.
        assert!(matches!(
            peer.batch_write(&batch_put_req(tid, "pk_v1", &[("k4", "v1")])),
            Err(Error::NotFound)
        ));

        // Recreate with an updated schema (new PK name + TTL enabled) and verify immediate pickup.
        let mut schema_v2 = simple_schema(tid, "items-v2", "pk_v2", false);
        schema_v2.ttl = Some(TtlSpec {
            attr_name: "ttl_v2".into(),
            enabled: true,
        });
        engine.create_table(&schema_v2)?;
        assert!(matches!(
            put(&engine, tid, item_pk("pk_v1", "old", "bad")),
            Err(Error::InvalidArgument(_))
        ));

        let lookups_before_v2 = engine.schema_catalog.write_lookups();
        let mut item_v2 = item_pk("pk_v2", "k-v2", "ok");
        item_v2.insert("ttl_v2".into(), AttributeValue::N("12345".into()));
        put(&engine, tid, item_v2)?;
        assert_eq!(engine.schema_catalog.write_lookups(), lookups_before_v2);
        let ttl_v2_key = keys::ttl_key(tid, 12345, &tkey("k-v2", None))?;
        assert!(store.snapshot()?.get(&ttl_v2_key)?.is_some());

        // Simulate an external DDL schema update in-place on `store` (enabling `ttl_v3`).
        let mut schema_v3 = schema_v2;
        schema_v3.ttl = Some(TtlSpec {
            attr_name: "ttl_v3".into(),
            enabled: true,
        });
        let raw_v3 = encode_table_schema(&schema_v3)?;
        let local_schema_key = keys::meta_key(tid, b"schema")?;
        store.transaction(|tx| {
            tx.put(&local_schema_key, &raw_v3)?;
            Ok(())
        })?;

        let mut item_v3 = item_pk("pk_v2", "k-v3", "ok");
        item_v3.insert("ttl_v3".into(), AttributeValue::N("67890".into()));
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Put(item_v3)],
            }],
        })?;
        // Cache missed once due to external generation advance past `known_gen` and picked up `ttl_v3`.
        assert_eq!(engine.schema_catalog.write_lookups(), lookups_before_v2 + 1);
        let ttl_v3_key = keys::ttl_key(tid, 67890, &tkey("k-v3", None))?;
        assert!(store.snapshot()?.get(&ttl_v3_key)?.is_some());

        // A freshly reopened engine after the external DDL warms once and caches `schema_v3` across writes.
        let fresh = TableEngine::new_for_test(Arc::clone(&store));
        fresh.batch_write(&batch_put_req(tid, "pk_v2", &[("k-v3b", "warm")]))?;
        assert_eq!(fresh.schema_catalog.write_lookups(), 1);
        assert_eq!(fresh.schema_catalog.write_hits(), 0);
        fresh.batch_write(&batch_put_req(tid, "pk_v2", &[("k-v3c", "cached")]))?;
        assert_eq!(fresh.schema_catalog.write_lookups(), 1);
        assert_eq!(fresh.schema_catalog.write_hits(), 1);
        Ok(())
    }
}
