//! Table DDL lifecycle (`create_table`, `delete_table`) and cache invalidation.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{self, TableCounters},
        schema_cache::{global_table_generation_key, global_table_id_key, global_table_name_key},
        stream_gen, write_tx,
    },
    keys::{self, ColdManifestKind},
};
use contracts::slab::{ExtentPtr, release_intent::build_release_intent_entry};
use contracts::table::{
    LocalTableIds, TableConflict, TableGeneration, TableId, TableIdCatalog, TableSchema,
    TableSchemaUpdate, decode_table_schema, encode_table_schema,
};
use model::{Error, Result};

mod install;
pub(super) mod lifecycle;
pub(super) mod publication;
use lifecycle::DeleteTablePlan;

enum DeleteScope {
    Any,
    HiddenOnly,
    Publication(publication::Attempt),
}

/// Global key of the durable `TableId` watermark (#889); never deleted, so it outlives drops.
fn table_id_watermark_key() -> Result<Vec<u8>> {
    keys::global_meta_key(b"id_watermark")
}

fn decode_table_id_watermark(raw: &[u8]) -> Result<u64> {
    let bytes: [u8; 8] = raw
        .try_into()
        .map_err(|_| Error::corruption("invalid table id watermark"))?;
    Ok(u64::from_be_bytes(bytes))
}

impl LocalTableIds for TableEngine {
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        let max_assigned = self
            .list_all_tables_including_hidden()?
            .iter()
            .map(|s| s.id.get())
            .max()
            .unwrap_or(0);
        Ok((self.table_id_watermark()?, max_assigned))
    }
}

impl TableEngine {
    /// Durable `TableId` watermark: strictly above every id this engine has ever created.
    pub fn table_id_watermark(&self) -> Result<u64> {
        let snap = self.store.snapshot()?;
        Ok(snap
            .get_with(&table_id_watermark_key()?, decode_table_id_watermark)?
            .unwrap_or(0))
    }

    /// Creates a new logical table and persists its validated `TableSchema`.
    pub fn create_table(&self, schema: &TableSchema) -> Result<()> {
        self.create_table_inner_validated(schema, None, true, &*self.now_ms)
    }

    /// Creates a new name-bound logical table with optional catalog [`TableGeneration`] metadata.
    pub fn create_table_with_generation(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        self.create_table_inner_validated(schema, Some(generation), true, clock)
    }

    /// Creates a hidden generation table with its own [`TableId`] and schema without binding
    /// `table_names/<name>`. Hidden tables are invisible to `list_tables()` until bound via
    /// [`Self::swap_table_name_binding`].
    pub fn create_hidden_generation_table(
        &self,
        schema: &TableSchema,
        generation: &TableGeneration,
    ) -> Result<()> {
        self.create_table_inner_validated(schema, Some(generation), false, &*self.now_ms)
    }

    fn create_table_inner_validated(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        schema.validate()?;
        if let Some(meta) = generation {
            meta.validate()?;
            if meta.activated_at_ms.is_some() {
                return Err(Error::InvalidArgument(
                    "new generation already has an activation timestamp".into(),
                ));
            }
        }
        self.with_table_io_class(schema, || {
            self.create_table_inner(schema, generation, bind_name, clock)
        })
    }

    fn create_table_inner(
        &self,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        let mut persisted_owned;
        let schema = if schema.incarnation == 0 {
            persisted_owned = schema.clone();
            persisted_owned.incarnation = contracts::table::allocate_table_incarnation();
            &persisted_owned
        } else {
            schema
        };
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::CreateTable,
        };
        self.bridge.before_write(&ctx)?;

        let (commit_gen, pending) = {
            // Serialize global schema directory / name-pointer DDL across all tables while
            // holding the target table's write shard across commit + catalog registration
            // (`ddl_lock` -> shard) so writers never race ahead of `record_upserted`.
            let _ddl_guard = self.schema_catalog.lock_ddl();
            let _write_guard = self.lock_write_shard(schema.id);
            let (_, pending) = self.run_write_tx_locked_deferred(schema.id, &ctx, |tx| {
                self.stage_create(tx, schema, generation, bind_name, clock)?;
                tx.put(
                    &keys::meta_key(schema.id, b"split_state")?,
                    &codec::SplitFenceState::default().encode()?,
                )
            })?;
            let commit_gen = self.store.generation()?;
            self.schema_catalog.record_upserted(schema, commit_gen);
            (commit_gen, pending)
        };
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        self.initialize_created_indexes(schema);
        Ok(())
    }

    /// Apply an embedded catalog schema CAS through the same durable descriptor publication.
    pub fn update_table_schema(
        &self,
        id: TableId,
        expected: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        self.mutate_table_schema(id, |current| {
            current.apply_schema_update(expected, update)?;
            Ok(())
        })
    }

    /// Install an already committed controller descriptor without allowing a stale revision or
    /// unrelated immutable fields to overwrite the existing table.
    pub fn sync_table_schema_revision(&self, schema: &TableSchema) -> Result<TableSchema> {
        schema.validate()?;
        self.mutate_table_schema(schema.id, |current| {
            current.validate_schema_revision(schema)?;
            *current = schema.clone();
            Ok(())
        })
    }

    fn mutate_table_schema(
        &self,
        table_id: TableId,
        mutate: impl FnOnce(&mut TableSchema) -> Result<()>,
    ) -> Result<TableSchema> {
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::UpdateTableSchema,
        };
        self.bridge.before_write(&ctx)?;
        let ddl_guard = self.schema_catalog.lock_ddl();
        let write_guard = self.lock_write_shard(table_id);
        let current = self.get_table_schema(table_id)?;
        let mut next = (*current).clone();
        mutate(&mut next)?;
        if next == *current {
            return Ok(next);
        }
        self.ensure_no_prepared_rows(table_id)?;
        next.validate()?;
        self.schema_catalog.begin_delete(table_id);
        let (_, pending) = self.run_write_tx_locked_deferred(table_id, &ctx, |tx| {
            self.stage_revision(tx, &current, &next, (self.now_ms)())
        })?;
        let commit_gen = self.store.generation()?;
        self.schema_catalog.record_upserted(&next, commit_gen);
        drop(write_guard);
        drop(ddl_guard);
        pending.flush();
        self.bridge.after_commit(&ctx, commit_gen)?;
        Ok(next)
    }

    /// Deletes a logical table, its global directory pointers, and all persisted `\x82tbl/<id>/` keys.
    pub fn delete_table(&self, table_id: TableId) -> Result<()> {
        self.delete_table_in_scope(table_id, DeleteScope::Any)
    }

    /// Drops a staging or retired generation, rejecting the active name binding.
    pub fn delete_hidden_generation_table(&self, table_id: TableId) -> Result<()> {
        self.delete_table_in_scope(table_id, DeleteScope::HiddenOnly)
    }

    fn delete_table_in_scope(&self, table_id: TableId, scope: DeleteScope) -> Result<()> {
        table_id.validate()?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::DeleteTable,
        };
        self.bridge.before_write(&ctx)?;

        // Cleanup must retain the platform I/O class even after visibility is fenced.
        let is_platform = self
            .store
            .snapshot()?
            .get_with(&keys::meta_key(table_id, b"schema")?, decode_table_schema)?
            .is_some_and(|s| s.is_platform_managed());
        let _generation = self.posting_generation(table_id).write();
        let run = || {
            let result = {
                let _ddl_guard = self.schema_catalog.lock_ddl();
                let _write_guard = self.lock_write_shard(table_id);
                self.ensure_no_prepared_rows(table_id)?;
                let local_schema_key = keys::meta_key(table_id, b"schema")?;
                let snap = self.store.snapshot()?;
                let raw_schema = snap.get(&local_schema_key)?.ok_or(Error::NotFound)?;
                let schema = decode_table_schema(&raw_schema)?;
                // Serialize eligibility with name swaps through the final delete batch.
                let plan = DeleteTablePlan::new(&schema, local_schema_key, scope)?;
                plan.check_scope(&snap, &schema)?;
                drop(snap);
                // Retire under the same exclusive delete fence as the drop pages.
                let retirement = lifecycle::Retirement::Drop(&ctx, &plan);
                for spec in &schema.vector_indexes {
                    let index_id = keys::deterministic_index_id(&spec.name);
                    for key in [
                        keys::spfresh_dir_key(table_id, index_id)?,
                        keys::spfresh_cold_meta_key(table_id, index_id)?,
                    ] {
                        self.abandon_pending_manifest(table_id, &key)?;
                    }
                    let prefix = keys::spfresh_dir_release_prefix(table_id, index_id)?;
                    self.drain_vector_directory_release_locked(retirement, &prefix)?;
                }
                for spec in &schema.sparse_indexes {
                    let key = keys::sparse_cold_meta_key(
                        table_id,
                        keys::deterministic_index_id(&spec.name),
                    )?;
                    self.abandon_pending_manifest(table_id, &key)?;
                }
                self.drain_manifest_releases(retirement)?;
                let pending = self.delete_table_pages(&ctx, &plan)?;
                let generation = self.store.generation()?;
                self.schema_catalog.finish_delete(table_id, generation);
                (pending, generation)
            };
            Ok::<_, Error>(result)
        };
        let (pending, generation) = if is_platform {
            model::io::with_class(model::io::Class::Control, run)?
        } else {
            run()?
        };
        pending.flush();
        self.bridge.after_commit(&ctx, generation)?;
        self.purge_table_caches(table_id);
        Ok(())
    }

    fn delete_table_pages(
        &self,
        ctx: &WriteContext,
        plan: &DeleteTablePlan,
    ) -> Result<write_tx::PendingSlabRelease> {
        let schema_key = plan.local_schema_key.as_slice();
        let id = ctx.table_id;
        let prefix = keys::table_prefix(id)?;
        let releases = drop_release_prefix(id)?;
        let cdc = keys::cdc_prefix(id)?;
        let cdc_releases = keys::cdc_release_prefix(id)?;
        let extents = [
            keys::vec_list_extent_table_prefix(id)?,
            keys::vec_raw_extent_table_prefix(id)?,
            keys::sparse_extent_table_prefix(id)?,
            keys::mv_extent_table_prefix(id)?,
        ];
        // Reserve room for progress and release intents. Catalog removal is separate.
        let limit = ((self.store.limits().write_limit().operations / 2).max(16) - 4)
            .min(volume::tree::MAX_SCAN);
        let max_bytes = (self.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        // A malformed extent must still fail before the first data delete, even
        // when it lies beyond the first page. Do not retain the validation scan.
        {
            let snap = self.store.snapshot()?;
            for extent in &extents {
                super::store_io::scan_snapshot_prefix(&snap, extent, None, true, |_, raw| {
                    codec::stored_raw_or_slab_bytes(raw)?;
                    Ok(true)
                })?;
            }
        }
        let progress = keys::meta_key(id, b"drop_progress")?;
        let snap = self.store.snapshot()?;
        let saved = plan.resume(&snap, &prefix)?;
        let mut fresh = saved.is_none();
        let mut cursor = saved.filter(|key| !key.is_empty());
        drop(snap);
        if !fresh {
            self.replay_drop(ctx, &prefix, &progress, &releases)?;
        }
        'pages: loop {
            while self.drain_cdc_releases_locked(ctx)? {}
            let snap = self.store.snapshot()?;
            if plan.resume(&snap, &prefix)?.is_none() != fresh {
                return Err(Error::Conflict("drop state changed".into()));
            }
            if !fresh
                && (snap.get(&progress)?.is_some()
                    || !snap.scan_prefix(&releases, None, 1)?.entries.is_empty())
            {
                return Err(Error::Conflict("peer drop recovery in progress".into()));
            }
            let page = snap.scan_prefix(&prefix, cursor.as_deref(), limit)?;
            let mut tx = self.write_tx_from_snapshot(snap);
            let mut ptrs = Vec::new();
            let mut pinned = false;
            let mut retired_cdc = false;
            let mut removed = 0u64;
            let mut more = page.next_cursor.is_some();
            for (key, raw) in &page.entries {
                if key.as_slice() != schema_key {
                    if fresh
                        && (more
                            || key == &progress
                            || key.starts_with(&releases)
                            || key.starts_with(&cdc_releases)
                            || ColdManifestKind::from_key(key).is_some())
                    {
                        more = true;
                        break;
                    }
                    if ColdManifestKind::from_key(key).is_some() {
                        if !tx.is_empty() {
                            more = true;
                            break;
                        }
                        drop(tx);
                        self.drop_manifest(ctx, key, raw, &progress, &releases, 0)?;
                        self.drain_drop_releases(ctx, &releases)?;
                        cursor = Some(key.clone());
                        continue 'pages;
                    }
                    if tx.staged_len() > 0
                        && (tx.staged_tx_ops() + 5 > self.store.limits().write_limit().operations
                            || tx.estimated_tkv1_bytes() + key.len() + 8 >= max_bytes
                            || ptrs.len() >= volume::tree::MAX_SCAN)
                    {
                        more = true;
                        break;
                    }
                    if key.starts_with(&extents[0]) {
                        self.abandon_pending_manifest(id, key)?;
                    }
                    if extents.iter().any(|p| key.starts_with(p)) {
                        removed =
                            removed.saturating_add(codec::stored_raw_or_slab_bytes(raw)? as u64);
                    }
                    // The prepared primary skips Pool replay. Drain its own
                    // pins before deleting an intent, retaining the same token
                    // across a failed drop commit or an overlapping worker.
                    if let Some(intent) = contracts::table::kv_retirement::release_suffix(key) {
                        let slab = self.slab_port().as_ref();
                        let items = contracts::table::kv_retirement::local_release_items(
                            slab, intent, raw,
                        )?;
                        if !items.is_empty() {
                            self.bridge.before_write(ctx)?;
                            slab.release_idempotent_batch(&items)?;
                        }
                    } else if key.starts_with(&cdc)
                        && super::cdc_gate::pins::retire(
                            &mut tx,
                            id,
                            keys::decode_cdc_key(id, key)?,
                            raw,
                        )?
                    {
                        retired_cdc = true;
                    } else if !(keys::is_stored_row(key)
                        && contracts::slab::acquisition::row::owned(raw))
                    {
                        for ptr in codec::decode_slab_row_ptrs(raw)? {
                            if tx.retire_pin(id, key, ptr, &releases)? {
                                pinned = true;
                            } else {
                                ptrs.push(ptr);
                            }
                        }
                    }
                    tx.delete(key)?;
                }
                cursor.get_or_insert_with(Vec::new).clone_from(key);
            }
            #[cfg(test)]
            tests::record_page(
                &page.entries,
                &tx,
                ptrs.capacity(),
                cursor.as_ref().map_or(0, Vec::capacity),
            );
            drop(page);
            // A complete inline drop is its own fence. Publish no intermediate
            // state. Paged deletes and release replay require a durable marker.
            if fresh && (more || pinned || retired_cdc || !ptrs.is_empty()) {
                drop(tx);
                let snap = self.store.snapshot()?;
                if plan.resume(&snap, &prefix)?.is_some() {
                    return Err(Error::Conflict("drop already started".into()));
                }
                let mut fence =
                    write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
                plan.mark(&mut fence, &[])?;
                self.schema_catalog.begin_delete(id);
                self.commit_drop(ctx, fence)?.flush();
                self.replay_drop(ctx, &prefix, &progress, &releases)?;
                fresh = false;
                cursor = None;
                continue;
            }
            let final_batch = fresh || (!more && tx.is_empty());
            if final_batch {
                plan.stage_catalog_delete(&mut tx, id)?;
                if fresh {
                    self.schema_catalog.begin_delete(id);
                }
            } else if let Some(key) = &cursor {
                plan.mark(&mut tx, key)?;
            }
            // Commit the release proof with each delete. A failed drain replays the same
            // tokens before a retry can visit any more data or remove the schema.
            for chunk in ptrs.chunks(volume::tree::MAX_SCAN) {
                stage_release(&mut tx, &releases, schema_key, chunk)?;
            }
            let pending = self.commit_drop(ctx, tx)?;
            self.cold_runtime.perf().adjust_hot_extent_bytes(0, removed);
            if final_batch {
                return Ok(pending);
            }
            pending.flush();
            if pinned || !ptrs.is_empty() {
                self.drain_drop_releases(ctx, &releases)?;
            }
        }
    }

    fn commit_drop(
        &self,
        ctx: &WriteContext,
        tx: write_tx::TableWriteTx,
    ) -> Result<write_tx::PendingSlabRelease> {
        let limits = self.store.limits();
        let wire = contracts::storage::Tkv1Limits::default();
        contracts::storage::check_tkv1_transfer(
            tx.estimated_tkv1_bytes(),
            limits
                .max_transfer_bytes
                .min(wire.max_transfer_bytes)
                .min(wire.max_write_bytes),
        )?;
        if tx.staged_tx_ops() > limits.write_limit().operations.min(wire.max_ops) {
            return Err(Error::InvalidArgument(
                "drop exceeds operation budget".into(),
            ));
        }

        self.commit_write_tx_locked_deferred(ctx.table_id, ctx, tx)
    }

    // Persist a pointer ordinal with each intent. On restart replay the parser from
    // the beginning to authenticate the entire frame, skipping durable ordinals.
    // No release may run before checksum verification and atomic cursor/source removal.
    fn drop_manifest(
        &self,
        ctx: &WriteContext,
        key: &[u8],
        raw: &[u8],
        progress: &[u8],
        releases: &[u8],
        resume: u64,
    ) -> Result<()> {
        let checkpoint = |ordinal: u64| {
            let count = ordinal.to_be_bytes();
            let digest = drop_digest(&count, key, raw);
            [&count[..], digest.as_bytes(), key].concat()
        };
        let mut expected = (resume != 0).then(|| checkpoint(resume));
        codec::cold_manifest::visit_release_batches(
            key,
            raw,
            self.cold_runtime.slab_port(),
            resume,
            volume::tree::MAX_SCAN,
            |batch, next| {
                let snap = self.store.snapshot()?;
                if snap.get_with(key, |current| Ok(current == raw))? != Some(true)
                    || snap.get(progress)?.as_deref() != expected.as_deref()
                    || snap.get(&lifecycle::dropping_key(ctx.table_id)?)?.is_none()
                {
                    return Err(Error::Conflict("manifest drop advanced".into()));
                }
                let mut tx =
                    write_tx::TableWriteTx::new(snap, self.cold_runtime.slab_port_cloned());
                let mut ordinary = Vec::new();
                for &ptr in batch {
                    if !tx.retire_pin(ctx.table_id, key, ptr, releases)? {
                        ordinary.push(ptr);
                    }
                }
                stage_release(&mut tx, releases, key, &ordinary)?;
                expected = next.map(checkpoint);
                if let Some(saved) = &expected {
                    tx.put(progress, saved)?;
                } else {
                    tx.delete(key)?;
                    tx.delete(progress)?;
                }
                #[cfg(test)]
                tests::wait_for_peer();
                self.commit_drop(ctx, tx)?.flush();
                Ok(())
            },
        )
    }

    fn drain_drop_releases(&self, ctx: &WriteContext, prefix: &[u8]) -> Result<()> {
        let progress = keys::meta_key(ctx.table_id, b"drop_progress")?;
        loop {
            let snap = self.store.snapshot()?;
            if snap.get(&progress)?.is_some() {
                return Err(Error::Conflict("manifest release not armed".into()));
            }
            let page = snap.scan_prefix(prefix, None, 1)?;
            drop(snap);
            let Some((key, value)) = page.entries.first() else {
                return Ok(());
            };
            self.bridge.before_write(ctx)?;
            let (_, pending) = self.run_write_tx_locked_deferred(ctx.table_id, ctx, |tx| {
                if tx.value_equals(key, value)? {
                    if let Some(intent) =
                        contracts::slab::release_intent::manifest_release_suffix(key)
                    {
                        let items = contracts::slab::release_intent::directory_release_items(
                            self.slab_port().as_ref(),
                            intent,
                            value,
                        )?;
                        tx.drain_intents(&items)?;
                    } else {
                        tx.drain_release_intent(&key[prefix.len()..], value)?;
                    }
                    tx.delete(key)?;
                }
                Ok(())
            })?;
            pending.flush();
        }
    }

    fn purge_table_caches(&self, table_id: TableId) {
        self.ops.remove(&table_id);
        self.clear_cdc_reclaim_cursor(table_id);
        self.vector_registry.purge_table(table_id);
        self.cold_runtime.invalidate_table(table_id);
    }
}

fn drop_release_prefix(id: TableId) -> Result<Vec<u8>> {
    keys::meta_key(id, contracts::slab::release_intent::DROP_RELEASE_TAG)
}

fn drop_digest(count: &[u8; 8], key: &[u8], raw: &[u8]) -> blake3::Hash {
    blake3::Hasher::new()
        .update(count)
        .update(key)
        .update(raw)
        .finalize()
}

fn stage_release(
    tx: &mut write_tx::TableWriteTx,
    prefix: &[u8],
    source: &[u8],
    ptrs: &[ExtentPtr],
) -> Result<()> {
    if let Some((suffix, value)) = build_release_intent_entry(b"table-drop", source, ptrs)? {
        let mut key = prefix.to_vec();
        key.extend_from_slice(&suffix);
        tx.put_owned(key, value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        engine::TableEngine,
        keys,
        test_support::{simple_schema, temp_store},
    };
    use contracts::table::TableId;
    use model::{Error, Result};
    use std::sync::Arc;

    #[test]
    fn delete_table_fails_closed_on_corrupt_extent_ref() -> Result<()> {
        let (_dir, store) = temp_store("ddl.img", 16 << 20)?;
        let engine = TableEngine::new_for_test(Arc::clone(&store));
        let tid = TableId(77);
        let schema = simple_schema(tid, "corrupt_ext_tbl", "id", false);
        engine.create_table(&schema)?;

        seed(&engine, tid, volume::tree::MAX_SCAN + 1, false)?;
        let ext_key = keys::vec_list_extent_key(tid, 1, 1)?;
        let mut corrupt = vec![crate::engine::codec::ROW_TAG_SLAB];
        corrupt.extend_from_slice(b"corrupt-extent-ref");
        store.transaction(|tx| {
            tx.put(&ext_key, &corrupt)?;
            Ok(())
        })?;

        let generation = store.generation()?;
        assert!(matches!(
            engine.delete_table(tid),
            Err(Error::Corruption(_))
        ));
        assert_eq!(store.generation()?, generation);
        assert!(
            store
                .snapshot()?
                .get(&super::lifecycle::dropping_key(tid)?)?
                .is_none()
        );
        assert_eq!(engine.get_table_schema(tid)?.id, tid);
        Ok(())
    }

    use super::{
        WriteContext, WriteOpKind, codec, global_table_generation_key, global_table_id_key,
        global_table_name_key, write_tx,
    };
    use crate::{
        engine::KvDurabilityPort,
        test_support::{K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage},
    };
    use contracts::{
        slab::ExtentPtr,
        storage::{KvBatchOp, Tkv1Limits, decode_tkv1_ops},
        table::TableGeneration,
    };
    use std::cell::Cell;

    thread_local! {
        static PEAK: Cell<usize> = const { Cell::new(0) };
    }

    // Count live scan buffers, staged key payloads, cursor and pointer capacity,
    // independent of the allocator and of unrelated tests running concurrently.
    pub(super) fn record_page(
        entries: &[(Vec<u8>, Vec<u8>)],
        tx: &write_tx::TableWriteTx,
        ptr_capacity: usize,
        cursor_capacity: usize,
    ) {
        let scan = entries
            .iter()
            .map(|(k, v)| k.capacity() + v.capacity())
            .sum::<usize>();
        let staged = tx.staged_table_ops().map(|(k, _)| k.len()).sum::<usize>();
        let bytes = scan + staged + ptr_capacity * size_of::<ExtentPtr>() + cursor_capacity;
        PEAK.set(PEAK.get().max(bytes));
    }

    fn seed(engine: &TableEngine, tid: TableId, rows: usize, spill: bool) -> Result<()> {
        let ctx = WriteContext {
            table_id: tid,
            kind: WriteOpKind::BatchWrite,
        };
        let mut key = keys::meta_key(tid, &[b'x'; 1024])?;
        let start = key.len();
        for chunk in (0..rows).step_by(16) {
            engine.execute_write_tx(tid, &ctx, |tx| {
                for i in chunk..rows.min(chunk + 16) {
                    key.truncate(start);
                    key.extend_from_slice(&i.to_be_bytes());
                    let raw = if spill {
                        codec::encode_raw_or_slab_owned_tx(tx, vec![42; 8192], None)?
                    } else {
                        vec![0]
                    };
                    tx.put(&key, &raw)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn drop_planning_peak_is_independent_of_long_key_count() -> Result<()> {
        let cluster = K4TableCluster::new("drop-pages")?;
        let tid = TableId(79);
        let mut peaks = Vec::new();
        for (s, rows) in [128, 1280, 0, 1].into_iter().enumerate() {
            let engine = &cluster.primary_engines[s];
            engine.create_table(&simple_schema(tid, "visible", "id", false))?;
            let hidden = TableId(80);
            engine.create_hidden_generation_table(
                &simple_schema(hidden, "visible", "id", false),
                &TableGeneration {
                    n: 2,
                    provider_fingerprint: "hidden".into(),
                    activated_at_ms: None,
                },
            )?;
            engine.delete_table(hidden)?;
            let snap = cluster.primary_stores[s].snapshot()?;
            assert_eq!(
                snap.get(&global_table_name_key("visible")?)?.as_deref(),
                Some(tid.get().to_be_bytes().as_slice())
            );
            assert!(snap.get(&global_table_generation_key(hidden)?)?.is_none());
            drop(snap);
            seed(engine, tid, rows, false)?;
            PEAK.set(0);
            engine.delete_table(tid)?;
            peaks.push(PEAK.get());
            assert!(matches!(engine.delete_table(tid), Err(Error::NotFound)));
        }
        eprintln!("peak live planner payload bytes for 128, 1280, 0, 1 rows: {peaks:?}");
        assert!(peaks[0] > peaks[3]);
        assert!(peaks[1] <= peaks[0] + 16 * 1024);
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[tid, TableId(80)], &cluster.slab)?;
        }
        Ok(())
    }

    #[test]
    fn publication_reuses_last_read_permit_and_rejects_changed_secondary() -> Result<()> {
        let cluster = K4TableCluster::new("publication-permit")?;
        let id = TableId(334);
        let other = TableId(335);
        let ctx = WriteContext {
            table_id: id,
            kind: WriteOpKind::PutItem,
        };
        for (s, engine) in cluster.primary_engines.iter().enumerate() {
            let store = &cluster.primary_stores[s];
            engine.create_table(&simple_schema(id, "meridian", "pk", false))?;
            let mut stale = write_tx::TableWriteTx::new(store.snapshot()?, cluster.slab.clone());
            stale.put(&keys::meta_key(other, b"late")?, b"late")?;
            engine.create_table(&simple_schema(other, "zenith", "pk", false))?;
            let _held = (1..store.limits().max_read_views)
                .map(|_| store.snapshot())
                .collect::<Result<Vec<_>>>()?;
            assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
            assert!(matches!(
                engine.validate_and_release_snapshot(&ctx, &mut stale),
                Err(Error::Conflict(_))
            ));
            let mut current = write_tx::TableWriteTx::new(store.snapshot()?, cluster.slab.clone());
            current.put(&keys::meta_key(other, b"late")?, b"late")?;
            engine.validate_and_release_snapshot(&ctx, &mut current)?;
            assert!(current.snapshot_ref().is_none());
            store.snapshot()?;
        }
        Ok(())
    }

    #[test]
    fn inline_drop_rejects_peer_insert_before_publication() -> Result<()> {
        let mut cluster = K4TableCluster::new("inline-drop-race")?;
        let id = TableId(333);
        let ctx = WriteContext {
            table_id: id,
            kind: WriteOpKind::DeleteTable,
        };
        for (s, engine) in cluster.primary_engines.iter().enumerate() {
            let store = &cluster.primary_stores[s];
            let peer = TableEngine::with_bridge(
                store.clone(),
                ReplicatedTableKvBridge::primary(store.clone(), cluster.follower_stores[s].clone()),
                cluster.slab.clone(),
                engine.branch_frame_format.clone(),
            );
            engine.create_table(&simple_schema(id, "polar_echo", "pk", false))?;
            let schema = engine.get_table_schema(id)?;
            let plan = super::DeleteTablePlan::new(
                &schema,
                keys::meta_key(id, b"schema")?,
                super::DeleteScope::Any,
            )?;
            let mut stale = write_tx::TableWriteTx::new(store.snapshot()?, cluster.slab.clone());
            plan.stage_catalog_delete(&mut stale, id)?;
            seed(&peer, id, 1, false)?;
            let generation = store.generation()?;
            assert!(matches!(
                engine.commit_drop(&ctx, stale),
                Err(Error::Conflict(_))
            ));
            assert_eq!(store.generation()?, generation);
            assert_eq!(engine.get_table_schema(id)?.id, id);
            assert!(
                store
                    .snapshot()?
                    .get(&super::lifecycle::dropping_key(id)?)?
                    .is_none()
            );
        }
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        for engine in &cluster.primary_engines {
            engine.delete_table(id)?;
        }
        cluster.restart();
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[id], &cluster.slab)?;
        }
        Ok(())
    }

    #[test]
    fn mismatched_drop_incarnation_cannot_resume() -> Result<()> {
        let (_dir, store) = temp_store("stale-drop.img", 16 << 20)?;
        let engine = TableEngine::new_for_test(store.clone());
        let id = TableId(328);
        engine.create_table(&simple_schema(id, "orion_signal", "pk", false))?;
        let wrong = engine.get_table_schema(id)?.incarnation ^ 1;
        let marker = super::lifecycle::dropping_key(id)?;
        store.transaction(|tx| tx.put(&marker, &wrong.to_be_bytes()))?;
        let generation = store.generation()?;
        assert!(matches!(engine.delete_table(id), Err(Error::Corruption(_))));
        assert_eq!(store.generation()?, generation);
        assert!(matches!(engine.get_table_schema(id), Err(Error::NotFound)));
        Ok(())
    }

    struct RejectSecondPage {
        bridge: Arc<ReplicatedTableKvBridge>,
        pages: std::sync::atomic::AtomicUsize,
        swap: Option<(TableEngine, contracts::table::TableName, TableId)>,
    }

    impl KvDurabilityPort for RejectSecondPage {
        fn before_write(&self, scope: u64) -> Result<()> {
            self.bridge.before_write(scope)?;
            if self.pages.load(std::sync::atomic::Ordering::SeqCst) == 1
                && let Some((peer, name, replacement)) = &self.swap
            {
                // The first page has been approved. Interleave a different engine
                // before release replay, while the original DDL guard is held.
                assert!(matches!(
                    peer.get_table_schema_by_name(name),
                    Err(Error::NotFound)
                ));
                peer.swap_table_name_binding(name, TableId(scope), *replacement, &|| 123)?;
            }
            Ok(())
        }
        fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
            use std::sync::atomic::Ordering;
            let ops = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
            let marker = super::lifecycle::dropping_key(TableId(scope))?;
            let releases = super::drop_release_prefix(TableId(scope))?;
            if ops
                .iter()
                .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(&releases)))
            {
                assert!(
                    ops.iter().any(
                        |op| matches!(op, KvBatchOp::Put(k, v) if *k == marker && v.len() > 8)
                    )
                );
                assert!(ops.iter().any(|op| matches!(op, KvBatchOp::Delete(_))));
                if self.pages.fetch_add(1, Ordering::SeqCst) == 1 {
                    return Err(Error::Conflict("reject second destructive page".into()));
                }
            } else if self.pages.load(Ordering::SeqCst) == 0 {
                assert!(
                    matches!(ops.as_slice(), [KvBatchOp::Put(k, v)] if *k == marker && v.len() == 8)
                );
            }
            self.bridge.commit_kv_ops(scope, encoded)
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            panic!("rejected drop acknowledged")
        }
    }

    #[test]
    fn second_page_failure_fences_live_handles_until_promoted_retry() -> Result<()> {
        use crate::test_support::{get, make_item, put, tkey};
        use contracts::table::TableName;
        let mut cluster = K4TableCluster::new("drop-fence")?;
        let id = TableId(331);
        let next = TableId(332);
        let marker = super::lifecycle::dropping_key(id)?;
        let name = TableName::parse("azimuth_events_331")?;
        for s in 0..cluster.shard_count() {
            let engine = &cluster.primary_engines[s];
            let p = &cluster.primary_stores[s];
            let f = &cluster.follower_stores[s];
            engine.create_table(&simple_schema(id, name.as_str(), "pk", false))?;
            engine.create_hidden_generation_table(
                &simple_schema(next, name.as_str(), "pk", false),
                &TableGeneration {
                    n: 2,
                    provider_fingerprint: "azimuth".into(),
                    activated_at_ms: None,
                },
            )?;
            let item = make_item("nadir", 1, 1, "custom", "observation", None, None);
            put(engine, id, item.clone())?;
            assert_eq!(
                get(engine, id, tkey("nadir", None), false)?,
                Some(item.clone())
            );
            seed(engine, id, volume::tree::MAX_SCAN + 8, true)?;
            let incarnation = engine.get_table_schema_by_name(&name)?.incarnation;
            let mut stale = write_tx::TableWriteTx::new(p.snapshot()?, cluster.slab.clone());
            engine.get_table_schema_for_write(&stale, id)?;
            stale.put(&keys::meta_key(id, b"late")?, b"late")?;
            let gate = Arc::new(RejectSecondPage {
                bridge: ReplicatedTableKvBridge::primary(p.clone(), f.clone()),
                pages: Default::default(),
                swap: (s % 2 == 0).then(|| (engine.clone(), name.clone(), next)),
            });
            let interrupted = TableEngine::with_bridge(
                p.clone(),
                gate.clone(),
                cluster.slab.clone(),
                engine.branch_frame_format.clone(),
            );
            assert!(matches!(
                interrupted.delete_table(id),
                Err(Error::Conflict(_))
            ));
            assert_eq!(gate.pages.load(std::sync::atomic::Ordering::SeqCst), 2);
            for store in [p, f] {
                let snap = store.snapshot()?;
                let progress = snap.get(&marker)?.unwrap();
                assert!(progress.starts_with(&incarnation.to_be_bytes()) && progress.len() > 8);
                assert!(snap.get(&progress[8..])?.is_none());
                assert!(
                    snap.scan_prefix(&super::drop_release_prefix(id)?, None, 1)?
                        .entries
                        .is_empty()
                );
                assert!(
                    !snap
                        .scan_prefix(&keys::meta_key(id, &[b'x'; 1024])?, None, 1)?
                        .entries
                        .is_empty()
                );
            }
            assert!(matches!(engine.get_table_schema(id), Err(Error::NotFound)));
            if s % 2 == 0 {
                assert_eq!(engine.get_table_schema_by_name(&name)?.id, next);
            } else {
                assert!(matches!(
                    engine.get_table_schema_by_name(&name),
                    Err(Error::NotFound)
                ));
                assert!(engine.list_tables()?.is_empty());
            }
            assert!(matches!(
                get(engine, id, tkey("nadir", None), false),
                Err(Error::NotFound)
            ));
            assert!(put(engine, id, item).is_err());
            let ctx = WriteContext {
                table_id: id,
                kind: WriteOpKind::PutItem,
            };
            assert!(
                engine
                    .commit_write_tx_locked_deferred(id, &ctx, stale)
                    .is_err()
            );
            if s % 2 != 0 {
                engine.swap_table_name_binding(&name, id, next, &|| 123)?;
            }
        }
        cluster.restart();
        for s in 0..cluster.shard_count() {
            let f = &cluster.follower_stores[s];
            let p = &cluster.primary_stores[s];
            let promoted = TableEngine::with_bridge(
                f.clone(),
                ReplicatedTableKvBridge::primary(f.clone(), p.clone()),
                cluster.slab.clone(),
                cluster.follower_engines[s].branch_frame_format.clone(),
            );
            assert!(matches!(
                promoted.get_table_schema(id),
                Err(Error::NotFound)
            ));
            promoted.delete_table(id)?;
            assert_eq!(promoted.get_table_schema_by_name(&name)?.id, next);
            assert!(matches!(promoted.delete_table(id), Err(Error::NotFound)));
            promoted.delete_table(next)?;
        }
        cluster.restart();
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[id, next], &cluster.slab)?;
            for store in stores {
                let snap = store.snapshot()?;
                assert!(snap.get(&marker)?.is_none());
                assert!(snap.get(&global_table_name_key(name.as_str())?)?.is_none());
                for tid in [id, next] {
                    assert!(snap.get(&global_table_id_key(tid)?)?.is_none());
                    assert!(snap.get(&global_table_generation_key(tid)?)?.is_none());
                }
            }
        }
        Ok(())
    }

    thread_local! {
        static PEER: Cell<Option<Arc<std::sync::Barrier>>> = const { Cell::new(None) };
    }

    pub(super) fn wait_for_peer() {
        if let Some(barrier) = PEER.take() {
            barrier.wait();
        }
    }

    #[test]
    fn shared_manifest_release_survives_concurrent_and_serial_retries() -> Result<()> {
        use crate::engine::hybrid::codec::ColdSparseManifest;
        use contracts::slab::SlabPort;
        let mut cluster = K4TableCluster::new("shared-manifest")?;
        let id = TableId(337);
        let key = ColdSparseManifest::meta_key(id, 1)?;
        let marker = super::lifecycle::dropping_key(id)?;
        let mut survivors = Vec::new();
        for (s, engine) in cluster.primary_engines.iter().enumerate() {
            engine.create_table(&simple_schema(id, "shared_manifest", "id", false))?;
            let incarnation = engine.get_table_schema(id)?.incarnation;
            let ptr = cluster.slab.put(&[s as u8 + 1; 512])?;
            let survivor = cluster.slab.pin_batch(&[ptr])?[0];
            survivors.push(survivor);
            let encoded = ColdSparseManifest {
                manifest_epoch: 1,
                buckets: [(1, vec![ptr])].into(),
            }
            .encode()?;
            let ctx = WriteContext {
                table_id: id,
                kind: WriteOpKind::DeleteTable,
            };
            engine.execute_write_tx(
                id,
                &WriteContext {
                    table_id: id,
                    kind: WriteOpKind::BatchWrite,
                },
                |tx| tx.put_cold_manifest(id, key.clone(), encoded, u64::from(ptr.raw_len)),
            )?;
            let store = &cluster.primary_stores[s];
            let peer = TableEngine::with_bridge(
                store.clone(),
                ReplicatedTableKvBridge::primary(store.clone(), cluster.follower_stores[s].clone()),
                cluster.slab.clone(),
                engine.branch_frame_format.clone(),
            );
            let mut fence = write_tx::TableWriteTx::new(store.snapshot()?, cluster.slab.clone());
            fence.put(&marker, &incarnation.to_be_bytes())?;
            engine.commit_drop(&ctx, fence)?.flush();
            let raw = store.snapshot()?.get(&key)?.unwrap();
            let progress = keys::meta_key(id, b"drop_progress")?;
            let releases = super::drop_release_prefix(id)?;
            let retry = |handle: &TableEngine| {
                handle.drop_manifest(&ctx, &key, &raw, &progress, &releases, 0)
            };
            if s % 2 == 0 {
                let barrier = Arc::new(std::sync::Barrier::new(2));
                std::thread::scope(|scope| {
                    let run = |handle: &TableEngine| {
                        PEER.set(Some(barrier.clone()));
                        retry(handle)
                    };
                    let other = scope.spawn(move || run(&peer));
                    let results = [run(engine), other.join().unwrap()];
                    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
                    assert!(results.iter().any(|r| matches!(r, Err(Error::Conflict(_)))));
                });
            } else {
                retry(engine)?;
                assert!(matches!(retry(&peer), Err(Error::Conflict(_))));
            }
            assert_eq!(
                store
                    .snapshot()?
                    .scan_prefix(&releases, None, 2)?
                    .entries
                    .len(),
                1
            );
            engine.delete_table(id)?;
            assert_eq!(cluster.slab.get(&survivor)?, vec![s as u8 + 1; 512]);
        }
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        for (s, survivor) in survivors.iter().enumerate() {
            assert!(matches!(
                cluster.primary_engines[s].delete_table(id),
                Err(Error::NotFound)
            ));
            assert_eq!(cluster.slab.get(survivor)?, vec![s as u8 + 1; 512]);
            // Two pins originally. Exactly one must still be live and
            // releasing it once must retire this distinct extent.
            let before = cluster.slab.cas_index().live_bytes();
            cluster.slab.release(survivor)?;
            assert!(cluster.slab.cas_index().live_bytes() < before);
        }
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[id], &cluster.slab)?;
        }
        Ok(())
    }

    struct StopBeforeCleanup {
        bridge: Arc<ReplicatedTableKvBridge>,
        prefix: Vec<u8>,
    }
    impl KvDurabilityPort for StopBeforeCleanup {
        fn before_write(&self, scope: u64) -> Result<()> {
            self.bridge.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
            let ops = decode_tkv1_ops(encoded, &Tkv1Limits::default(), |_| true)?;
            if ops
                .iter()
                .any(|op| matches!(op,KvBatchOp::Delete(key) if key.starts_with(&self.prefix)))
            {
                return Err(Error::Conflict("stop before intent cleanup".into()));
            }
            self.bridge.commit_kv_ops(scope, encoded)
        }
        fn after_commit(&self, _: u64, _: u64) -> Result<()> {
            panic!("drop must not be acknowledged before release cleanup")
        }
    }

    #[test]
    fn publication_delete_drains_vector_retirements_after_promotion() -> Result<()> {
        use crate::{
            engine::vector_migration::stage_retirement,
            test_support::{full_schema, slab_live_extent_count},
        };
        use contracts::{
            slab::{SlabPort, release_intent::MANIFEST_RELEASE_TAG},
            table::{
                QuantizationKind, TransactId,
                ddl_publication::{Change, DirectDdlStore, Plan},
                decision::{DecisionId, Outcome},
            },
        };

        const ROOT: &str = "PUBLICATION_VECTOR_DROP_ROOT";
        let tag = "publication-vector-drop";
        let tid = TableId(396);
        let name = "retiring-vectors";
        let delete = |schema| Plan {
            schema,
            change: Change::Delete,
            transition_ms: 1,
        };
        let id = DecisionId::publication(TransactId([17; 16]));
        let index = keys::deterministic_index_id("vec-idx");
        let directory = keys::spfresh_dir_key(tid, index)?;
        let releases = keys::spfresh_dir_release_prefix(tid, index)?;
        let manifests = keys::meta_key(tid, MANIFEST_RELEASE_TAG)?;
        let ctx = WriteContext {
            table_id: tid,
            kind: WriteOpKind::VectorDirectoryMigration,
        };
        if let Some(root) = std::env::var_os(ROOT) {
            let promoted = K4TableCluster::open_at(tag, Some(std::path::Path::new(&root)), true)?;
            assert_eq!(
                slab_live_extent_count(&promoted.slab),
                2 * promoted.shard_count() as u64
            );
            for engine in &promoted.primary_engines {
                {
                    let snap = engine.store.snapshot()?;
                    for prefix in [&releases, &manifests] {
                        assert_eq!(snap.scan_prefix(prefix, None, 1)?.entries.len(), 1);
                    }
                }
                let image = engine.ddl_image(id)?.unwrap();
                let plan = delete(contracts::table::decode_table_schema(&image)?);
                engine.settle_ddl(&plan, id, &image, Outcome::Commit)?;
                engine.settle_ddl(&plan, id, &image, Outcome::Commit)?;
            }
            return Ok(());
        }
        let mut cluster = K4TableCluster::new(tag)?;
        let plan = delete(full_schema(tid, name, QuantizationKind::Float32, 128, 7));
        let image = contracts::table::encode_table_schema(&plan.schema)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            engine.create_table(&plan.schema)?;
            let old = cluster.slab.put(&[shard as u8 + 1; 4096])?;
            let cold = cluster.slab.put(&[shard as u8 + 9; 4096])?;
            engine.execute_write_tx(tid, &ctx, |tx| {
                stage_retirement(tx, &releases, &directory, &[old])?;
                stage_retirement(
                    tx,
                    &manifests,
                    &keys::spfresh_cold_meta_key(tid, index)?,
                    &[cold],
                )
            })?;
            engine.stage_ddl(&plan, id, &image)?;
            {
                let _shard = engine.lock_write_shard(tid);
                let maintenance = super::lifecycle::Retirement::Maintenance(&ctx);
                assert!(matches!(
                    engine.drain_vector_directory_release_locked(maintenance, &releases),
                    Err(Error::OutcomeUnknown(_))
                ));
                assert!(matches!(
                    engine.drain_manifest_releases(maintenance),
                    Err(Error::OutcomeUnknown(_))
                ));
            }
            assert!(matches!(
                engine.delete_table(tid),
                Err(Error::OutcomeUnknown(_))
            ));
            assert!(matches!(
                engine.settle_ddl(&plan, id, b"foreign", Outcome::Commit),
                Err(Error::Conflict(_))
            ));
        }
        let dir = cluster._owned_dir.take().unwrap();
        drop(cluster);
        let module = module_path!().split_once("::").unwrap().1;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(format!(
                "{module}::publication_delete_drains_vector_retirements_after_promotion"
            ))
            .env(ROOT, dir.path())
            .status()?;
        assert!(status.success());
        let recovered = K4TableCluster::open_at(tag, Some(dir.path()), false)?;
        for stores in [&recovered.primary_stores, &recovered.follower_stores] {
            assert_zero_residual_storage(stores, &[tid], &recovered.slab)?;
            for store in stores {
                let snap = store.snapshot()?;
                super::publication::check_id(&snap, tid)?;
                super::publication::check_name(&snap, name)?;
                super::publication::check_list(&snap)?;
                assert!(snap.get(&global_table_id_key(tid)?)?.is_none());
                assert!(snap.get(&global_table_name_key(name)?)?.is_none());
            }
        }
        for engine in recovered
            .primary_engines
            .iter()
            .chain(&recovered.follower_engines)
        {
            assert!(engine.released_ddl(id)?);
            assert!(engine.ddl_image(id)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn drop_replays_committed_releases_after_restart_and_promotion() -> Result<()> {
        let mut cluster = K4TableCluster::new("drop-replay")?;
        let tid = TableId(81);
        let prefix = super::drop_release_prefix(tid)?;
        let schema = keys::meta_key(tid, b"schema")?;
        for s in 0..cluster.shard_count() {
            let primary = &cluster.primary_engines[s];
            primary.create_table(&simple_schema(tid, "recover", "id", false))?;
            seed(primary, tid, volume::tree::MAX_SCAN + 1, true)?;
            assert!(matches!(
                cluster.follower_engines[s].delete_table(tid),
                Err(Error::Conflict(_))
            ));
            let p = &cluster.primary_stores[s];
            let f = &cluster.follower_stores[s];
            let interrupted = TableEngine::with_bridge(
                p.clone(),
                Arc::new(StopBeforeCleanup {
                    bridge: ReplicatedTableKvBridge::primary(p.clone(), f.clone()),
                    prefix: prefix.clone(),
                }),
                cluster.slab.clone(),
                primary.branch_frame_format.clone(),
            );
            assert!(matches!(
                interrupted.delete_table(tid),
                Err(Error::Conflict(_))
            ));
            for store in [p, f] {
                let snap = store.snapshot()?;
                assert!(snap.get(&schema)?.is_some());
                assert_eq!(snap.scan_prefix(&prefix, None, 1)?.entries.len(), 1);
            }
        }
        assert!(cluster.slab.cas_index().live_bytes() > 0);
        cluster.restart();
        for s in 0..cluster.shard_count() {
            let f = &cluster.follower_stores[s];
            let p = &cluster.primary_stores[s];
            let promoted = TableEngine::with_bridge(
                f.clone(),
                ReplicatedTableKvBridge::primary(f.clone(), p.clone()),
                cluster.slab.clone(),
                cluster.follower_engines[s].branch_frame_format.clone(),
            );
            promoted.delete_table(tid)?;
        }
        cluster.restart();
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
            for store in stores {
                let snap = store.snapshot()?;
                assert!(snap.get(&global_table_id_key(tid)?)?.is_none());
                assert!(snap.get(&global_table_name_key("recover")?)?.is_none());
            }
        }
        Ok(())
    }
    // Exercise the full wire-size example without creating 300,000 durable CAS
    // replay tokens in the small test WAL. The K4 test below uses real pins.
    #[test]
    fn manifest_batches_cross_default_transfer_limit_and_require_valid_trailer() -> Result<()> {
        use crate::engine::vector_tiering::{ColdListExtent, ColdVectorManifest};
        use contracts::slab::SlabPort;
        let cluster = K4TableCluster::new("manifest-wire")?;
        let tid = TableId(83);
        let key = ColdVectorManifest::meta_key(tid, 1)?;
        let ptr = cluster.slab.put(&[1; 512])?;
        let mut encoded = ColdVectorManifest {
            manifest_epoch: 1,
            lists: (0..5)
                .map(|id| {
                    (
                        id,
                        ColdListExtent {
                            posting_ptr: ptr,
                            raw_chunk_vecs: 1,
                            raw_ptrs: vec![ptr; 59_999],
                        },
                    )
                })
                .collect(),
        }
        .encode()?;
        let limits = Tkv1Limits::default();
        assert!(encoded.len() > limits.max_transfer_bytes);
        let mut total = 0;
        let mut count = 0;
        let mut finished = false;
        let prefix = super::drop_release_prefix(tid)?;
        codec::cold_manifest::visit_release_batches(
            &key,
            &encoded,
            cluster.slab.as_ref(),
            0,
            volume::tree::MAX_SCAN,
            |batch, next| {
                assert!(batch.len() <= volume::tree::MAX_SCAN);
                let mut tx = write_tx::TableWriteTx::new(
                    cluster.primary_stores[0].snapshot()?,
                    cluster.slab.clone(),
                );
                super::stage_release(&mut tx, &prefix, &key, batch)?;
                assert!(tx.estimated_tkv1_bytes() < limits.max_transfer_bytes);
                total += tx.estimated_tkv1_bytes();
                count += batch.len();
                finished = next.is_none();
                Ok(())
            },
        )?;
        assert!(finished && total > limits.max_transfer_bytes);
        assert_eq!(count, 300_000);
        *encoded.last_mut().unwrap() ^= 1;
        let err = codec::cold_manifest::visit_release_batches(
            &key,
            &encoded,
            cluster.slab.as_ref(),
            299_904,
            volume::tree::MAX_SCAN,
            |_, _| panic!("corrupt trailer must never authorize release"),
        );
        assert!(matches!(err, Err(Error::Corruption(_))));
        cluster.slab.release(&ptr)?;
        assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
        Ok(())
    }

    // Keep each live-token set within the fixture WAL and constrain every replicated batch.
    const DROP_BYTES: usize = 16 * 1024;

    struct InterruptManifest {
        bridge: Arc<ReplicatedTableKvBridge>,
        progress: Vec<u8>,
        stop_at: u64,
    }

    thread_local! {
        static PEAK_TX: Cell<usize> = const { Cell::new(0) };
        static CHECKPOINT: Cell<u64> = const { Cell::new(0) };
    }

    impl KvDurabilityPort for InterruptManifest {
        fn before_write(&self, scope: u64) -> Result<()> {
            self.bridge.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
            let limits = Tkv1Limits {
                max_transfer_bytes: DROP_BYTES,
                max_ops: 4,
                ..Default::default()
            };
            let ops = decode_tkv1_ops(encoded, &limits, |_| true)?;
            PEAK_TX.set(PEAK_TX.get().max(encoded.len()));
            for op in ops {
                if let KvBatchOp::Put(key, bytes) = op
                    && key == self.progress
                {
                    let ordinal = u64::from_be_bytes(bytes[..8].try_into().unwrap());
                    assert_eq!(ordinal, CHECKPOINT.get() + volume::tree::MAX_SCAN as u64);
                    if ordinal == self.stop_at {
                        return Err(Error::Conflict("interrupt manifest checkpoint".into()));
                    }
                    CHECKPOINT.set(ordinal);
                }
            }
            self.bridge.commit_kv_ops(scope, encoded)
        }
        fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
            assert_eq!(self.stop_at, 0);
            self.bridge.after_commit(scope, generation)
        }
    }

    #[test]
    fn oversized_manifest_resumes_with_bounded_release_commits() -> Result<()> {
        use crate::engine::{
            hybrid::codec::ColdSparseManifest,
            vector_tiering::{ColdListExtent, ColdVectorManifest},
        };
        use codec::cold_manifest::PEAK_CHUNK;
        use contracts::slab::SlabPort;
        let tid = TableId(82);
        let progress = keys::meta_key(tid, b"drop_progress")?;
        let releases = super::drop_release_prefix(tid)?;
        let batch = volume::tree::MAX_SCAN as u64;
        for s in 0..4 {
            let mut cluster = K4TableCluster::new("drop-manifests")?;
            let primary = &cluster.primary_engines[s];
            primary.create_table(&simple_schema(tid, "manifest", "id", false))?;
            let len = if s % 2 == 0 {
                512
            } else {
                contracts::slab::MAX_CHUNK_BYTES as usize
            };
            let ptr = cluster.slab.put(&vec![42; len])?;
            let count = if s < 2 { 4352 } else { 5120 };
            let mut pins = vec![ptr];
            while pins.len() < count {
                pins.extend(
                    cluster
                        .slab
                        .pin_batch(&vec![ptr; (count - pins.len()).min(128)])?,
                );
            }
            let (key, encoded) = if s % 2 == 0 {
                let manifest = ColdVectorManifest {
                    manifest_epoch: 1,
                    lists: [(
                        1,
                        ColdListExtent {
                            posting_ptr: pins.pop().unwrap(),
                            raw_chunk_vecs: 1,
                            raw_ptrs: pins,
                        },
                    )]
                    .into(),
                };
                (ColdVectorManifest::meta_key(tid, 1)?, manifest.encode()?)
            } else {
                let manifest = ColdSparseManifest {
                    manifest_epoch: 1,
                    buckets: (0u32..).zip(pins.chunks(256).map(<[_]>::to_vec)).collect(),
                };
                (ColdSparseManifest::meta_key(tid, 1)?, manifest.encode()?)
            };
            assert!(encoded.len() > DROP_BYTES);
            assert!(count * ptr.encoded_len() > DROP_BYTES);
            let size = encoded.len();
            primary.execute_write_tx(
                tid,
                &WriteContext {
                    table_id: tid,
                    kind: WriteOpKind::BatchWrite,
                },
                |tx| {
                    tx.put_cold_manifest(
                        tid,
                        key.clone(),
                        encoded,
                        count as u64 * u64::from(ptr.raw_len),
                    )
                },
            )?;
            let p = &cluster.primary_stores[s];
            let f = &cluster.follower_stores[s];
            let raw = p.snapshot()?.get(&key)?.unwrap();
            assert!(codec::decode_slab_row_ptrs(&raw)?.len() > 1);
            let interrupted = TableEngine::with_bridge(
                p.clone(),
                Arc::new(InterruptManifest {
                    bridge: ReplicatedTableKvBridge::primary(p.clone(), f.clone()),
                    progress: progress.clone(),
                    stop_at: 3 * batch,
                }),
                cluster.slab.clone(),
                primary.branch_frame_format.clone(),
            );
            CHECKPOINT.set(0);
            PEAK_TX.set(0);
            PEAK_CHUNK.set(0);
            assert!(matches!(
                interrupted.delete_table(tid),
                Err(Error::Conflict(_))
            ));
            for store in [p, f] {
                let snap = store.snapshot()?;
                assert_eq!(snap.get(&key)?.as_deref(), Some(&raw[..]));
                assert!(
                    snap.get(&progress)?
                        .unwrap()
                        .starts_with(&(2 * batch).to_be_bytes())
                );
                assert_eq!(snap.scan_prefix(&releases, None, 3)?.entries.len(), 2);
            }
            let ctx = WriteContext {
                table_id: tid,
                kind: WriteOpKind::DeleteTable,
            };
            assert!(matches!(
                primary.drop_manifest(&ctx, &key, &raw, &progress, &releases, batch),
                Err(Error::Conflict(_))
            ));
            assert!(matches!(
                primary.drain_drop_releases(&ctx, &releases),
                Err(Error::Conflict(_))
            ));
            drop(interrupted);
            cluster.restart();
            let f = &cluster.follower_stores[s];
            let p = &cluster.primary_stores[s];
            let promoted = TableEngine::with_bridge(
                f.clone(),
                Arc::new(InterruptManifest {
                    bridge: ReplicatedTableKvBridge::primary(f.clone(), p.clone()),
                    progress: progress.clone(),
                    stop_at: 0,
                }),
                cluster.slab.clone(),
                cluster.follower_engines[s].branch_frame_format.clone(),
            );
            promoted.delete_table(tid)?;
            let peak = PEAK_CHUNK.get()
                + PEAK_TX.get()
                + (volume::tree::MAX_SCAN + codec::decode_slab_row_ptrs(&raw)?.len())
                    * size_of::<ExtentPtr>()
                + raw.len();
            eprintln!(
                "manifest {size} bytes, peak chunk + transaction + pointers + row {peak} bytes"
            );
            assert!(PEAK_CHUNK.get() > 0 && peak < 320 * 1024);
            drop(promoted);
            cluster.restart();
            for stores in [&cluster.primary_stores, &cluster.follower_stores] {
                assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
            }
        }
        Ok(())
    }
}
