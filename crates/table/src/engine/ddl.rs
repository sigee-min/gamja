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

