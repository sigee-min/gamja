//! Owner activation of the SPFresh directory format on a table shard.

use super::{
    TableEngine, WriteContext, WriteOpKind,
    codec::{
        decode_raw_or_slab, decode_slab_row_ptrs, encode_raw_or_slab_owned_tx,
        stored_raw_or_slab_bytes,
    },
    ddl::lifecycle::Retirement,
    vector_tiering::{ColdVectorManifest, load_cold_manifest_snap},
    write_tx::TableWriteTx,
};
use crate::keys;
use contracts::{
    slab::release_intent::{
        MANIFEST_RELEASE_TAG, build_release_intent_entry_with_op_id, decode_release_intent_items,
        new_release_intent_op_id,
    },
    table::{TableId, decode_persisted_table_schema},
};
use model::{Error, Result};
use vector::spfresh::{
    CentroidDirectory, NlistTarget,
    codec::{
        DIRECTORY_FORMAT_STAMP, DIRECTORY_ONLY_STAMP,
        migration::{upgrade_directory, upgrade_posting},
    },
};

impl TableEngine {
    /// Rewrite legacy directories before this shard owner serves its table indexes.
    /// Each directory and its byte accounting commit before the format stamp.
    pub fn activate_vector_directory_format(&self) -> Result<()> {
        // A hidden generation can become visible without another owner term.
        self.visit_tables_including_hidden(|schema| {
            if !schema.vector_indexes.is_empty() || !schema.sparse_indexes.is_empty() {
                let _guard = self.lock_write_shard(schema.id);
                self.drain_manifest_releases(Retirement::Maintenance(&WriteContext {
                    table_id: schema.id,
                    kind: WriteOpKind::VectorDirectoryMigration,
                }))?;
            }
            if !schema.vector_indexes.is_empty() {
                self.recover_lire_owner(schema.id)?;
            }
            for spec in &schema.vector_indexes {
                self.activate_vector_directory(
                    schema.id,
                    keys::deterministic_index_id(&spec.name),
                )?;
            }
            Ok(())
        })
    }

    fn activate_vector_directory(&self, table_id: TableId, index_id: u32) -> Result<()> {
        let key = keys::spfresh_dir_key(table_id, index_id)?;
        let stamp_key = keys::spfresh_dir_format_key(table_id, index_id)?;
        // Avoid gating a read-only activation, including on fenced followers.
        {
            let snap = self.store.snapshot()?;
            if snap.get_with(&stamp_key, valid_stamp)?.unwrap_or(false)
                || snap.get_with(&key, |_| Ok(()))?.is_none()
            {
                return Ok(());
            }
        }
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::VectorDirectoryMigration,
        };
        self.bridge.before_write(&ctx)?;
        // Notify even when a later phase fails, preserving
        // the original migration error and attempting every confirmed generation.
        let mut generations = Vec::with_capacity(3);
        let mut result =
            self.upgrade_vector_directory(&ctx, index_id, &key, &stamp_key, &mut generations);
        for generation in generations {
            let notified = self.bridge.after_commit(&ctx, generation);
            result = result.and(notified);
        }
        result
    }

    fn upgrade_vector_directory(
        &self,
        ctx: &WriteContext,
        index_id: u32,
        key: &[u8],
        stamp_key: &[u8],
        generations: &mut Vec<u64>,
    ) -> Result<()> {
        let table_id = ctx.table_id;
        let _maint = self.vector_maint_lock.lock();
        let _generation = self.posting_generation(table_id).write();
        let _guard = self.lock_write_shard(table_id);
        // Another owner operation may have completed or removed the directory during admission.
        let snap = self.store.snapshot()?;
        if snap.get_with(stamp_key, valid_stamp)?.unwrap_or(false) {
            return Ok(());
        }
        let Some(raw) = snap.get(key)? else {
            return Ok(());
        };
        drop(snap);
        let release_prefix = keys::spfresh_dir_release_prefix(table_id, index_id)?;
        let (_, pending) = self.run_write_tx_locked_deferred(table_id, ctx, |tx| {
            let schema_raw = tx
                .get(&keys::meta_key(table_id, b"schema")?)?
                .ok_or_else(|| Error::corruption("SPFresh directory has no stored table schema"))?;
            let schema = decode_persisted_table_schema(&schema_raw)?;
            let spec = schema
                .vector_indexes
                .iter()
                .find(|spec| keys::deterministic_index_id(&spec.name) == index_id)
                .ok_or_else(|| Error::corruption("SPFresh directory has no stored index spec"))?;
            let bytes = decode_raw_or_slab(tx.slab_port(), &raw)?;
            let target = NlistTarget::Configured(spec.nlist);
            if let Some(converted) = upgrade_directory(&bytes, target)? {
                let old_bytes = stored_raw_or_slab_bytes(&raw)? as u64;
                let new_bytes = converted.len() as u64;
                // Stage the replacement without the normal deferred slab release.
                tx.manifest = Some(self.manifest_write(table_id, key)?);
                let stored = encode_raw_or_slab_owned_tx(tx, converted, None)?;
                tx.put_value_owned(key, stored)?;
                retire_migration(
                    tx,
                    table_id,
                    &release_prefix,
                    key,
                    decode_slab_row_ptrs(&raw)?,
                )?;
                super::store_io::update_vector_total(tx, table_id, index_id, old_bytes, new_bytes)?;
            }
            Ok(())
        })?;
        generations.extend(pending.generation);
        pending.flush();
        generations.extend(self.drain_vector_directory_release_locked(
            Retirement::Maintenance(ctx),
            &release_prefix,
        )?);

        self.upgrade_postings(ctx, index_id, key, &release_prefix, generations)?;
        let (_, pending) = self.run_write_tx_locked_deferred(table_id, ctx, |tx| {
            tx.put(stamp_key, &DIRECTORY_FORMAT_STAMP)
        })?;
        generations.extend(pending.generation);
        pending.flush();
        Ok(())
    }

    /// One replicated replacement at a time, with its own durable release
    /// intent. Reopening verifies already converted postings before advancing.
    fn upgrade_postings(
        &self,
        ctx: &WriteContext,
        index_id: u32,
        key: &[u8],
        prefix: &[u8],
        generations: &mut Vec<u64>,
    ) -> Result<()> {
        let table_id = ctx.table_id;
        let slab = self.slab_port().as_ref();
        let snap = self.store.snapshot()?;
        let dir = snap
            .get_with(key, |v| {
                CentroidDirectory::decode(&decode_raw_or_slab(slab, v)?)
            })?
            .ok_or(Error::NotFound)?;
        let mut cold = load_cold_manifest_snap(&snap, slab, table_id, index_id)?;
        drop(snap);
        let cold_key = ColdVectorManifest::meta_key(table_id, index_id)?;
        for entry in &dir.entries {
            let lid = entry.list_id;
            let list_key = keys::vec_list_extent_key(table_id, index_id, lid)?;
            let raw_key = keys::vec_raw_extent_key(table_id, index_id, lid)?;
            let (_, pending) = self.run_write_tx_locked_deferred(table_id, ctx, |tx| {
                let hot = tx.get(&list_key)?;
                let raw = tx.get(&raw_key)?;
                if let Some(manifest) = cold.as_mut()
                    && let Some(extent) = manifest.lists.get_mut(&lid)
                {
                    if hot.is_some() || raw.is_some() {
                        return Err(Error::corruption("duplicate hot and cold posting"));
                    }
                    let bytes = slab.get(&extent.posting_ptr)?;
                    let chunks = slab.get_batch(&extent.raw_ptrs)?;
                    if chunks.len() != extent.raw_ptrs.len() {
                        return Err(Error::corruption("missing cold companion"));
                    }
                    let refs: Vec<&[u8]> = chunks.iter().map(AsRef::as_ref).collect();
                    if let Some(frame) =
                        upgrade_posting(&bytes, entry, &dir.config, extent.raw_chunk_vecs, &refs)?
                    {
                        let old = tx.get(&cold_key)?.ok_or(Error::NotFound)?;
                        let mut retired = decode_slab_row_ptrs(&old)?;
                        retired.push(extent.posting_ptr);
                        tx.manifest = Some(self.manifest_write(table_id, &cold_key)?);
                        extent.posting_ptr = tx.slab_put_chunk(&frame)?;
                        manifest.manifest_epoch = manifest
                            .manifest_epoch
                            .checked_add(1)
                            .ok_or_else(|| Error::corruption("cold epoch overflow"))?;
                        let stored = encode_raw_or_slab_owned_tx(tx, manifest.encode()?, None)?;
                        tx.put_value_owned(&cold_key, stored)?;
                        retire_migration(tx, table_id, prefix, &cold_key, retired)?;
                        super::store_io::update_vector_total(
                            tx,
                            table_id,
                            index_id,
                            bytes.len() as u64,
                            frame.len() as u64,
                        )?;
                    }
                } else {
                    let old = hot.ok_or_else(|| Error::corruption("missing posting frame"))?;
                    let bytes = decode_raw_or_slab(slab, &old)?;
                    let companion = raw
                        .as_deref()
                        .map(|v| decode_raw_or_slab(slab, v))
                        .transpose()?;
                    let chunks: Vec<&[u8]> = companion.iter().map(AsRef::as_ref).collect();
                    if let Some(frame) =
                        upgrade_posting(&bytes, entry, &dir.config, entry.count.max(1), &chunks)?
                    {
                        super::store_io::update_vector_total(
                            tx,
                            table_id,
                            index_id,
                            bytes.len() as u64,
                            frame.len() as u64,
                        )?;
                        tx.manifest = Some(self.manifest_write(table_id, &list_key)?);
                        let stored = encode_raw_or_slab_owned_tx(tx, frame, None)?;
                        tx.put_value_owned(&list_key, stored)?;
                        retire_migration(
                            tx,
                            table_id,
                            prefix,
                            &list_key,
                            decode_slab_row_ptrs(&old)?,
                        )?;
                    }
                }
                Ok(())
            })?;
            generations.extend(pending.generation);
            pending.flush();
            generations.extend(
                self.drain_vector_directory_release_locked(Retirement::Maintenance(ctx), prefix)?,
            );
        }
        self.invalidate_spfresh_index(table_id, index_id);
        Ok(())
    }

    pub(super) fn drain_vector_directory_release_locked(
        &self,
        retirement: Retirement<'_>,
        prefix: &[u8],
    ) -> Result<Option<u64>> {
        let ctx = retirement.context();
        let snap = self.store.snapshot()?;
        let page = snap.scan_prefix(prefix, None, 1)?;
        if page.next_cursor.is_some() {
            return Err(Error::corruption(
                "multiple SPFresh directory release intents",
            ));
        }
        if let Some((intent_key, value)) = page.entries.first() {
            let items = decode_release_intent_items(&intent_key[prefix.len()..], value)?;
            retirement.verify(&snap)?;
            let mut tx = self.write_tx_from_snapshot(snap);
            tx.slab_port().release_idempotent_batch(&items)?;
            tx.delete(intent_key)?;
            let pending = self.commit_write_tx_locked_deferred(ctx.table_id, ctx, tx)?;
            let generation = pending.generation;
            pending.flush();
            return Ok(generation);
        }
        Ok(None)
    }
}

fn valid_stamp(bytes: &[u8]) -> Result<bool> {
    if bytes == DIRECTORY_ONLY_STAMP {
        return Ok(false);
    }
    if bytes != DIRECTORY_FORMAT_STAMP {
        return Err(Error::corruption(
            "unsupported SPFresh directory format stamp",
        ));
    }
    Ok(true)
}

// A partially migrated index mixes unbound pre-upgrade extents with
// token-bound chunks from earlier postings in the same manifest.
fn retire_migration(
    tx: &mut TableWriteTx,
    table: TableId,
    prefix: &[u8],
    key: &[u8],
    ptrs: Vec<contracts::slab::ExtentPtr>,
) -> Result<()> {
    let bound_prefix = keys::meta_key(table, MANIFEST_RELEASE_TAG)?;
    let mut unbound = Vec::new();
    for ptr in ptrs {
        if !tx.retire_pin(table, key, ptr, &bound_prefix)? {
            unbound.push(ptr);
        }
    }
    stage_retirement(tx, prefix, key, &unbound)
}

pub(super) fn stage_retirement(
    tx: &mut TableWriteTx,
    prefix: &[u8],
    key: &[u8],
    old_ptrs: &[contracts::slab::ExtentPtr],
) -> Result<()> {
    if !old_ptrs.is_empty()
        && let Some((intent_key, value)) = build_release_intent_entry_with_op_id(
            b"table-vector-directory",
            key,
            new_release_intent_op_id()?,
            old_ptrs,
        )?
    {
        let mut scoped_key = prefix.to_vec();
        scoped_key.extend_from_slice(&intent_key);
        tx.put_owned(scoped_key, value)?;
    }
    Ok(())
}
