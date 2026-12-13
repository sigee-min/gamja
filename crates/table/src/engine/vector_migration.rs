//! Owner activation of the SPFresh directory format on a table shard.

use super::{
    TableEngine, WriteContext, WriteOpKind,
    codec::{
        VecIndexManifest, decode_raw_or_slab, decode_slab_row_ptrs, encode_raw_or_slab_owned_tx,
        stored_raw_or_slab_bytes,
    },
};
use crate::keys;
use contracts::{
    slab::release_intent::{
        build_release_intent_entry_with_op_id, decode_release_intent_items,
        new_release_intent_op_id,
    },
    table::{TableId, decode_table_schema},
};
use model::{Error, Result};
use vector::spfresh::{
    NlistTarget,
    codec::{DIRECTORY_FORMAT_STAMP, migration::upgrade_directory},
};

impl TableEngine {
    /// Rewrite legacy directories before this shard owner serves its table indexes.
    /// Each directory and its byte accounting commit before the format stamp.
    pub fn activate_vector_directory_format(&self) -> Result<()> {
        // A hidden generation can become visible without another owner term.
        self.visit_tables_including_hidden(|schema| {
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
        // At most three commits. Notify even when a later phase fails, preserving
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
            let schema = decode_table_schema(&schema_raw)?;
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
                let stored = encode_raw_or_slab_owned_tx(tx, converted, None)?;
                tx.put_value_owned(key, stored)?;
                let old_ptrs = decode_slab_row_ptrs(&raw)?;
                if !old_ptrs.is_empty()
                    && let Some((intent_key, value)) = build_release_intent_entry_with_op_id(
                        b"table-vector-directory",
                        key,
                        new_release_intent_op_id()?,
                        &old_ptrs,
                    )?
                {
                    let mut scoped_key = release_prefix.clone();
                    scoped_key.extend_from_slice(&intent_key);
                    tx.put_owned(scoped_key, value)?;
                }
                let manifest_key = VecIndexManifest::meta_key(table_id, index_id)?;
                if let Some(raw) = tx.get(&manifest_key)? {
                    let mut manifest = VecIndexManifest::decode(&raw)?;
                    manifest.total_bytes = manifest
                        .total_bytes
                        .saturating_sub(old_bytes)
                        .saturating_add(new_bytes);
                    tx.put(&manifest_key, &manifest.encode())?;
                }
            }
            Ok(())
        })?;
        generations.extend(pending.generation);
        pending.flush();
        generations.extend(self.drain_vector_directory_release_locked(ctx, &release_prefix)?);

        let (_, pending) = self.run_write_tx_locked_deferred(table_id, ctx, |tx| {
            tx.put(stamp_key, &DIRECTORY_FORMAT_STAMP)
        })?;
        generations.extend(pending.generation);
        pending.flush();
        Ok(())
    }

    pub(super) fn drain_vector_directory_release_locked(
        &self,
        ctx: &WriteContext,
        prefix: &[u8],
    ) -> Result<Option<u64>> {
        // Keep the canonical intent key as a suffix in the replicated table keyspace.
        let page = self.store.snapshot()?.scan_prefix(prefix, None, 1)?;
        if page.next_cursor.is_some() {
            return Err(Error::corruption(
                "multiple SPFresh directory release intents",
            ));
        }
        if let Some((intent_key, value)) = page.entries.first() {
            let items = decode_release_intent_items(&intent_key[prefix.len()..], value)?;
            let (_, pending) = self.run_write_tx_locked_deferred(ctx.table_id, ctx, |tx| {
                tx.slab_port().release_idempotent_batch(&items)?;
                tx.delete(intent_key)
            })?;
            let generation = pending.generation;
            pending.flush();
            return Ok(generation);
        }
        Ok(None)
    }
}

fn valid_stamp(bytes: &[u8]) -> Result<bool> {
    if bytes != DIRECTORY_FORMAT_STAMP {
        return Err(Error::corruption(
            "unsupported SPFresh directory format stamp",
        ));
    }
    Ok(true)
}
