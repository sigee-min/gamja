use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        codec::{mark_row_expired, row_is_expired},
        hybrid::proj::{has_sparse_cleanup_tx, prune_expired_sparse_postings_tx},
        projection::{ItemTransition, RowPreimage, apply_item_transition, load_row_preimage_tx},
        store_io::scan_snapshot_range,
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, is_write_op_limit_error},
    },
    keys,
};
#[cfg(test)]
use contracts::table::Item;
use contracts::table::{TableConflict, TableId, TableKey, TableSchema};
use model::Result;
use volume::AppendedPageBudgetExceeded;

/// Micro-batch TTL expiration worker scanning `/ttl/` up to `now_secs` without full-table scans.
pub struct TtlReaper<'a> {
    engine: &'a TableEngine,
}

impl<'a> TtlReaper<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Reaps up to `batch_limit` expired items whose TTL timestamp `<= now_secs`.
    /// Oversized legacy rows may require bounded sparse cleanup before the final deletion.
    pub fn reap_expired_once(
        &self,
        table_id: TableId,
        now_secs: u64,
        batch_limit: usize,
    ) -> Result<usize> {
        if batch_limit == 0 {
            return Ok(0);
        }
        let schema = self.engine.get_table_schema(table_id)?;
        if !schema.ttl.as_ref().is_some_and(|t| t.enabled) {
            return Ok(0);
        }

        let expired = self.collect_expired_keys(table_id, now_secs, batch_limit)?;
        if expired.is_empty() {
            return Ok(0);
        }

        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::TtlReap,
        };
        self.engine.bridge.before_write(&ctx)?;

        let mut chunk_limit =
            (self.engine.store.limits().write_limit().operations / 12).clamp(1, 64);
        let max_bytes = (self.engine.store.limits().max_transfer_bytes / 2).max(64 * 1024);
        let mut reaped = 0usize;
        let now_ms = (self.engine.now_ms)();

        let mut pos = 0usize;
        while pos < expired.len() {
            let chunk = &expired[pos..];
            chunk_limit = chunk_limit.min(chunk.len());
            let attempt = self.engine.execute_write_tx(table_id, &ctx, |tx| {
                self.reap_chunk_tx(tx, table_id, chunk, chunk_limit, max_bytes, now_ms)
            });
            let (processed, count) = match attempt {
                // Retry only definite budget rejections. A smaller transaction
                // still commits the root, retirement and release intents together.
                Err(error)
                    if chunk_limit > 1
                        && (is_write_op_limit_error(&error)
                            || TableEngine::is_write_byte_limit_error(&error)) =>
                {
                    chunk_limit = chunk_limit.div_ceil(2);
                    continue;
                }
                Err(error) if AppendedPageBudgetExceeded::from_error(&error).is_some() => {
                    if chunk_limit > 1 {
                        chunk_limit = chunk_limit.div_ceil(2);
                    } else if !self.advance_sparse_cleanup(&ctx, &chunk[0])? {
                        return Err(error);
                    } else {
                        // Leave the TTL key pending while later expirations get a turn.
                        pos += 1;
                    }
                    continue;
                }
                result => result?,
            };
            reaped += count;
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
            pos += processed;
        }
        Ok(reaped)
    }

    fn advance_sparse_cleanup(
        &self,
        ctx: &WriteContext,
        (ttl_key, key): &(Vec<u8>, TableKey),
    ) -> Result<bool> {
        let mut bucket_limit = keys::SPARSE_EXTENT_BUCKETS as usize;
        loop {
            let attempt = self.engine.execute_write_tx(ctx.table_id, ctx, |tx| {
                let schema = self.engine.get_table_schema_for_write(tx, ctx.table_id)?;
                let can_resume = if load_expired_row_tx(tx, &schema, ttl_key, key)?.is_some() {
                    let row_key = keys::row_key(ctx.table_id, key)?;
                    let mut raw = tx.get(&row_key)?.ok_or(model::Error::NotFound)?;
                    if row_is_expired(&raw) {
                        prune_expired_sparse_postings_tx(tx, &schema, key, bucket_limit)?
                    } else if has_sparse_cleanup_tx(tx, &schema, key)? {
                        // Commit the visibility change before any postings can be removed.
                        mark_row_expired(&mut raw)?;
                        tx.put_owned(row_key, raw)?;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                };
                Ok((can_resume, !tx.is_empty()))
            });
            match attempt {
                Err(error)
                    if bucket_limit > 1
                        && AppendedPageBudgetExceeded::from_error(&error).is_some() =>
                {
                    bucket_limit = bucket_limit.div_ceil(2);
                }
                result => {
                    let (can_resume, wrote) = result?;
                    if wrote {
                        self.engine
                            .bridge
                            .after_commit(ctx, self.engine.store.generation()?)?;
                    }
                    return Ok(can_resume);
                }
            }
        }
    }

    fn collect_expired_keys(
        &self,
        table_id: TableId,
        now_secs: u64,
        batch_limit: usize,
    ) -> Result<Vec<(Vec<u8>, TableKey)>> {
        let snap = self.engine.store.snapshot()?;
        let start = keys::ttl_prefix(table_id)?;
        let end = keys::ttl_upper_bound(table_id, now_secs)?;
        let mut expired = Vec::new();
        scan_snapshot_range(&snap, &start, Some(&end), None, true, |k, _v| {
            let (_ts, key) = keys::decode_ttl_key(table_id, k)?;
            expired.push((k.to_vec(), key));
            Ok(expired.len() < batch_limit)
        })?;
        Ok(expired)
    }

    fn reap_chunk_tx(
        &self,
        tx: &mut TableWriteTx,
        table_id: TableId,
        expired: &[(Vec<u8>, TableKey)],
        max_per_tx: usize,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<(usize, usize)> {
        let schema = self.engine.get_table_schema_for_write(tx, table_id)?;
        let retirement = crate::engine::kv_retirement::owns(&schema);
        if retirement {
            self.engine.limit_table_write_ops(tx)?;
        }
        let mut processed = 0usize;
        let mut chunk_reaped = 0usize;
        for (ttl_k, key) in expired.iter().take(max_per_tx) {
            if self.reap_single_entry(tx, &schema, ttl_k, key, now_ms)? {
                chunk_reaped += 1;
            }
            processed += 1;
            if tx.estimated_tkv1_bytes() >= max_bytes {
                break;
            }
        }
        if retirement {
            self.engine
                .validate_batch_write_bytes(tx, &mut Default::default(), processed > 1)?;
        }
        Ok((processed, chunk_reaped))
    }

    fn reap_single_entry(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        ttl_k: &[u8],
        key: &TableKey,
        now_ms: u64,
    ) -> Result<bool> {
        let Some(old) = load_expired_row_tx(tx, schema, ttl_k, key)? else {
            return Ok(false);
        };
        let replacement = if crate::engine::kv_retirement::owns(schema)
            && matches!(&key.sk,Some(contracts::table::KeyScalar::String(sk)) if sk==contracts::table::kv_retirement::WATERMARK_SK)
        {
            Some(crate::engine::kv_retirement::expire_legacy(
                tx,
                schema.id,
                key,
                old.item.as_ref().ok_or(model::Error::NotFound)?,
            )?)
        } else {
            None
        };
        apply_item_transition(
            tx,
            ItemTransition {
                schema,
                partition_id: self.engine.default_partition_id,
                key,
                old: &old,
                new_item: replacement.as_ref(),
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            },
        )?;
        Ok(true)
    }
}

fn load_expired_row_tx(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    ttl_key: &[u8],
    key: &TableKey,
) -> Result<Option<RowPreimage>> {
    if tx.get(ttl_key)?.is_none() {
        return Ok(None);
    }
    let row_key = keys::row_key(schema.id, key)?;
    match enforce_no_active_2pc_lock(tx, &row_key, None) {
        Ok(()) => {}
        Err(err) if TableConflict::of(&err) == Some(TableConflict::ItemLocked) => return Ok(None),
        Err(err) => return Err(err),
    }
    let row = load_row_preimage_tx(tx, &row_key, schema.max_item_bytes())?;
    if row.item.is_none() {
        tx.delete(ttl_key)?;
        return Ok(None);
    }
    // An index candidate is only a hint. Rebuild the exact deadline key
    // from the locked row so renewal or recreation cannot retire a live root.
    let attr = &schema.ttl.as_ref().ok_or(model::Error::NotFound)?.attr_name;
    let current = crate::engine::projection::parse_ttl_secs(
        row.item.as_ref().ok_or(model::Error::NotFound)?,
        attr,
    )?;
    if current
        .map(|ts| keys::ttl_key(schema.id, ts, key))
        .transpose()?
        .as_deref()
        != Some(ttl_key)
    {
        tx.delete(ttl_key)?;
        return Ok(None);
    }
    Ok(Some(row))
}

#[cfg(test)]
mod tests;
