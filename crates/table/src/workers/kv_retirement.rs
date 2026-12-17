//! One lease-fenced retirement step. The durable continuation is the
//! current family and its remaining ordered range. Delete from its front
//! and retain the barrier until a later snapshot proves exhaustion.
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        kv_retirement::{family, generation, high, owns, slot},
        projection::{
            ItemTransition, apply_item_transition, enforce_split_range_tx, load_row_preimage_tx,
            load_row_tx,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, is_write_op_limit_error},
    },
    keys,
};
use contracts::{
    slab::release_intent::RELEASE_INTENT_PREFIX,
    table::{
        KeyScalar, TableId, TableSchema,
        kv_retirement::{
            ATTR_VERSION, META_SK, Retirement, SUBROW_PREFIXES, local_release_items, number,
        },
    },
};
use model::{Error, Result};

impl TableEngine {
    /// Returns the number of rows, release intents or completed barriers
    /// committed. A lost reply is resolved by the next read fence and a
    /// fresh snapshot. Only partition scheduling is volatile.
    pub fn drain_kv_retirement_once(&self, id: TableId, limit: usize) -> Result<usize> {
        if limit == 0 {
            return Ok(0);
        }
        if !owns(self.get_table_schema(id)?.as_ref()) {
            return Ok(0);
        }
        let prefix = keys::kv_retirement_prefix(id)?;
        self.bridge.read_fence(id, None)?;
        let mut limit = limit.min(volume::tree::MAX_SCAN);
        let resume = self.kv_retirement_resume.lock().clone();
        let after = resume.as_deref().filter(|key| key.starts_with(&prefix));
        let snapshot = self.store.snapshot()?;
        let mut work = snapshot.scan_prefix(&prefix, after, limit)?;
        if work.entries.is_empty() && after.is_some() {
            work = snapshot.scan_prefix_until(&prefix, None, after, limit)?;
        }
        drop(snapshot);
        let Some((first, value)) = work.entries.first() else {
            return Ok(0);
        };
        let (pk, suffix) = keys::decode_order_key(&first[prefix.len()..])?;
        // Skip every suffix of this partition, including newly queued work.
        // The prefix end is a synthetic boundary, never a suffixed work key.
        // Rotate even on failure. A retry always starts at the partition head.
        let partition = keys::kv_work_key(id, &pk, &[])?;
        *self.kv_retirement_resume.lock() = keys::prefix_end(&partition);
        let ctx = WriteContext {
            table_id: id,
            kind: WriteOpKind::BatchWrite,
        };
        self.bridge.before_write(&ctx)?;
        // Release outside the table write lock. Replaying an approved
        // release after demotion or a lost ack uses the same persisted token.
        let mut released = 0;
        if suffix.starts_with(RELEASE_INTENT_PREFIX) {
            let mut items = Vec::new();
            for (key, raw) in &work.entries {
                if !key.starts_with(&partition) {
                    break;
                }
                let (_, intent) = keys::decode_order_key(&key[prefix.len()..])?;
                if !intent.starts_with(RELEASE_INTENT_PREFIX) {
                    break;
                }
                let refs = local_release_items(self.slab_port().as_ref(), intent, raw)?;
                if !items.is_empty() && items.len() + refs.len() > limit {
                    break;
                }
                items.extend(refs);
                released += 1;
            }
            if !items.is_empty() {
                self.slab_port().release_idempotent_batch(&items)?;
            }
        }
        loop {
            let result = self.execute_write_tx(id, &ctx, |tx| {
                let schema = self.get_table_schema_for_write(tx, id)?;
                if !owns(&schema) {
                    return Err(Error::corruption("unexpected KVStore work owner"));
                }
                self.limit_table_write_ops(tx, [schema.as_ref()])?;
                let mut count = 0;
                if released > 0 {
                    for (key, raw) in work.entries.iter().take(released.min(limit)) {
                        if tx.value_equals(key, raw)? {
                            tx.delete(key)?;
                            count += 1;
                        }
                    }
                } else if tx.value_equals(first, value)? {
                    enforce_split_range_tx(tx, id, &pk)?;
                    // A competing cleaner could have staged new releases
                    // since discovery. Never pass a pending intent.
                    let head = tx
                        .snapshot_ref()
                        .ok_or(Error::NotFound)?
                        .scan_prefix(&partition, None, 1)?;
                    if head.entries.first().is_none_or(|(key, _)| key != first) {
                        return Ok(0);
                    }
                    let cursor = SUBROW_PREFIXES
                        .iter()
                        .position(|tag| tag.as_bytes() == value)
                        .ok_or_else(|| Error::corruption("invalid retirement cursor"))?;
                    let (removed, next) = self.delete_retired_children(
                        tx,
                        &schema,
                        &pk,
                        Retirement::bound(suffix)?,
                        cursor,
                        limit,
                    )?;
                    count = removed;
                    if count == 0 {
                        tx.delete(first)?;
                        count = 1;
                    } else if next != cursor {
                        tx.put(first, SUBROW_PREFIXES[next].as_bytes())?;
                    }
                }
                self.validate_batch_write_bytes(tx, &mut Default::default(), limit > 1)?;
                self.bridge.before_write(&ctx)?;
                Ok(count)
            });
            match result {
                Err(e)
                    if limit > 1
                        && (volume::AppendedPageBudgetExceeded::from_error(&e).is_some()
                            || is_write_op_limit_error(&e)
                            || Self::is_write_byte_limit_error(&e)) =>
                {
                    limit = limit.div_ceil(2)
                }
                result => {
                    let count = result?;
                    if count != 0 {
                        self.bridge.after_commit(&ctx, self.store.generation()?)?;
                    }
                    return Ok(count);
                }
            }
        }
    }

    fn delete_retired_children(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        pk: &KeyScalar,
        through: u64,
        cursor: usize,
        limit: usize,
    ) -> Result<(usize, usize)> {
        let id = schema.id;
        if high(tx, id, pk)? < through
            || (if let Some((root, _)) = load_row_tx(tx, id, &slot(pk, META_SK))? {
                number(&root, ATTR_VERSION)? <= through
            } else {
                false
            })
        {
            return Err(Error::corruption(
                "KVStore retirement crosses live generation",
            ));
        }
        let now = (self.now_ms)();
        let mut count = 0;
        let mut next = cursor;
        for (index, tag) in SUBROW_PREFIXES.into_iter().enumerate().skip(cursor) {
            let prefix = family(id, pk, tag)?;
            let last = family(id, pk, &format!("{tag}{through:016x}:"))?;
            let end = keys::prefix_end(&last);
            let page = tx
                .snapshot_ref()
                .ok_or(Error::NotFound)?
                .scan_prefix_until(&prefix, None, end.as_deref(), limit - count)?;
            for (raw, _) in &page.entries {
                let key = keys::decode_row_key(id, raw)?;
                if &key.pk != pk || generation(&key)? > through {
                    return Err(Error::corruption("invalid retirement range"));
                }
                enforce_no_active_2pc_lock(tx, raw)?;
                let old = load_row_preimage_tx(tx, raw, schema.max_item_bytes())?;
                apply_item_transition(
                    tx,
                    ItemTransition {
                        schema,
                        partition_id: self.default_partition_id,
                        key: &key,
                        old: &old,
                        new_item: None,
                        preencoded_raw: None,
                        timestamp_ms: now,
                        cdc: CdcEmission::DemandGated,
                    },
                )?;
                next = index;
                count += 1;
                if count == limit
                    || tx.estimated_tkv1_bytes() >= self.store.limits().max_transfer_bytes / 2
                {
                    return Ok((count, next));
                }
            }
        }
        Ok((count, next))
    }
}

#[cfg(test)]
mod tests;
