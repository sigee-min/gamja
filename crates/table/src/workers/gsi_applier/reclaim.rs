//! Bounded time-only CDC reclamation, fenced by the mandatory GSI cursor.

use super::{GsiApplier, INVALID_CDC_SEQ, INVALID_GSI_ACK};
use crate::{
    engine::{
        WriteContext, WriteOpKind,
        cdc_gate::{
            GSI_CURSOR_META, has_async_gsi, is_cdc_stream_expired, read_u64_meta_snap,
            read_u64_meta_tx,
        },
        codec::{decode_cdc_from_snapshot_with_limit, release_slab_blob_tx},
        projection::{load_counters_tx, save_counters_tx},
        store_io::scan_snapshot_range,
        stream_gen::{
            find_prunable_stream_gen_labels, load_stored_stream_gens_tx, prune_stream_gens_tx,
        },
    },
    keys,
};
use contracts::table::{TableId, TableSchema, TableStreamRecord, encoded_cdc_record_wire_bytes};
use model::{Error, Result};
use volume::Snapshot;

/// Maximum serialized CDC record payload returned in a single `PollCdcResp` (2 MiB).
///
/// Stays strictly below `MAX_WIRE_FRAME_BYTES` (8 MiB) even when polling large `MODIFY`
/// records with two 400 KiB images.
pub(crate) const MAX_CDC_POLL_WIRE_BYTES: usize = 2 * 1024 * 1024;

/// Outcome of one bounded CDC retention reclamation step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CdcReclaimStep {
    pub deleted: usize,
    pub has_more: bool,
}

impl GsiApplier<'_> {
    /// Deletes only expired records that are no longer required for GSI projection.
    /// Every deletion stages the original slab release in the same durable write transaction.
    pub fn reclaim_expired_cdc(&self, table_id: TableId, limit: usize) -> Result<usize> {
        Ok(self.reclaim_expired_cdc_step(table_id, limit)?.deleted)
    }

    /// Bounded CDC retention pass that handles nonmonotonic record timestamps across clock
    /// regressions by scanning a fixed sequence horizon per sweep. New inserts cannot extend the
    /// sweep indefinitely or prevent expired records behind the cursor from being revisited.
    pub fn reclaim_expired_cdc_step(
        &self,
        table_id: TableId,
        limit: usize,
    ) -> Result<CdcReclaimStep> {
        if limit == 0 {
            return Ok(CdcReclaimStep::default());
        }
        let schema = self.engine.get_table_schema(table_id)?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        {
            let _guard = self.engine.lock_write_shard(table_id);
            if self.engine.drain_cdc_releases_locked(&ctx)? {
                return Ok(CdcReclaimStep {
                    deleted: 0,
                    has_more: true,
                });
            }
        }
        let incarnation_fp = schema.incarnation_fingerprint();
        let snap = self.engine.store.snapshot()?;
        let high = read_u64_meta_snap(&snap, table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
        let eligible_upper = if has_async_gsi(&schema) {
            high.min(read_u64_meta_snap(
                &snap,
                table_id,
                GSI_CURSOR_META,
                INVALID_GSI_ACK,
            )?)
        } else {
            high
        };
        if eligible_upper == 0 {
            drop(snap);
            self.engine.clear_cdc_reclaim_cursor(table_id);
            let now = (self.engine.now_ms)();
            self.prune_expired_stream_generations(
                table_id,
                incarnation_fp,
                now,
                self.engine.cdc_retention_ms,
            )?;
            return Ok(CdcReclaimStep::default());
        }
        let now = (self.engine.now_ms)();
        let retention = self.engine.cdc_retention_ms;
        let prefix = keys::cdc_prefix(table_id)?;
        // Capture only once per logical sweep, even as the CDC tail or GSI cursor advances.
        let (after, upper) = self
            .engine
            .cdc_reclaim_cursor(table_id, incarnation_fp)
            .filter(|&(after, upper)| after < upper && upper <= eligible_upper)
            .unwrap_or((0, eligible_upper));
        let end = match upper.checked_add(1) {
            Some(seq) => Some(keys::cdc_key(table_id, seq)?),
            None => keys::prefix_end(&prefix),
        };
        // Bound both candidates and the write batch, regardless of table size.
        let limit = limit.min(contracts::table::MAX_CDC_POLL_LIMIT).min(
            (self.engine.store.limits().write_limit().operations / 2)
                .saturating_sub(2)
                .max(1),
        );
        let scan_budget = limit
            .saturating_mul(4)
            .clamp(64, contracts::table::MAX_CDC_POLL_LIMIT * 4);
        let start = keys::cdc_key(table_id, after + 1)?;

        let mut candidates = Vec::new();
        let mut scanned = 0usize;
        let mut last_seen_seq = None;
        let mut hit_budget = false;
        scan_snapshot_range(&snap, &start, end.as_deref(), None, true, |k, v| {
            let record = decode_cdc_from_snapshot_with_limit(
                &snap,
                self.engine.slab_port().as_ref(),
                v,
                schema.max_item_bytes(),
            )?;
            let sequence_bytes = k
                .strip_prefix(prefix.as_slice())
                .filter(|suffix| suffix.len() == 8)
                .ok_or_else(|| Error::corruption("invalid CDC sequence key"))?;
            if record.table_id != table_id
                || record.sequence != model::binary::read_u64_be(sequence_bytes)?
            {
                return Err(Error::corruption("CDC record does not match its key"));
            }
            scanned += 1;
            last_seen_seq = Some(record.sequence);
            if is_cdc_stream_expired(record.timestamp_ms, now, retention) {
                candidates.push((record.sequence, k.to_vec()));
            }
            if candidates.len() >= limit || scanned >= scan_budget {
                hit_budget = true;
                return Ok(false);
            }
            Ok(true)
        })?;
        // A budget hit exactly at the horizon is also the end of the sweep.
        let completed_full_pass = !hit_budget || last_seen_seq == Some(upper);
        drop(snap);

        if completed_full_pass {
            self.engine.clear_cdc_reclaim_cursor(table_id);
        } else if let Some(seq) = last_seen_seq {
            self.engine
                .set_cdc_reclaim_cursor(table_id, incarnation_fp, seq, upper);
        }

        if candidates.is_empty() {
            if completed_full_pass {
                self.prune_expired_stream_generations(table_id, incarnation_fp, now, retention)?;
            }
            return Ok(CdcReclaimStep {
                deleted: 0,
                has_more: false,
            });
        }
        self.engine.bridge.before_write(&ctx)?;
        let deleted = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let current = self.engine.get_table_schema_for_write(tx, table_id)?;
            if current.incarnation_fingerprint() != incarnation_fp {
                return Ok(0);
            }
            load_stored_stream_gens_tx(tx, table_id, current.stream_specification.as_ref())?;
            let upper = if has_async_gsi(&current) {
                read_u64_meta_tx(tx, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?
            } else {
                u64::MAX
            };
            let mut count = 0;
            for (seq, key) in &candidates {
                if *seq <= upper
                    && let Some(raw) = tx.get(key)?
                {
                    if !contracts::slab::acquisition::row::owned(&raw)
                        && !crate::engine::cdc_gate::pins::retire(tx, table_id, *seq, &raw)?
                    {
                        release_slab_blob_tx(tx, Some(&raw))?;
                    }
                    tx.delete(key)?;
                    count += 1;
                }
            }
            if count != 0 {
                let mut counters = load_counters_tx(tx, table_id)?;
                counters.cdc_events_pending = counters.cdc_events_pending.saturating_sub(count);
                save_counters_tx(tx, table_id, &counters)?;
            }
            Ok(count as usize)
        })?;
        let mut releases_pending = false;
        if deleted != 0 {
            {
                let _guard = self.engine.lock_write_shard(table_id);
                releases_pending = self.engine.drain_cdc_releases_locked(&ctx)?;
            }
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        if completed_full_pass {
            self.prune_expired_stream_generations(table_id, incarnation_fp, now, retention)?;
        }
        Ok(CdcReclaimStep {
            deleted,
            has_more: releases_pending || (deleted != 0 && !completed_full_pass),
        })
    }

    fn prune_expired_stream_generations(
        &self,
        table_id: TableId,
        incarnation_fp: u64,
        now_ms: u64,
        retention_ms: u64,
    ) -> Result<()> {
        let snap = self.engine.store.snapshot()?;
        let prunable = find_prunable_stream_gen_labels(&snap, table_id, now_ms, retention_ms)?;
        drop(snap);
        if prunable.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;
        let pruned = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let current = self.engine.get_table_schema_for_write(tx, table_id)?;
            if current.incarnation_fingerprint() != incarnation_fp {
                return Ok(false);
            }
            prune_stream_gens_tx(tx, &current, &prunable)
        })?;
        if pruned {
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        Ok(())
    }
}

pub(crate) fn scan_cdc_after_snap(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    schema: &TableSchema,
    after_sequence: u64,
    limit: usize,
) -> Result<Vec<TableStreamRecord>> {
    let Some(next) = after_sequence.checked_add(1) else {
        return Ok(Vec::new());
    };
    let start = keys::cdc_key(schema.id, next)?;
    let end = keys::prefix_end(&keys::cdc_prefix(schema.id)?);
    let max_item_bytes = schema.max_item_bytes();
    let mut records = Vec::new();
    let mut wire_bytes = 0usize;
    scan_snapshot_range(snap, &start, end.as_deref(), None, true, |_, v| {
        let rec = decode_cdc_from_snapshot_with_limit(snap, slab, v, max_item_bytes)?;
        let rec_bytes = encoded_cdc_record_wire_bytes(&rec)?;
        if !records.is_empty() && wire_bytes.saturating_add(rec_bytes) > MAX_CDC_POLL_WIRE_BYTES {
            return Ok(false);
        }
        wire_bytes = wire_bytes.saturating_add(rec_bytes);
        records.push(rec);
        Ok(records.len() < limit)
    })?;
    Ok(records)
}
