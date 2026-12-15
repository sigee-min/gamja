mod reclaim;

pub use self::reclaim::CdcReclaimStep;
pub(crate) use self::reclaim::scan_cdc_after_snap;
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::{GSI_CURSOR_META, has_async_gsi, read_u64_meta_snap, read_u64_meta_tx},
        codec::encode_lsi_value_with_limit,
        projection::{extract_gsi_keys, project_gsi_item},
        stream_gen::load_stream_gens_for_poll,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    ApplyGsiBatchReq, GsiMutation, PollCdcReq, PollCdcResp, TableId, TableSchema, TableStreamRecord,
};
use model::{Error, Result};
use std::collections::BTreeMap;
use volume::AppendedPageBudgetExceeded;

pub(super) const INVALID_CDC_SEQ: &str = "invalid cdc_seq metadata";
pub(super) const INVALID_GSI_ACK: &str = "invalid gsi-applier CDC cursor";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GsiApplyStep {
    pub applied: usize,
    /// The durable cursor is behind the CDC watermark observed by this pass.
    pub has_more: bool,
}

/// Ordered CDC outbox consumer and idempotent GSI applier. Cursor advancement never deletes records.
pub struct GsiApplier<'a> {
    pub(super) engine: &'a TableEngine,
}

impl<'a> GsiApplier<'a> {
    pub fn new(engine: &'a TableEngine) -> Self {
        Self { engine }
    }

    /// Polls ordered `/cdc/` records strictly after `req.after_sequence` up to `req.limit`.
    pub fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        req.validate()?;
        let snap = self.engine.store.snapshot()?;
        let schema = self
            .engine
            .get_table_schema_from_snap(&snap, req.table_id)?;
        let high_watermark = read_u64_meta_snap(&snap, req.table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
        let stream_generations = load_stream_gens_for_poll(&snap, &schema)?;
        let records = scan_cdc_after_snap(
            &snap,
            self.engine.slab_port().as_ref(),
            &schema,
            req.after_sequence,
            req.limit,
        )?;
        Ok(PollCdcResp {
            records,
            high_watermark,
            stream_generations,
        })
    }

    /// A batch polled before publication must never be retagged with a new directory.
    pub fn admit_routed_batch(&self, id: TableId, epoch: u64, first: u64) -> Result<()> {
        let snap = self.engine.store.snapshot()?;
        crate::engine::split::gsi::check_epoch(&snap, id, epoch)?;
        crate::engine::split::gsi::check_write(&snap, id)?;
        if read_u64_meta_snap(&snap, id, GSI_CURSOR_META, INVALID_GSI_ACK)? >= first {
            return Err(Error::conflict("GSI batch already covered by cursor"));
        }
        Ok(())
    }

    /// Advances the mandatory GSI cursor after a routed GSI batch succeeds.
    fn ack_gsi_cdc(&self, table_id: TableId, up_to_sequence: u64) -> Result<()> {
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::CdcAck,
        };
        self.engine.bridge.before_write(&ctx)?;
        let advanced = self.engine.execute_write_tx(table_id, &ctx, |tx| {
            let schema = self.engine.get_table_schema_for_write(tx, table_id)?;
            if !has_async_gsi(&schema) {
                return Ok(false);
            }
            let current = read_u64_meta_tx(tx, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?;
            let high = read_u64_meta_tx(tx, table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
            if up_to_sequence > high {
                return Err(Error::InvalidArgument(
                    "GSI cursor exceeds CDC high watermark".into(),
                ));
            }
            if up_to_sequence <= current {
                return Ok(false);
            }
            tx.put(
                &keys::meta_key(table_id, GSI_CURSOR_META)?,
                &up_to_sequence.to_be_bytes(),
            )?;
            Ok(true)
        })?;
        if advanced {
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        Ok(())
    }

    /// Consumes up to `limit` unacknowledged GSI CDC records from `table_id`, invokes `apply`
    /// once with the polled batch, and advances the GSI cursor idempotently without starving
    /// external `PollCdcReq` stream consumers.
    pub fn apply_cdc_batch<F>(
        &self,
        table_id: TableId,
        limit: usize,
        mut apply: F,
    ) -> Result<GsiApplyStep>
    where
        F: FnMut(&[TableStreamRecord]) -> Result<()>,
    {
        if limit == 0 {
            return Ok(GsiApplyStep::default());
        }
        let snap = self.engine.store.snapshot()?;
        let cur_ack = read_u64_meta_snap(&snap, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?;
        drop(snap);

        let polled = self.poll_cdc(&PollCdcReq {
            table_id,
            partition_id: self.engine.default_partition_id,
            after_sequence: cur_ack,
            limit: limit.min(contracts::table::MAX_CDC_POLL_LIMIT),
        })?;
        if polled.records.is_empty() {
            return Ok(GsiApplyStep::default());
        }
        let last_seq = polled.records.last().map_or(cur_ack, |r| r.sequence);
        apply(&polled.records)?;
        self.ack_gsi_cdc(table_id, last_seq)?;
        Ok(GsiApplyStep {
            applied: polled.records.len(),
            has_more: last_seq < polled.high_watermark,
        })
    }

    /// Atomically materializes all GSI entries across `records` into `volume::Store` in a
    /// single collapsed write transaction.
    pub fn apply_gsi_batch(
        &self,
        schema: &TableSchema,
        records: &[TableStreamRecord],
    ) -> Result<()> {
        let ops = collapse_gsi_ops(schema, records)?;
        if ops.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        self.engine.execute_write_tx(schema.id, &ctx, |tx| {
            let _ = self.engine.get_table_schema_for_write(tx, schema.id)?;
            apply_collapsed_gsi_ops_tx(tx, ops)
        })?;
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }

    /// Atomically materializes a prefix of local GSI updates and advances the durable cursor.
    /// CDC records are retained independently until the time-based reaper removes them.
    pub fn apply_local_gsi_batch(&self, table_id: TableId, limit: usize) -> Result<GsiApplyStep> {
        self.apply_local_at_epoch(table_id, limit, 1)
    }

    pub fn apply_local_at_epoch(
        &self,
        table_id: TableId,
        limit: usize,
        epoch: u64,
    ) -> Result<GsiApplyStep> {
        if limit == 0 {
            return Ok(GsiApplyStep::default());
        }
        let schema = self.engine.get_table_schema(table_id)?;
        if !has_async_gsi(&schema) {
            return Ok(GsiApplyStep::default());
        }
        let snap = self.engine.store.snapshot()?;
        let cur_ack = read_u64_meta_snap(&snap, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?;
        let high_watermark = read_u64_meta_snap(&snap, table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
        let records = scan_cdc_after_snap(
            &snap,
            self.engine.slab_port().as_ref(),
            &schema,
            cur_ack,
            limit.min(contracts::table::MAX_CDC_POLL_LIMIT),
        )?;
        drop(snap);
        if records.is_empty() {
            return Ok(GsiApplyStep::default());
        }
        let ack_key = keys::meta_key(table_id, GSI_CURSOR_META)?;
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        let mut prefix_limit = records.len();
        let step = loop {
            let attempt = self.engine.execute_write_tx(table_id, &ctx, |tx| {
                let schema = self.engine.get_table_schema_for_write(tx, table_id)?;
                crate::engine::split::gsi::check_epoch(
                    tx.snapshot_ref()
                        .ok_or(contracts::table::TableConflict::SnapshotReleased)?,
                    table_id,
                    epoch,
                )?;
                let latest_ack = read_u64_meta_tx(tx, table_id, GSI_CURSOR_META, INVALID_GSI_ACK)?;
                let first_unacked = records.partition_point(|r| r.sequence <= latest_ack);
                let pending = &records[first_unacked..];
                let prefix = &pending[..pending.len().min(prefix_limit)];
                let Some(last) = prefix.last() else {
                    return Ok(GsiApplyStep {
                        applied: 0,
                        has_more: latest_ack < high_watermark,
                    });
                };
                let ops = collapse_gsi_ops(&schema, prefix)?;
                apply_collapsed_gsi_ops_tx(tx, ops)?;
                tx.put(&ack_key, &last.sequence.to_be_bytes())?;
                Ok(GsiApplyStep {
                    applied: prefix.len(),
                    has_more: last.sequence < high_watermark,
                })
            });
            match attempt {
                // The durability path checks the complete frame, including the cursor
                // and any COW preimages. A projection failure is OutcomeUnknown.
                Err(error)
                    if prefix_limit > 1
                        && AppendedPageBudgetExceeded::from_error(&error).is_some() =>
                {
                    prefix_limit = prefix_limit.div_ceil(2);
                }
                result => break result?,
            }
        };
        if step.applied > 0 {
            self.engine
                .bridge
                .after_commit(&ctx, self.engine.store.generation()?)?;
        }
        Ok(step)
    }

    /// Atomically applies a routed batch of [`GsiMutation`] puts/deletes onto this owning
    /// partition in one write transaction.
    pub fn apply_gsi_mutations(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        let schema = self.engine.get_table_schema(req.table_id)?;
        req.validate_with_limit(schema.max_item_bytes())?;
        let mut ops: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for mutation in &req.mutations {
            match mutation {
                GsiMutation::Put {
                    index_name,
                    gsi_pk,
                    gsi_sk,
                    base_key,
                    projected_item,
                } => {
                    let gsi = schema
                        .gsis
                        .iter()
                        .find(|g| g.name == *index_name)
                        .ok_or_else(|| Error::InvalidArgument("GSI index not found".into()))?;
                    if gsi_pk.kind() != gsi.key_schema.partition_key.kind {
                        return Err(Error::InvalidArgument(
                            "GSI partition key type mismatch".into(),
                        ));
                    }
                    match (gsi_sk, &gsi.key_schema.sort_key) {
                        (Some(sk), Some(expected)) if sk.kind() == expected.kind => {}
                        (None, None) => {}
                        _ => {
                            return Err(Error::InvalidArgument(
                                "GSI sort key presence or type mismatch".into(),
                            ));
                        }
                    }
                    let gsi_id = keys::deterministic_index_id(&gsi.name);
                    let k = keys::gsi_key(schema.id, gsi_id, gsi_pk, gsi_sk.as_ref(), base_key)?;
                    let encoded =
                        encode_lsi_value_with_limit(projected_item, schema.max_item_bytes())?;
                    ops.insert(k, Some(encoded));
                }
                GsiMutation::Delete {
                    index_name,
                    gsi_pk,
                    gsi_sk,
                    base_key,
                } => {
                    let gsi = schema
                        .gsis
                        .iter()
                        .find(|g| g.name == *index_name)
                        .ok_or_else(|| Error::InvalidArgument("GSI index not found".into()))?;
                    let gsi_id = keys::deterministic_index_id(&gsi.name);
                    let k = keys::gsi_key(schema.id, gsi_id, gsi_pk, gsi_sk.as_ref(), base_key)?;
                    ops.insert(k, None);
                }
            }
        }
        if ops.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: schema.id,
            kind: WriteOpKind::GsiApply,
        };
        self.engine.bridge.before_write(&ctx)?;
        self.engine.execute_write_tx(schema.id, &ctx, |tx| {
            crate::engine::split::gsi::check_epoch(
                tx.snapshot_ref()
                    .ok_or(contracts::table::TableConflict::SnapshotReleased)?,
                schema.id,
                req.directory_epoch,
            )?;
            let _ = self.engine.get_table_schema_for_write(tx, schema.id)?;
            apply_collapsed_gsi_ops_tx(tx, ops)
        })?;
        self.engine
            .bridge
            .after_commit(&ctx, self.engine.store.generation()?)?;
        Ok(())
    }
}

pub(crate) fn collapse_gsi_ops(
    schema: &TableSchema,
    records: &[TableStreamRecord],
) -> Result<BTreeMap<Vec<u8>, Option<Vec<u8>>>> {
    let mut ops = BTreeMap::new();
    if schema.gsis.is_empty() || records.is_empty() {
        return Ok(ops);
    }
    let gsis: Vec<_> = schema
        .gsis
        .iter()
        .map(|gsi| (keys::deterministic_index_id(&gsi.name), gsi))
        .collect();
    for record in records {
        for &(gsi_id, gsi) in &gsis {
            let old_keys = record
                .old_image
                .as_ref()
                .and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());
            let new_keys = record
                .new_image
                .as_ref()
                .and_then(|item| extract_gsi_keys(item, gsi).ok().flatten());
            let old_k = match &old_keys {
                Some((gpk, gsk)) => Some(keys::gsi_key(
                    schema.id,
                    gsi_id,
                    gpk,
                    gsk.as_ref(),
                    &record.key,
                )?),
                None => None,
            };
            let new_k = match &new_keys {
                Some((gpk, gsk)) => Some(keys::gsi_key(
                    schema.id,
                    gsi_id,
                    gpk,
                    gsk.as_ref(),
                    &record.key,
                )?),
                None => None,
            };
            if let Some(ok) = old_k
                && new_k.as_ref() != Some(&ok)
            {
                ops.insert(ok, None);
            }
            if let (Some(nk), Some(item)) = (new_k, record.new_image.as_ref()) {
                let projected = project_gsi_item(item, schema, gsi);
                ops.insert(
                    nk,
                    Some(encode_lsi_value_with_limit(
                        &projected,
                        schema.max_item_bytes(),
                    )?),
                );
            }
        }
    }
    Ok(ops)
}

fn apply_collapsed_gsi_ops_tx(
    tx: &mut TableWriteTx,
    ops: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    for (key, val) in ops {
        match val {
            Some(encoded) => tx.put_owned(key, encoded)?,
            None => tx.delete_owned(key)?,
        }
    }
    Ok(())
}
