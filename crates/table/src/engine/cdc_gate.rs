//! Demand-gated `/cdc/` emission policy and decoupled consumer watermark metadata.

pub(crate) mod pins;

use crate::{
    engine::{codec::tx_cdc::CdcRecordRef, projection::ItemTransition, write_tx::TableWriteTx},
    keys,
};
use contracts::table::{CdcEventKind, TableId, TableSchema};
use model::{Error, Result};
use volume::Snapshot;

/// Mandatory GSI consumer's persistent cursor in the per-consumer CDC cursor keyspace.
pub(crate) const GSI_CURSOR_META: &[u8] = b"cdc_cursor/gsi-applier";
/// Default time-based CDC retention window.
pub const CDC_STREAM_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;

/// Controls whether [`crate::engine::projection::apply_item_transition`] may emit a `/cdc/` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdcEmission {
    /// Gate `/cdc/` emission on active consumer demand:
    /// Asynchronous GSI/vector upkeep or metadata-enabled external streams.
    DemandGated,
    /// Unconditionally suppress `/cdc/` emission (internal partition split import/purge).
    Suppress,
}

/// Returns `true` when `schema` requires asynchronous `GsiApplier` projection (user tables with GSIs).
///
/// Platform-managed tables materialize GSIs synchronously in the write transaction and never
/// emit `/cdc/` records for GSI maintenance.
#[inline]
pub const fn has_async_gsi(schema: &TableSchema) -> bool {
    schema.has_async_gsi()
}

/// Canonical SSOT predicate deciding whether a table mutation emits a `/cdc/` outbox record.
#[inline]
pub fn should_emit_cdc(schema: &TableSchema) -> bool {
    has_async_gsi(schema)
        || !schema.vector_indexes.is_empty()
        || !schema.sparse_indexes.is_empty()
        || !schema.payload_indexes.is_empty()
        || !schema.multi_vector_indexes.is_empty()
        || schema.stream_enabled()
}

/// Retention uses the configured wall-clock window; a clock moving backwards cannot expire data.
pub const fn is_cdc_stream_expired(
    record_timestamp_ms: u64,
    now_ms: u64,
    retention_ms: u64,
) -> bool {
    now_ms.saturating_sub(record_timestamp_ms) >= retention_ms
}

pub(crate) fn decode_u64_be_meta(raw: Option<&[u8]>, msg: &'static str) -> Result<u64> {
    match raw {
        None => Ok(0),
        Some(b) if b.len() == 8 => model::binary::read_u64_be(b),
        Some(_) => Err(Error::corruption(msg)),
    }
}

pub(crate) fn read_u64_meta_snap(
    snap: &Snapshot,
    table_id: TableId,
    meta_name: &[u8],
    msg: &'static str,
) -> Result<u64> {
    let key = keys::meta_key(table_id, meta_name)?;
    Ok(snap
        .get_with(&key, |raw| decode_u64_be_meta(Some(raw), msg))?
        .unwrap_or(0))
}

pub(crate) fn read_u64_meta_tx(
    tx: &TableWriteTx,
    table_id: TableId,
    meta_name: &[u8],
    msg: &'static str,
) -> Result<u64> {
    let key = keys::meta_key(table_id, meta_name)?;
    Ok(tx
        .with_value(&key, |raw| decode_u64_be_meta(Some(raw), msg))?
        .unwrap_or(0))
}

fn transition_record<'a>(
    transition: &ItemTransition<'a>,
    sequence: u64,
    kind: CdcEventKind,
) -> CdcRecordRef<'a> {
    CdcRecordRef {
        table_id: transition.schema.id,
        partition_id: transition.partition_id,
        sequence,
        timestamp_ms: transition.timestamp_ms,
        kind,
        key: transition.key,
        old_image: transition.old.item.as_ref(),
        new_image: transition.new_item,
    }
}

/// Appends one ordered `/cdc/<seq>` record if `transition.cdc` permits and table demand is active.
/// Returns `Ok(true)` iff a `/cdc/` record was staged.
pub(crate) fn maybe_emit_cdc_tx(
    tx: &mut TableWriteTx,
    transition: &ItemTransition<'_>,
) -> Result<bool> {
    if transition.cdc == CdcEmission::Suppress {
        return Ok(false);
    }
    let schema = transition.schema;
    let table_id = schema.id;
    if !should_emit_cdc(schema) {
        return Ok(false);
    }
    let kind = match (transition.old.item.as_ref(), transition.new_item) {
        (None, Some(_)) => CdcEventKind::Insert,
        (Some(_), Some(_)) => CdcEventKind::Modify,
        (Some(_), None) => CdcEventKind::Remove,
        (None, None) => return Ok(false),
    };
    let seq_key = keys::meta_key(table_id, b"cdc_seq")?;
    let cur_seq = read_u64_meta_tx(tx, table_id, b"cdc_seq", "invalid cdc_seq metadata length")?;
    let next_seq = cur_seq
        .checked_add(1)
        .ok_or_else(|| Error::ResourceExhausted("CDC sequence overflow".into()))?;
    let rec = transition_record(transition, next_seq, kind);
    let c_key = keys::cdc_key(table_id, next_seq)?;
    let cdc_val = rec.encode_for_write_tx(tx, schema.max_item_bytes())?;
    if tx.journaled() {
        pins::record(tx, table_id, next_seq, &cdc_val)?;
    }
    tx.put_owned(c_key, cdc_val)?;
    tx.put(&seq_key, &next_seq.to_be_bytes())?;
    Ok(true)
}

