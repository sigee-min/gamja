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
    !schema.is_platform_managed() && !schema.gsis.is_empty()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            codec::{decode_cdc_record, decode_tagged_or_slab, encode_cdc_record},
            cold_runtime::test_slab_port_for_store,
        },
        test_support::{simple_schema, temp_store, tkey},
    };
    use contracts::table::{
        AttributeValue, Item, MAX_ITEM_BYTES, PartitionId, StreamSpecification, StreamViewType,
    };

    fn streamed_schema() -> TableSchema {
        let mut schema = simple_schema(TableId(1), "cdc", "pk", false);
        schema.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewAndOldImages),
            label_ms: 1,
        });
        schema
    }

    #[test]
    fn transition_frames_match_golden_and_owned_records() -> Result<()> {
        let (_dir, store) = temp_store("cdc-frames.img", 32 << 20)?;
        let slab = test_slab_port_for_store(&store);
        let mut tx = TableWriteTx::new(store.snapshot()?, slab.clone());
        let schema = streamed_schema();
        let key = tkey("k", None);
        let old = Item::from([("v".into(), AttributeValue::B(vec![1]))]);
        let new = Item::from([("v".into(), AttributeValue::B(vec![2]))]);
        // Captured from the owned encoder before transition borrowing.
        for (seq, old_item, new_item, golden) in [
            (
                1,
                None,
                Some(&old),
                concat!(
                    "474a434430310000000000000001000000000000000200000000000000010000",
                    "000000000003000004106b000000000100000017474a54423031010600000001",
                    "0000000176020000000101"
                ),
            ),
            (
                2,
                Some(&old),
                Some(&new),
                concat!(
                    "474a434430310000000000000001000000000000000200000000000000020000",
                    "000000000003010004106b0000000100000017474a5442303101060000000100",
                    "000001760200000001010100000017474a544230310106000000010000000176",
                    "020000000102"
                ),
            ),
            (
                3,
                Some(&new),
                None,
                concat!(
                    "474a434430310000000000000001000000000000000200000000000000030000",
                    "000000000003020004106b0000000100000017474a5442303101060000000100",
                    "0000017602000000010200"
                ),
            ),
        ] {
            let transition = ItemTransition {
                schema: &schema,
                partition_id: PartitionId(2),
                key: &key,
                old: &crate::engine::projection::RowPreimage::for_cdc(old_item.cloned()),
                new_item,
                preencoded_raw: None,
                timestamp_ms: 3,
                cdc: CdcEmission::DemandGated,
            };
            assert!(maybe_emit_cdc_tx(&mut tx, &transition)?);
            tx.with_value(&keys::cdc_key(schema.id, seq)?, |raw| {
                let frame = decode_tagged_or_slab(slab.as_ref(), raw)?;
                assert_eq!(model::hex::encode(&frame), golden);
                let record = decode_cdc_record(&frame)?;
                assert_eq!(encode_cdc_record(&record)?, &*frame);
                Ok(())
            })?
            .expect("staged CDC frame");
        }
        Ok(())
    }

    #[test]
    fn near_limit_modify_respects_demand_and_rejects_oversize_before_staging() -> Result<()> {
        let (_dir, store) = temp_store("cdc-limit.img", 32 << 20)?;
        let slab = test_slab_port_for_store(&store);
        let mut tx = TableWriteTx::new(store.snapshot()?, slab.clone());
        let schema = streamed_schema();
        let disabled = simple_schema(schema.id, "cdc", "pk", false);
        let key = tkey("k", None);
        let binary = |byte, len| Item::from([("v".into(), AttributeValue::B(vec![byte; len]))]);
        let size = MAX_ITEM_BYTES - 127;
        let old = crate::engine::projection::RowPreimage::for_cdc(Some(binary(1, size)));
        let new = binary(2, size);
        let oversized = binary(3, MAX_ITEM_BYTES + 1);
        let mut transition = ItemTransition {
            schema: &disabled,
            partition_id: PartitionId(2),
            key: &key,
            old: &old,
            new_item: Some(&new),
            preencoded_raw: None,
            timestamp_ms: 3,
            cdc: CdcEmission::DemandGated,
        };
        assert!(!maybe_emit_cdc_tx(&mut tx, &transition)?);
        transition.schema = &schema;
        transition.new_item = Some(&oversized);
        assert!(matches!(
            maybe_emit_cdc_tx(&mut tx, &transition),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(tx.staged_len(), 0);
        transition.new_item = Some(&new);
        let view = transition_record(&transition, 1, CdcEventKind::Modify);
        assert!(std::ptr::eq(view.key, &key));
        assert!(std::ptr::eq(
            view.old_image.unwrap(),
            old.item.as_ref().unwrap()
        ));
        assert!(std::ptr::eq(view.new_image.unwrap(), &new));
        assert!(maybe_emit_cdc_tx(&mut tx, &transition)?);
        tx.with_value(&keys::cdc_key(schema.id, 1)?, |raw| {
            let frame = decode_tagged_or_slab(slab.as_ref(), raw)?;
            let record = decode_cdc_record(&frame)?;
            assert_eq!(record.old_image.as_ref(), old.item.as_ref());
            assert_eq!(record.new_image.as_ref(), Some(&new));
            Ok(())
        })?
        .expect("staged CDC modify");
        Ok(())
    }
}
