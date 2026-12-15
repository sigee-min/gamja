//! Durable per-partition stream generation bounds and preserved view types.

use crate::{
    engine::{
        cdc_gate::{is_cdc_stream_expired, read_u64_meta_tx},
        store_io::scan_snapshot_range,
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    MAX_STREAM_GENERATIONS, StreamGeneration, StreamSpecification, StreamViewType, TableId,
    TableSchema,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
};
use volume::Snapshot;

pub(crate) const STREAM_GENS_META: &[u8] = b"stream_gens";
const STREAM_GENS_VERSION: u16 = 1;
const INVALID_CDC_SEQ: &str = "invalid cdc_seq metadata";

/// Durable per-partition stream generation record with disablement timestamp for retention pruning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredStreamGeneration {
    pub generation: StreamGeneration,
    pub disabled_at_ms: Option<u64>,
}

impl StoredStreamGeneration {
    fn validate(&self) -> Result<()> {
        self.generation.validate()?;
        if self.generation.enabled != self.disabled_at_ms.is_none() {
            return Err(Error::corruption(
                "stream generation enabled flag disagrees with disabled_at_ms",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StreamGenerationsPayload(Vec<StoredStreamGeneration>);

impl Encode for StreamGenerationsPayload {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        if self.0.len() > MAX_STREAM_GENERATIONS {
            return Err(Error::InvalidArgument(
                "stream generations exceed maximum bound".into(),
            ));
        }
        w.write_u32_be(
            u32::try_from(self.0.len())
                .map_err(|_| Error::InvalidArgument("stream generations count overflow".into()))?,
        );
        for entry in &self.0 {
            entry.validate()?;
            w.write_u64_be(entry.generation.label_ms);
            w.write_u8(entry.generation.view_type.to_tag());
            w.write_u8(u8::from(entry.generation.enabled));
            w.write_u64_be(entry.generation.activation_seq);
            match entry.generation.closure_seq {
                Some(seq) => {
                    w.write_u8(1);
                    w.write_u64_be(seq);
                }
                None => w.write_u8(0),
            }
            match entry.disabled_at_ms {
                Some(ts) => {
                    w.write_u8(1);
                    w.write_u64_be(ts);
                }
                None => w.write_u8(0),
            }
        }
        Ok(())
    }
}

impl Decode for StreamGenerationsPayload {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let count = r.read_u32_be()? as usize;
        if count > MAX_STREAM_GENERATIONS {
            return Err(Error::corruption("stream generations count exceeds cap"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let label_ms = r.read_u64_be()?;
            let view_type = StreamViewType::from_tag(r.read_u8()?)?;
            let enabled = match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::corruption("invalid stream generation enabled flag")),
            };
            let activation_seq = r.read_u64_be()?;
            let closure_seq = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u64_be()?),
                _ => return Err(Error::corruption("invalid stream closure_seq option tag")),
            };
            let disabled_at_ms = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u64_be()?),
                _ => {
                    return Err(Error::corruption(
                        "invalid stream disabled_at_ms option tag",
                    ));
                }
            };
            let entry = StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms,
                    view_type,
                    enabled,
                    activation_seq,
                    closure_seq,
                },
                disabled_at_ms,
            };
            entry.validate()?;
            entries.push(entry);
        }
        Ok(Self(entries))
    }
}

pub(crate) fn encode_stream_generations(entries: &[StoredStreamGeneration]) -> Result<Vec<u8>> {
    let payload = StreamGenerationsPayload(entries.to_vec());
    encode_sealed_frame(
        Magic::TableStreamGenerations.as_bytes(),
        STREAM_GENS_VERSION,
        Endian::Big,
        4 + entries.len() * 36,
        &payload,
    )
}

pub(crate) fn decode_stream_generations(raw: &[u8]) -> Result<Vec<StoredStreamGeneration>> {
    let payload: StreamGenerationsPayload = decode_sealed_frame(
        raw,
        Magic::TableStreamGenerations.as_bytes(),
        STREAM_GENS_VERSION,
        Endian::Big,
        "table stream generations",
    )?;
    Ok(payload.0)
}

pub(crate) fn load_stored_stream_gens_snap(
    snap: &Snapshot,
    table_id: TableId,
) -> Result<Vec<StoredStreamGeneration>> {
    let key = keys::meta_key(table_id, STREAM_GENS_META)?;
    Ok(snap
        .get_with(&key, decode_stream_generations)?
        .unwrap_or_default())
}

fn validate_active(
    entries: &[StoredStreamGeneration],
    spec: Option<&StreamSpecification>,
) -> Result<()> {
    let mut active = entries.iter().map(|e| &e.generation).filter(|g| g.enabled);
    let actual = active.next().map(|g| (g.label_ms, Some(g.view_type)));
    let expected = spec
        .filter(|s| s.enabled)
        .map(|s| (s.label_ms, s.view_type));
    if actual != expected || active.next().is_some() {
        return Err(Error::corruption("stream generation disagrees with schema"));
    }
    Ok(())
}

pub(crate) fn load_stream_gens_for_poll(
    snap: &Snapshot,
    schema: &TableSchema,
) -> Result<Vec<StreamGeneration>> {
    let stored = load_stored_stream_gens_snap(snap, schema.id)?;
    validate_active(&stored, schema.stream_specification.as_ref())?;
    Ok(stored.into_iter().map(|e| e.generation).collect())
}

pub(crate) fn load_stored_stream_gens_tx(
    tx: &TableWriteTx,
    table_id: TableId,
    spec: Option<&StreamSpecification>,
) -> Result<Vec<StoredStreamGeneration>> {
    let key = keys::meta_key(table_id, STREAM_GENS_META)?;
    let entries = tx
        .with_value(&key, decode_stream_generations)?
        .unwrap_or_default();
    validate_active(&entries, spec)?;
    Ok(entries)
}

pub(crate) fn save_stored_stream_gens_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    entries: &[StoredStreamGeneration],
) -> Result<()> {
    let key = keys::meta_key(table_id, STREAM_GENS_META)?;
    if entries.is_empty() {
        tx.delete(&key)?;
    } else {
        let encoded = encode_stream_generations(entries)?;
        tx.put(&key, &encoded)?;
    }
    Ok(())
}

fn close_open_generations(entries: &mut [StoredStreamGeneration], cur_seq: u64, now_ms: u64) {
    for entry in entries {
        if entry.generation.enabled {
            entry.generation.enabled = false;
            entry.generation.closure_seq = Some(cur_seq);
            entry.disabled_at_ms = Some(now_ms);
        }
    }
}

/// Atomically records stream enable/disable/re-enable generation bounds inside a schema write tx.
pub(crate) fn record_stream_transition_tx(
    tx: &mut TableWriteTx,
    table_id: TableId,
    prev_spec: Option<&StreamSpecification>,
    next_spec: Option<&StreamSpecification>,
    now_ms: u64,
) -> Result<()> {
    let cur_seq = read_u64_meta_tx(tx, table_id, b"cdc_seq", INVALID_CDC_SEQ)?;
    let mut entries = load_stored_stream_gens_tx(tx, table_id, prev_spec)?;
    let orig = entries.clone();
    match next_spec {
        Some(next) if next.enabled => {
            let view_type = next.view_type.ok_or_else(|| {
                Error::InvalidArgument("enabled stream requires a view type".into())
            })?;
            if let Some(existing) = entries
                .iter_mut()
                .find(|e| e.generation.label_ms == next.label_ms && e.generation.enabled)
            {
                existing.generation.view_type = view_type;
            } else {
                close_open_generations(&mut entries, cur_seq, now_ms);
                let activation_seq = cur_seq.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("cdc sequence overflow on stream enable".into())
                })?;
                ensure_stream_generation_capacity(tx, table_id, &mut entries)?;
                entries.push(StoredStreamGeneration {
                    generation: StreamGeneration {
                        label_ms: next.label_ms,
                        view_type,
                        enabled: true,
                        activation_seq,
                        closure_seq: None,
                    },
                    disabled_at_ms: None,
                });
            }
        }
        _ => {
            close_open_generations(&mut entries, cur_seq, now_ms);
        }
    }

    if entries != orig {
        save_stored_stream_gens_tx(tx, table_id, &entries)?;
    }
    Ok(())
}

/// At capacity, reclaim a closed slot only if its CDC range is empty.
fn ensure_stream_generation_capacity(
    tx: &TableWriteTx,
    table_id: TableId,
    entries: &mut Vec<StoredStreamGeneration>,
) -> Result<()> {
    if entries.len() < MAX_STREAM_GENERATIONS {
        return Ok(());
    }
    let snap = tx
        .snapshot_ref()
        .ok_or_else(|| Error::corruption("stream transition requires a write snapshot"))?;
    for (idx, entry) in entries.iter().enumerate() {
        if let Some(closure_seq) = entry.generation.closure_seq
            && !has_cdc_in_range_snap(snap, table_id, entry.generation.activation_seq, closure_seq)?
        {
            entries.remove(idx);
            return Ok(());
        }
    }
    Err(Error::ResourceExhausted(
        "stream generation history is full of retained CDC records".into(),
    ))
}

/// Returns `true` if at least one `/cdc/<seq>` key exists in `[start_seq, end_seq]`.
fn has_cdc_in_range_snap(
    snap: &Snapshot,
    table_id: TableId,
    start_seq: u64,
    end_seq: u64,
) -> Result<bool> {
    if end_seq < start_seq {
        return Ok(false);
    }
    let start = keys::cdc_key(table_id, start_seq)?;
    let prefix = keys::cdc_prefix(table_id)?;
    let end = match end_seq.checked_add(1) {
        Some(seq) => Some(keys::cdc_key(table_id, seq)?),
        None => keys::prefix_end(&prefix),
    };
    let mut found = false;
    scan_snapshot_range(snap, &start, end.as_deref(), None, true, |_, _| {
        found = true;
        Ok(false)
    })?;
    Ok(found)
}

/// Collects closed generation `label_ms` values eligible for pruning: both past retention and with
/// zero remaining CDC records in `[activation_seq, closure_seq]`.
pub(crate) fn find_prunable_stream_gen_labels(
    snap: &Snapshot,
    table_id: TableId,
    now_ms: u64,
    retention_ms: u64,
) -> Result<Vec<u64>> {
    let entries = load_stored_stream_gens_snap(snap, table_id)?;
    let mut prunable = Vec::new();
    for entry in entries {
        if let (Some(disabled_at_ms), Some(closure_seq)) =
            (entry.disabled_at_ms, entry.generation.closure_seq)
            && !entry.generation.enabled
            && is_cdc_stream_expired(disabled_at_ms, now_ms, retention_ms)
            && !has_cdc_in_range_snap(snap, table_id, entry.generation.activation_seq, closure_seq)?
        {
            prunable.push(entry.generation.label_ms);
        }
    }
    Ok(prunable)
}

/// Removes closed stream generations whose `label_ms` is in `prunable_labels`.
pub(crate) fn prune_stream_gens_tx(
    tx: &mut TableWriteTx,
    schema: &TableSchema,
    prunable_labels: &[u64],
) -> Result<bool> {
    if prunable_labels.is_empty() {
        return Ok(false);
    }
    let table_id = schema.id;
    let mut entries =
        load_stored_stream_gens_tx(tx, table_id, schema.stream_specification.as_ref())?;
    let before = entries.len();
    entries.retain(|e| e.generation.enabled || !prunable_labels.contains(&e.generation.label_ms));
    if entries.len() == before {
        return Ok(false);
    }
    save_stored_stream_gens_tx(tx, table_id, &entries)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_rejects_legacy_json, assert_sealed_codec_contract};

    #[test]
    fn tracked_view_change_preserves_range_across_failover() -> Result<()> {
        use crate::{
            engine::{WriteContext, WriteOpKind},
            test_support::{
                K4TableCluster, assert_primary_to_follower_failover_parity,
                assert_zero_residual_storage, put, simple_schema, tkey,
            },
        };
        use contracts::table::{
            AttributeValue, PartitionId, PollCdcReq, StreamConsumerPort, TableSchemaUpdate,
        };

        let mut cluster = K4TableCluster::new("tracked-stream-view")?;
        let table_id = TableId(1);
        let label = 1_700_000_000_000;
        let spec = |view_type: Option<StreamViewType>| StreamSpecification {
            enabled: view_type.is_some(),
            view_type,
            label_ms: label,
        };
        let update = |view| TableSchemaUpdate::SetStreamSpecification(spec(view));
        let mut schema = simple_schema(table_id, "tracked_stream", "pk", false);
        schema.stream_specification = Some(spec(Some(StreamViewType::KeysOnly)));
        let req = PollCdcReq {
            table_id,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 4,
        };
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::UpdateTableSchema,
        };
        let mut keys = Vec::new();
        let mut expected = Vec::new();
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            engine.create_table(&schema)?;
            let pk = format!("key-{shard}");
            keys.push(vec![tkey(&pk, None)]);
            put(
                engine,
                table_id,
                [("pk".into(), AttributeValue::S(pk))].into(),
            )?;
            let mut before = engine.poll_cdc(&req)?;
            assert_eq!(before.records.len(), 1);
            assert_eq!(before.records[0].sequence, 1);
            assert_eq!(before.stream_generations.len(), 1);
            let active = &mut before.stream_generations[0];
            assert_eq!((active.label_ms, active.activation_seq), (label, 1));
            assert_eq!(active.view_type, StreamViewType::KeysOnly);
            active.view_type = StreamViewType::NewImage;

            engine.update_table_schema(table_id, 0, &update(Some(StreamViewType::NewImage)))?;
            let after = engine.poll_cdc(&req)?;
            assert_eq!(after.stream_generations, before.stream_generations);
            assert_eq!(after.records, before.records);
            assert_eq!(cluster.follower_engines[shard].poll_cdc(&req)?, after);
            assert!(matches!(
                engine.update_table_schema(table_id, 0, &update(None)),
                Err(Error::Conflict(_))
            ));
            expected.push(after);
        }
        assert_primary_to_follower_failover_parity(&mut cluster, table_id, &keys)?;
        for (shard, engine) in cluster.primary_engines.iter().enumerate() {
            let follower = &cluster.follower_engines[shard];
            assert_eq!(engine.poll_cdc(&req)?, expected[shard]);
            assert_eq!(follower.poll_cdc(&req)?, expected[shard]);
            let stored = load_stored_stream_gens_snap(
                &cluster.follower_stores[shard].snapshot()?,
                table_id,
            )?;
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].generation, expected[shard].stream_generations[0]);

            engine.update_table_schema(table_id, 1, &update(None))?;
            engine.update_table_schema(table_id, 2, &update(Some(StreamViewType::OldImage)))?;
            let reopened = engine.poll_cdc(&req)?;
            assert_eq!(follower.poll_cdc(&req)?, reopened);
            let [closed, new] = reopened.stream_generations.as_slice() else {
                panic!("expected separate closed and active ranges");
            };
            assert_eq!(
                (closed.label_ms, closed.activation_seq, closed.closure_seq),
                (label, 1, Some(1))
            );
            assert_eq!(closed.view_type, StreamViewType::NewImage);
            assert_eq!(
                (new.label_ms, new.activation_seq, new.closure_seq),
                (label + 1, 2, None)
            );
            // A tracked range must keep its own lower bound on subsequent view changes.
            engine.update_table_schema(table_id, 3, &update(Some(StreamViewType::KeysOnly)))?;
            let changed = follower.poll_cdc(&req)?;
            assert_eq!(changed.stream_generations[0], *closed);
            let mut tracked = new.clone();
            tracked.view_type = StreamViewType::KeysOnly;
            assert_eq!(changed.stream_generations[1], tracked);
            engine.execute_write_tx(table_id, &ctx, |tx| {
                save_stored_stream_gens_tx(
                    tx,
                    table_id,
                    &[StoredStreamGeneration {
                        generation: closed.clone(),
                        disabled_at_ms: Some(1),
                    }],
                )
            })?;
            assert!(matches!(engine.poll_cdc(&req), Err(Error::Corruption(_))));
            engine.execute_write_tx(table_id, &ctx, |tx| {
                save_stored_stream_gens_tx(tx, table_id, &[])
            })?;
            assert!(matches!(engine.poll_cdc(&req), Err(Error::Corruption(_))));
            let expired = engine.clone().with_clock(std::sync::Arc::new(|| u64::MAX));
            let generation = cluster.primary_stores[shard].generation()?;
            assert!(matches!(
                crate::workers::GsiApplier::new(&expired).reclaim_expired_cdc(table_id, 4),
                Err(Error::Corruption(_))
            ));
            assert_eq!(cluster.primary_stores[shard].generation()?, generation);
            assert!(matches!(
                engine.update_table_schema(table_id, 4, &update(None)),
                Err(Error::Corruption(_))
            ));
            engine.delete_table(table_id)?;
        }
        assert_zero_residual_storage(&cluster.primary_stores, &[table_id], &cluster.slab)?;
        assert_zero_residual_storage(&cluster.follower_stores, &[table_id], &cluster.slab)
    }

    #[test]
    fn generation_capacity_keeps_closed_history_with_retained_cdc() -> Result<()> {
        use crate::test_support::{put, simple_schema, temp_engine};
        use contracts::table::{AttributeValue, PollCdcReq, StreamConsumerPort, TableSchemaUpdate};

        let (_dir, _store, engine) = temp_engine("stream-generation-capacity.img")?;
        let table_id = TableId(1);
        let first_label = 1_700_000_000_000;
        let enable = |label_ms| StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::KeysOnly),
            label_ms,
        };
        let mut schema = simple_schema(table_id, "generation_capacity", "pk", false);
        schema.stream_specification = Some(enable(first_label));
        engine.create_table(&schema)?;
        put(
            &engine,
            table_id,
            [("pk".into(), AttributeValue::S("retained".into()))].into(),
        )?;

        let disable = TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: false,
            view_type: None,
            label_ms: 0,
        });
        let mut schema_version = 0;
        for offset in 1..=MAX_STREAM_GENERATIONS as u64 {
            let disabled = engine.update_table_schema(table_id, schema_version, &disable)?;
            let enabled = engine.update_table_schema(
                table_id,
                disabled.schema_version,
                &TableSchemaUpdate::SetStreamSpecification(enable(first_label + offset)),
            )?;
            schema_version = enabled.schema_version;
        }

        let retained = engine.poll_cdc(&PollCdcReq {
            table_id,
            partition_id: contracts::table::PartitionId(1),
            after_sequence: 0,
            limit: 1,
        })?;
        assert_eq!(retained.records[0].sequence, 1);
        assert_eq!(retained.stream_generations.len(), MAX_STREAM_GENERATIONS);
        let oldest = &retained.stream_generations[0];
        assert_eq!(oldest.label_ms, first_label);
        assert_eq!(oldest.closure_seq, Some(1));
        assert_eq!(
            retained.stream_generations.last().map(|g| g.label_ms),
            Some(first_label + MAX_STREAM_GENERATIONS as u64),
        );
        Ok(())
    }

    #[test]
    fn stream_generations_sealed_codec_contract() {
        let samples = vec![
            StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms: 1_700_000_000_001,
                    view_type: StreamViewType::OldImage,
                    enabled: false,
                    activation_seq: 1,
                    closure_seq: Some(5),
                },
                disabled_at_ms: Some(1_700_000_010_000),
            },
            StoredStreamGeneration {
                generation: StreamGeneration {
                    label_ms: 1_700_000_020_000,
                    view_type: StreamViewType::NewAndOldImages,
                    enabled: true,
                    activation_seq: 9,
                    closure_seq: None,
                },
                disabled_at_ms: None,
            },
        ];
        assert_sealed_codec_contract(
            &samples,
            Magic::TableStreamGenerations,
            |v| encode_stream_generations(v),
            decode_stream_generations,
        );
        assert_rejects_legacy_json(decode_stream_generations);
    }
}
