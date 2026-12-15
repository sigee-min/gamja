use super::{
    AttributeType, AttributeValue, KeyAttribute, KeySchema, PartitionId, PollCdcReq, Projection,
    StreamConsumerPort, TableId, TablePort, UpdateExpr, UpdateItemReq, open_store, put,
    simple_schema, tkey,
};
use crate::{
    engine::{TableEngine, cdc_gate::CDC_STREAM_RETENTION_MS},
    keys,
    workers::GsiApplier,
};
use contracts::table::{
    GlobalSecondaryIndex, MAX_WIRE_FRAME_BYTES, StreamSpecification, StreamViewType,
    TableRpcResponse, TableSchemaUpdate, decode_rpc_response, encode_rpc_response,
};
use model::Result;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn count_prefix(snap: &volume::Snapshot, prefix: &[u8]) -> Result<usize> {
    let mut n = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(snap, prefix, None, true, |_, _| {
        n += 1;
        Ok(true)
    })?;
    Ok(n)
}

#[test]
fn stream_generations_bound_gsi_cdc_survive_restart_and_reclaim_cleanly() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store_path = dir.path().join("stream-gens.img");
    let clock = Arc::new(AtomicU64::new(1_700_000_000_000));
    let clock_fn: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::SeqCst))
    };

    let tid = TableId(14710);
    let mut schema = simple_schema(tid, "orders-gsi-streams", "pk", false);
    schema.gsis.push(GlobalSecondaryIndex {
        name: "by_status".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "status".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::All,
    });

    let put_row = |engine: &TableEngine, pk: &str, status: &str| -> Result<()> {
        put(
            engine,
            tid,
            BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.into())),
                ("status".into(), AttributeValue::S(status.into())),
            ]),
        )
    };

    {
        let store = open_store(&store_path);
        let engine = TableEngine::new_for_test(store)
            .with_clock(Arc::clone(&clock_fn))
            .with_cdc_retention_ms(10_000);
        engine.create_table(&schema)?;

        // Pre-enablement writes emit GSI CDC (sequences 1, 2).
        put_row(&engine, "pre-1", "open")?;
        put_row(&engine, "pre-2", "open")?;

        // Enable generation 1 with OLD_IMAGE at seq 2 -> activation_seq = 3.
        clock.store(1_700_000_001_000, Ordering::SeqCst);
        let s1 = engine.update_table_schema(
            tid,
            0,
            &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::OldImage),
                label_ms: 1_700_000_001_000,
            }),
        )?;
        assert_eq!(s1.schema_version, 1);

        // Writes during gen1 -> sequences 3, 4.
        put_row(&engine, "g1-1", "open")?;
        put_row(&engine, "g1-2", "open")?;

        // Disable stream at seq 4 -> gen1 closed at closure_seq = 4 preserving OLD_IMAGE.
        clock.store(1_700_000_002_000, Ordering::SeqCst);
        let s2 = engine.update_table_schema(
            tid,
            1,
            &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: false,
                view_type: None,
                label_ms: 0,
            }),
        )?;
        assert_eq!(s2.schema_version, 2);

        // Ongoing GSI writes while stream is disabled -> sequences 5, 6.
        put_row(&engine, "between-1", "closed")?;
        put_row(&engine, "between-2", "closed")?;
    }
    {
        let engine = TableEngine::new_for_test(open_store(&store_path))
            .with_clock(Arc::clone(&clock_fn))
            .with_cdc_retention_ms(10_000);
        let disabled = engine.poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 32,
        })?;
        assert_eq!(disabled.stream_generations.len(), 1);
        assert_eq!(disabled.stream_generations[0].closure_seq, Some(4));

        // Re-enable generation 2 with NEW_IMAGE at seq 6 -> activation_seq = 7.
        clock.store(1_700_000_005_000, Ordering::SeqCst);
        let s3 = engine.update_table_schema(
            tid,
            2,
            &TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewImage),
                label_ms: 1_700_000_005_000,
            }),
        )?;
        assert_eq!(s3.schema_version, 3);

        // Writes during gen2 -> sequences 7, 8.
        clock.store(1_700_000_009_000, Ordering::SeqCst);
        put_row(&engine, "g2-1", "done")?;
        put_row(&engine, "g2-2", "done")?;
    }

    // Reopen across restart and verify durable generations survive verbatim.
    let store = open_store(&store_path);
    let engine = TableEngine::new_for_test(Arc::clone(&store))
        .with_clock(Arc::clone(&clock_fn))
        .with_cdc_retention_ms(10_000);
    let polled = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 32,
    })?;
    assert_eq!(polled.high_watermark, 8);
    assert_eq!(polled.stream_generations.len(), 2);
    assert_eq!(polled.stream_generations[0].label_ms, 1_700_000_001_000);
    assert_eq!(
        polled.stream_generations[0].view_type,
        StreamViewType::OldImage
    );
    assert!(!polled.stream_generations[0].enabled);
    assert_eq!(polled.stream_generations[0].activation_seq, 3);
    assert_eq!(polled.stream_generations[0].closure_seq, Some(4));

    assert_eq!(polled.stream_generations[1].label_ms, 1_700_000_005_000);
    assert_eq!(
        polled.stream_generations[1].view_type,
        StreamViewType::NewImage
    );
    assert!(polled.stream_generations[1].enabled);
    assert_eq!(polled.stream_generations[1].activation_seq, 7);
    assert_eq!(polled.stream_generations[1].closure_seq, None);

    // Advance GSI cursor through all records and advance clock so gen1 (disabled at +2s)
    // and seqs 1..=6 expire while seqs 7..=8 (+9s) and active gen2 stay alive.
    let applier = GsiApplier::new(&engine);
    applier.apply_cdc_batch(tid, 32, |_| Ok(()))?;
    clock.store(1_700_000_016_000, Ordering::SeqCst);
    let deleted = applier.reclaim_expired_cdc(tid, 64)?;
    assert_eq!(deleted, 6);

    let after_reclaim = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 32,
    })?;
    assert_eq!(after_reclaim.stream_generations.len(), 1);
    assert_eq!(
        after_reclaim.stream_generations[0].label_ms,
        1_700_000_005_000
    );
    assert!(after_reclaim.stream_generations[0].enabled);
    assert_eq!(
        after_reclaim
            .records
            .iter()
            .map(|r| r.sequence)
            .collect::<Vec<_>>(),
        vec![7, 8]
    );

    // Zero residual after drop.
    engine.delete_table(tid)?;
    assert_eq!(
        count_prefix(&store.snapshot()?, &keys::table_prefix(tid)?)?,
        0
    );
    Ok(())
}

#[test]
fn nonmonotonic_clock_reclaim_creates_interior_retention_hole() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let clock = Arc::new(AtomicU64::new(1_700_000_100_000));
    let clock_fn: Arc<dyn Fn() -> u64 + Send + Sync> = {
        let c = Arc::clone(&clock);
        Arc::new(move || c.load(Ordering::SeqCst))
    };

    let tid = TableId(14711);
    let mut schema = simple_schema(tid, "hole-stream", "pk", false);
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1_700_000_000_001,
    });
    let engine = TableEngine::new_for_test(open_store(&dir.path().join("hole.img")))
        .with_clock(clock_fn)
        .with_cdc_retention_ms(10_000);
    engine.create_table(&schema)?;

    // Seq 1 has newer timestamp, seq 2 regresses backward past retention, seq 3 is fresh again.
    clock.store(1_700_000_100_000, Ordering::SeqCst);
    put(
        &engine,
        tid,
        BTreeMap::from([("pk".into(), AttributeValue::S("k1".into()))]),
    )?;
    clock.store(1_700_000_050_000, Ordering::SeqCst);
    put(
        &engine,
        tid,
        BTreeMap::from([("pk".into(), AttributeValue::S("k2".into()))]),
    )?;
    clock.store(1_700_000_100_000, Ordering::SeqCst);
    put(
        &engine,
        tid,
        BTreeMap::from([("pk".into(), AttributeValue::S("k3".into()))]),
    )?;

    clock.store(1_700_000_105_000, Ordering::SeqCst);
    let deleted = GsiApplier::new(&engine).reclaim_expired_cdc(tid, 16)?;
    assert_eq!(deleted, 1);

    let polled = engine.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 16,
    })?;
    assert_eq!(polled.high_watermark, 3);
    assert_eq!(
        polled
            .records
            .iter()
            .map(|r| r.sequence)
            .collect::<Vec<_>>(),
        vec![1, 3]
    );
    Ok(())
}

#[test]
fn poll_cdc_bounds_wire_size_well_below_table_rpc_frame_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let tid = TableId(14712);
    let mut schema = simple_schema(tid, "large-cdc", "pk", false);
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1_700_000_000_001,
    });
    let engine = TableEngine::new_for_test(open_store(&dir.path().join("large-cdc.img")))
        .with_cdc_retention_ms(CDC_STREAM_RETENTION_MS);
    engine.create_table(&schema)?;

    // Seed one ~340 KiB item and update it 14 times -> 15 CDC records (~10 MiB total > 8 MiB).
    let payload_a = vec![b'A'; 340 * 1024];
    let payload_b = vec![b'B'; 340 * 1024];
    put(
        &engine,
        tid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("heavy".into())),
            ("blob".into(), AttributeValue::B(payload_a.clone())),
        ]),
    )?;
    for i in 0..14 {
        let next = if i % 2 == 0 {
            payload_b.clone()
        } else {
            payload_a.clone()
        };
        engine.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("heavy", None),
            update: UpdateExpr {
                expression: "SET blob = :b".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":b".into(), AttributeValue::B(next))]),
            },
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;
    }

    // Repeated poll_cdc(limit = 1000) must return byte-bounded wire frames << 8 MiB and drain all 15.
    let mut after = 0u64;
    let mut drained = Vec::new();
    let mut chunks = 0usize;
    while drained.len() < 15 {
        let resp = engine.poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: after,
            limit: 1000,
        })?;
        assert!(!resp.records.is_empty());
        let encoded = encode_rpc_response(&TableRpcResponse::PollCdc(resp.clone()))?;
        assert!(
            encoded.len() < MAX_WIRE_FRAME_BYTES,
            "encoded PollCdc frame {} bytes exceeded MAX_WIRE_FRAME_BYTES {}",
            encoded.len(),
            MAX_WIRE_FRAME_BYTES
        );
        let decoded = decode_rpc_response(&encoded)?;
        assert_eq!(decoded, TableRpcResponse::PollCdc(resp.clone()));
        after = resp.records.last().map_or(after, |r| r.sequence);
        drained.extend(resp.records.iter().map(|r| r.sequence));
        chunks += 1;
    }
    assert!(
        chunks >= 4,
        "expected byte-bounded chunking, got {chunks} chunk(s)"
    );
    assert_eq!(drained, (1u64..=15).collect::<Vec<_>>());
    Ok(())
}
