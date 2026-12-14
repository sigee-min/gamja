use crate::{
    engine::split_codec::{
        append_split_snapshot_raw_row, append_split_snapshot_row, begin_split_snapshot,
    },
    keys,
    test_support::{
        K4TableCluster, assert_zero_residual_storage, get, make_item, simple_schema,
        slab_live_extent_count, tkey,
    },
};
use contracts::table::{AttributeValue, TableId, TableSchema};
use model::{Error, Result};

fn page(
    schema: &TableSchema,
    start: &str,
    end: &str,
    cursor: Option<&[u8]>,
    last: bool,
    rows: &[(&str, i64)],
) -> Result<Vec<u8>> {
    let start = tkey(start, None).encode_partition_key()?;
    let end = tkey(end, None).encode_partition_key()?;
    let (mut bytes, flag, count) = begin_split_snapshot(schema, 1, &start, Some(&end), cursor)?;
    for &(pk, sk) in rows {
        let mut item = make_item(pk, sk, 1, "test", "split", None, None);
        // The wire key loses trailing decimal zeros. Projection must preserve them.
        if sk == 2 {
            item.insert("sk".into(), AttributeValue::N("2.00".into()));
        }
        if pk == "c" {
            item.insert("blob".into(), AttributeValue::B(vec![3; 24 * 1024]));
        }
        append_split_snapshot_row(
            &mut bytes,
            &tkey(pk, Some(sk)),
            &item,
            schema.max_item_bytes(),
        )?;
    }
    bytes[flag] = u8::from(last);
    bytes[count..count + 4].copy_from_slice(&(rows.len() as u32).to_be_bytes());
    Ok(bytes)
}

#[test]
fn rejects_invalid_windows_before_approval_and_replays_after_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("split-window")?;
    let tid = TableId(1708);
    let mut schema = simple_schema(tid, "split-window", "pk", true);
    schema.incarnation = 1;
    let cursor = |pk, sk| keys::row_key(tid, &tkey(pk, Some(sk)));
    let mid = cursor("b", 2)?;
    let (mut mismatch, flag, count) = begin_split_snapshot(&schema, 1, &[], None, None)?;
    mismatch[flag] = 1;
    mismatch[count..count + 4].copy_from_slice(&65_u32.to_be_bytes());
    for sk in 0..65 {
        let item = make_item("b", sk.min(63), 1, "test", "split", None, None);
        append_split_snapshot_row(
            &mut mismatch,
            &tkey("b", Some(sk)),
            &item,
            schema.max_item_bytes(),
        )?;
    }
    let invalid = [
        mismatch,
        page(&schema, "b", "d", None, true, &[("a", 1)])?,
        page(&schema, "b", "d", None, true, &[("b", 1), ("d", 1)])?,
        page(&schema, "b", "d", None, true, &[("b", 2), ("b", 1)])?,
        page(&schema, "b", "d", None, false, &[("b", 1), ("b", 1)])?,
        page(&schema, "b", "d", Some(&mid), true, &[("b", 1)])?,
        page(&schema, "b", "d", Some(&mid), false, &[("b", 2)])?,
        page(&schema, "b", "d", Some(&cursor("a", 1)?), true, &[])?,
        page(&schema, "b", "d", Some(&cursor("d", 1)?), true, &[])?,
        page(&schema, "b", "d", Some(&mid[..mid.len() - 1]), true, &[])?,
        page(&schema, "d", "b", None, true, &[])?,
        page(&schema, "b", "b", None, true, &[])?,
        page(&schema, "b", "d", None, false, &[])?,
    ];
    let rows = [("b", 1), ("b", 2), ("c", 1)];
    let seed = page(&schema, "b", "d", None, true, &rows)?;
    let first = page(&schema, "b", "d", None, false, &[("b", 2)])?;
    let tail = page(&schema, "b", "d", Some(&mid), true, &[])?;
    let wrong = [
        page(&schema, "a", "d", Some(&mid), true, &[])?,
        page(&schema, "b", "d", Some(&cursor("b", 1)?), true, &[])?,
    ];
    assert!(cluster.shard_count() >= 4);
    for round in 0..2 {
        for s in 0..cluster.shard_count() {
            let primary = &cluster.primary_engines[s];
            let follower = &cluster.follower_engines[s];
            let generations = || -> Result<_> {
                Ok((
                    cluster.primary_stores[s].generation()?,
                    cluster.follower_stores[s].generation()?,
                ))
            };
            let before = generations()?;
            for bad in &invalid {
                // Even a fenced replica sees corruption first, before write approval.
                for engine in [primary, follower] {
                    assert!(matches!(
                        engine.import_range_snapshot_for_op(bad, 99),
                        Err(Error::Corruption(_))
                    ));
                }
                assert_eq!(generations()?, before);
            }
            if round == 0 {
                assert!(matches!(
                    primary.get_table_schema(tid),
                    Err(Error::NotFound)
                ));
                assert_eq!(primary.import_range_snapshot_for_op(&seed, 1)?, 3);
            }
            // A valid slab descriptor cannot authorize a row below the declared lower bound.
            let raw = cluster.primary_stores[s]
                .snapshot()?
                .get_with(&cursor("c", 1)?, |v| Ok(v.to_vec()))?
                .expect("seed row");
            assert!(!super::decode_slab_row_ptrs(&raw)?.is_empty());
            let start = tkey("d", None).encode_partition_key()?;
            let (mut pinned, flag, count) = begin_split_snapshot(&schema, 1, &start, None, None)?;
            pinned[flag] = 1;
            pinned[count..count + 4].copy_from_slice(&1_u32.to_be_bytes());
            append_split_snapshot_raw_row(&mut pinned, &tkey("c", Some(1)), &raw)?;
            let seeded = generations()?;
            assert!(matches!(
                primary.import_range_snapshot_for_op(&pinned, 99),
                Err(Error::Corruption(_))
            ));
            assert_eq!(generations()?, seeded);
            assert!(matches!(
                follower.import_range_snapshot_for_op(&first, 2),
                Err(Error::Conflict(_))
            ));
            for _ in 0..2 {
                assert_eq!(primary.import_range_snapshot_for_op(&first, 2)?, 1);
                for engine in [primary, follower] {
                    assert!(get(engine, tid, tkey("b", Some(1)), true)?.is_none());
                    let row = get(engine, tid, tkey("b", Some(2)), true)?.expect("live row");
                    assert_eq!(row.get("sk"), Some(&AttributeValue::N("2.00".into())));
                    assert!(get(engine, tid, tkey("c", Some(1)), true)?.is_some());
                }
            }
        }
        if round == 0 {
            assert!(slab_live_extent_count(&cluster.slab) > 0);
            // Reopen the persisted follower images as primaries and reverse replication.
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
        }
    }
    for primary in &cluster.primary_engines {
        for bytes in &wrong {
            let header = crate::engine::split::SplitSnapshotHeader::read(bytes)?;
            let rejected = primary.import_routed_snapshot(header, 2, || unreachable!());
            assert!(matches!(rejected, Err(Error::Conflict(_))));
        }
        for _ in 0..2 {
            assert_eq!(primary.import_range_snapshot_for_op(&tail, 2)?, 0);
        }
    }
    cluster.restart();
    for engine in cluster
        .primary_engines
        .iter()
        .chain(&cluster.follower_engines)
    {
        assert!(get(engine, tid, tkey("b", Some(2)), true)?.is_some());
        assert!(get(engine, tid, tkey("c", Some(1)), true)?.is_none());
    }
    for primary in &cluster.primary_engines {
        primary.delete_table(tid)?;
    }
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
    }
    Ok(())
}

#[test]
fn retirement_between_admission_and_binding_cannot_install_a_revision() -> Result<()> {
    use crate::engine::{split::SplitSnapshotHeader, stream_gen::load_stored_stream_gens_snap};
    use contracts::table::{SplitSealReq, StreamSpecification, StreamViewType};

    let mut cluster = K4TableCluster::new("split-schema-retire")?;
    assert!(cluster.shard_count() >= 4);
    let id = TableId(1682);
    let mut base = simple_schema(id, "juniper-ledger-957", "pk", true);
    base.incarnation = 35;
    let mut revised = base.clone();
    revised.schema_version = 1;
    revised.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 71,
    });
    let seed = page(&base, "a", "z", None, true, &[("b", 1)])?;
    let upgrade = page(&revised, "a", "z", None, true, &[("c", 1)])?;
    let seal = SplitSealReq::target_seal(
        id,
        tkey("a", None).encode_partition_key()?,
        Some(tkey("z", None).encode_partition_key()?),
        7,
    );

    for s in 0..cluster.shard_count() {
        let primary = &cluster.primary_engines[s];
        let follower = &cluster.follower_engines[s];
        let stores = [&cluster.primary_stores[s], &cluster.follower_stores[s]];
        let generations =
            || -> Result<_> { Ok((stores[0].generation()?, stores[1].generation()?)) };
        // The inner request wins between inspection and the locked bind.
        // Local creation changes only the schema preimage, not ownership.
        let header = || SplitSnapshotHeader::read(&seed);
        assert!(matches!(
            primary.import_routed_snapshot(header()?, 0, || unreachable!()),
            Err(Error::InvalidArgument(_))
        ));
        if s < 3 {
            let mut committed = None;
            let outcome = primary.import_routed_snapshot(header()?, 1, || {
                match s {
                    0 => primary.import_range_snapshot(&seed)?,
                    1 => primary.import_range_snapshot_for_op(&seed, 1)?,
                    _ => primary.import_range_snapshot_for_op(&seed, 2)?,
                };
                committed = Some(generations()?);
                Ok(())
            });
            if s == 1 {
                assert_eq!(outcome?, 1);
                assert_eq!(
                    primary.import_routed_snapshot(header()?, 1, || unreachable!())?,
                    1
                );
            } else {
                assert!(matches!(outcome, Err(Error::Conflict(_))));
            }
            assert_eq!(committed, Some(generations()?));
        }
        let mut retired = None;
        // Pause the real import at route acquisition. Another request creates,
        // finishes and retires this target before the suspended page can bind.
        let err = primary
            .import_routed_snapshot(SplitSnapshotHeader::read(&upgrade)?, 7, || {
                primary.import_range_snapshot_for_op(&seed, 7)?;
                primary.seal_split_range(&seal)?;
                retired = Some(generations()?);
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(err, Error::Conflict(_)), "{err:?}");
        assert_eq!(retired, Some(generations()?));
        let mut unrelated = revised.clone();
        unrelated.incarnation += 1;
        let wrong = page(&unrelated, "a", "z", None, true, &[])?;
        for (bytes, op) in [(&upgrade, 7), (&wrong, 8)] {
            assert!(matches!(
                primary.import_routed_snapshot(SplitSnapshotHeader::read(bytes)?, op, || panic!(
                    "invalid import acquired a pin"
                )),
                Err(Error::Conflict(_))
            ));
        }
        assert_eq!(retired, Some(generations()?));
        for (engine, store) in [primary, follower].into_iter().zip(stores) {
            assert_eq!(*engine.get_table_schema(id)?, base);
            assert_eq!(engine.split_state(id)?.retired_op_watermark, 7);
            assert!(load_stored_stream_gens_snap(&store.snapshot()?, id)?.is_empty());
            assert!(get(engine, id, tkey("b", Some(1)), true)?.is_some());
            assert!(get(engine, id, tkey("c", Some(1)), true)?.is_none());
        }
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    }

    // Reopen both roles before exercising the retired page again. The
    // promoted follower must reject it before even asking for a route.
    cluster.restart();
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    for s in 0..cluster.shard_count() {
        let primary = &cluster.primary_engines[s];
        let stores = [&cluster.primary_stores[s], &cluster.follower_stores[s]];
        let before = (stores[0].generation()?, stores[1].generation()?);
        assert!(matches!(
            primary.import_routed_snapshot(SplitSnapshotHeader::read(&upgrade)?, 7, || panic!(
                "retired import acquired a pin after promotion"
            )),
            Err(Error::Conflict(_))
        ));
        assert_eq!(before, (stores[0].generation()?, stores[1].generation()?));
        assert_eq!(*primary.get_table_schema(id)?, base);
        assert!(load_stored_stream_gens_snap(&stores[0].snapshot()?, id)?.is_empty());

        // Lose the very first replication response. Both the descriptor and
        // applying fence must already be present, including on first creation.
        if s % 2 != 0 {
            primary.delete_table(id)?;
        }
        let (uncertain, trace) = super::delete_tests::traced_engine(&cluster, s, true);
        assert!(matches!(
            uncertain.import_range_snapshot_for_op(&upgrade, 8),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(*trace.events.lock(), ["approved", "replicated"]);
    }

    cluster.restart();
    for round in 0..2 {
        for (s, primary) in cluster.primary_engines.iter().enumerate() {
            let replicas = [
                (primary, &cluster.primary_stores[s]),
                (&cluster.follower_engines[s], &cluster.follower_stores[s]),
            ];
            for (engine, store) in replicas {
                assert_eq!(*engine.get_table_schema(id)?, revised);
                assert_eq!(engine.split_state(id)?.owner_token, 8);
                assert_eq!(
                    load_stored_stream_gens_snap(&store.snapshot()?, id)?.len(),
                    1
                );
                assert_eq!(
                    get(engine, id, tkey("c", Some(1)), true)?.is_some(),
                    round == 1
                );
            }
            assert!(matches!(
                primary.import_routed_snapshot(SplitSnapshotHeader::read(&seed)?, 9, || panic!(
                    "stale revision acquired a pin"
                )),
                Err(Error::Conflict(_))
            ));
        }
        if round == 0 {
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
            for primary in &cluster.primary_engines {
                assert_eq!(primary.import_range_snapshot_for_op(&upgrade, 8)?, 1);
                assert_eq!(primary.import_range_snapshot_for_op(&upgrade, 8)?, 1);
            }
            cluster.restart();
        }
    }
    for primary in &cluster.primary_engines {
        primary.delete_table(id)?;
    }
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[id], &cluster.slab)?;
    }
    Ok(())
}
