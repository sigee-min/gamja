use super::super::codec::decode_slab_row_ptrs;
use super::*;
use crate::{
    engine::{KvDurabilityPort, store_io::scan_snapshot_prefix},
    test_support::{
        K4TableCluster, ReplicatedTableKvBridge, assert_primary_to_follower_failover_parity,
        assert_zero_residual_storage, full_schema, get, hybrid_schema, make_item, put,
        split_hybrid_item, tkey,
    },
};
use contracts::{
    slab::{CompactReport, ExtentPtr, SlabPort},
    table::{
        AttributeValue, GlobalSecondaryIndex, PlatformService, Projection, QuantizationKind,
        TableKey, TableOwnership, TablePort,
    },
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn platform_schema(mut schema: TableSchema) -> TableSchema {
    schema.incarnation = contracts::table::allocate_table_incarnation();
    schema.ownership = TableOwnership::PlatformManaged {
        service: PlatformService::S3,
    };
    schema.name = "_gamja.s3.test_projection".into();
    schema
}

fn schemas() -> Vec<TableSchema> {
    let id = TableId(1707);
    let mut all = full_schema(id, "projection", QuantizationKind::Float32, 4, 4);
    let hybrid = hybrid_schema(id, "projection");
    all.sparse_indexes = hybrid.sparse_indexes;
    all.payload_indexes = hybrid.payload_indexes;
    all.multi_vector_indexes = hybrid.multi_vector_indexes;
    let plain = crate::test_support::simple_schema(id, "projection", "pk", true);
    let mut platform = platform_schema(plain.clone());
    platform.gsis.push(GlobalSecondaryIndex {
        name: "by_tag".into(),
        key_schema: contracts::table::KeySchema {
            partition_key: all.lsis[1].sort_key.clone(),
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    let mut cases = vec![plain; 7];
    cases[1].lsis = all.lsis.clone();
    cases[2].ttl = all.ttl.clone();
    cases[3].vector_indexes = all.vector_indexes.clone();
    cases[4].sparse_indexes = all.sparse_indexes.clone();
    cases[5].payload_indexes = all.payload_indexes.clone();
    cases[6].multi_vector_indexes = all.multi_vector_indexes.clone();
    cases.extend([platform, all]);
    cases
}

#[test]
fn disabled_ttl_and_async_gsi_need_no_projection() {
    let cases = schemas();
    let mut schema = cases[0].clone();
    schema.ttl = cases[2].ttl.clone();
    schema.ttl.as_mut().unwrap().enabled = false;
    schema.gsis = cases[7].gsis.clone();
    assert!(SecondaryProjections::for_schema(&schema).is_empty());
}

struct Approval {
    bridge: Arc<ReplicatedTableKvBridge>,
    gated: AtomicBool,
    committed: AtomicBool,
    acknowledged: AtomicBool,
}

impl KvDurabilityPort for Approval {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.bridge.before_write(scope)?;
        self.gated.store(true, Ordering::SeqCst);
        Ok(())
    }
    fn commit_kv_ops(&self, scope: u64, ops: &[u8]) -> Result<bool> {
        assert!(self.gated.load(Ordering::SeqCst));
        let applied = self.bridge.commit_kv_ops(scope, ops)?;
        self.committed.store(applied, Ordering::SeqCst);
        Ok(applied)
    }
    fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
        assert!(self.committed.load(Ordering::SeqCst));
        self.acknowledged.store(true, Ordering::SeqCst);
        self.bridge.after_commit(scope, generation)
    }
}

fn projections(store: &volume::Store, id: TableId) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut entries = Vec::new();
    let meta = keys::meta_prefix(id)?;
    let rows = keys::row_prefix(id)?;
    scan_snapshot_prefix(
        &store.snapshot()?,
        &keys::table_prefix(id)?,
        None,
        true,
        |k, v| {
            if !k.starts_with(&meta) && !k.starts_with(&rows) {
                entries.push((k.to_vec(), v.to_vec()));
            }
            Ok(true)
        },
    )?;
    Ok(entries)
}

const INLINE_SHARD: usize = 2;

fn import_pages(
    cluster: &K4TableCluster,
    inline: &[u8],
    pinned: &[u8],
    op: u64,
    replay: bool,
) -> Result<()> {
    for shard in 1..cluster.shard_count() {
        let page = if shard == INLINE_SHARD {
            inline
        } else {
            pinned
        };
        assert!(matches!(
            cluster.follower_engines[shard].import_range_snapshot_for_op(page, op),
            Err(Error::Conflict(_))
        ));
        let approval = Arc::new(Approval {
            bridge: ReplicatedTableKvBridge::primary(
                cluster.primary_stores[shard].clone(),
                cluster.follower_stores[shard].clone(),
            ),
            gated: false.into(),
            committed: false.into(),
            acknowledged: false.into(),
        });
        let engine = TableEngine::with_bridge(
            cluster.primary_stores[shard].clone(),
            approval.clone(),
            cluster.slab.clone(),
            cluster.primary_engines[shard].branch_frame_format.clone(),
        );
        assert_eq!(engine.import_range_snapshot_for_op(page, op)?, 1);
        assert_eq!(approval.acknowledged.load(Ordering::SeqCst), !replay);
    }
    Ok(())
}

#[test]
fn pinned_and_inline_projection_parity_across_restart_and_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("projection")?;
    let key = tkey("row", Some(1));
    let item = split_hybrid_item("row", 1, 42);
    for (case, mut schema) in schemas().into_iter().enumerate() {
        let id = TableId(schema.id.0 + case as u64);
        schema.id = id;
        assert_eq!(
            SecondaryProjections::for_schema(&schema).is_empty(),
            case == 0
        );
        let source = &cluster.primary_engines[0];
        source.create_table(&schema)?;
        put(source, id, item.clone())?;
        let pinned = source.export_range_snapshot(id, &[], None)?;
        let parsed = decode_split_snapshot(SplitSnapshotHeader::read(&pinned)?)?;
        let [SplitSnapshotRow::PinnedSlabRaw { raw, .. }] = parsed.rows.as_slice() else {
            panic!("expected pinned snapshot")
        };
        let (mut inline, last, count) =
            begin_split_snapshot(&parsed.schema, parsed.epoch, &[], None, None)?;
        inline[last] = 1;
        inline[count..count + 4].copy_from_slice(&1u32.to_be_bytes());
        append_split_snapshot_row(&mut inline, &key, &item, schema.max_item_bytes())?;
        for target in cluster.primary_engines.iter().skip(1) {
            target.create_table(&parsed.schema)?;
        }
        import_pages(&cluster, &inline, &pinned, 71, false)?;
        let expected = projections(&cluster.primary_stores[INLINE_SHARD], id)?;
        assert_eq!(expected.is_empty(), case == 0, "case {case}");
        for pass in 0..3 {
            if pass == 1 {
                let keys = vec![vec![key.clone()]; cluster.shard_count()];
                assert_primary_to_follower_failover_parity(&mut cluster, id, &keys)?;
            } else if pass == 2 {
                // Exact replay after recovery must preserve pins and projections without a commit.
                import_pages(&cluster, &inline, &pinned, 71, true)?;
            }
            for stores in [&cluster.primary_stores, &cluster.follower_stores] {
                // The ordinary put on shard 0 may emit CDC. Both import modes suppress it.
                for (shard, store) in stores.iter().enumerate().skip(1) {
                    assert_eq!(
                        projections(store, id)?,
                        expected,
                        "case {case} shard {shard}"
                    );
                    if shard != INLINE_SHARD {
                        assert_eq!(
                            store.snapshot()?.get(&keys::row_key(id, &key)?)?.as_deref(),
                            Some(raw.as_slice())
                        );
                    }
                }
            }
        }
        cleanup(&cluster, id)?;
    }
    Ok(())
}

// No placement hint is available to this exporter, so even real slab rows must
// travel as inline items. The underlying fabric still verifies every read.
struct LocalReader(Arc<dyn SlabPort>);

impl SlabPort for LocalReader {
    fn get(&self, ptr: &ExtentPtr) -> Result<bytes::Bytes> {
        self.0.get(ptr)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        self.0.get_batch(ptrs)
    }
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        panic!("unexpected write")
    }
    fn put_batch(&self, _: &[(&[u8], model::cdc::Sketch)]) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected write")
    }
    fn put_stream(&self, _: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected write")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected write")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        panic!("unexpected pin")
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        panic!("unexpected release")
    }
    fn compact(&self) -> Result<CompactReport> {
        panic!("unexpected compact")
    }
}

fn large_item(pk: &str, value: u8) -> contracts::table::Item {
    let mut item = make_item(pk, 1, 42, "tag", "title", None, None);
    item.insert("blob".into(), AttributeValue::B(vec![value; 600 * 1024]));
    item
}

#[test]
fn inline_item_and_split_frame_limits_are_independent() -> Result<()> {
    let schema = crate::test_support::simple_schema(TableId(1684), "user", "pk", true);
    let key = tkey("row", Some(1));
    let item = large_item("row", 42);
    let (mut page, last, count) = begin_split_snapshot(&schema, 1, &[], None, None)?;
    page[last] = 1;
    page[count..count + 4].copy_from_slice(&1u32.to_be_bytes());
    assert!(
        append_split_snapshot_row(&mut Vec::new(), &key, &item, schema.max_item_bytes()).is_err()
    );
    // Simulate a sender embedding a platform-sized row in a user page.
    append_split_snapshot_row(
        &mut page,
        &key,
        &item,
        contracts::table::MAX_PLATFORM_ITEM_BYTES,
    )?;
    assert!(decode_split_snapshot(SplitSnapshotHeader::read(&page)?).is_err());

    let platform = platform_schema(schema);
    let (mut page, _, _) = begin_split_snapshot(&platform, 1, &[], None, None)?;
    page.resize(MAX_SPLIT_SNAPSHOT_BYTES, 0);
    SplitSnapshotHeader::read(&page)?;
    page.push(0);
    assert!(SplitSnapshotHeader::read(&page).is_err());
    Ok(())
}

fn export_local(cluster: &K4TableCluster, id: TableId) -> Result<Vec<u8>> {
    let source = TableEngine::with_bridge(
        cluster.primary_stores[0].clone(),
        ReplicatedTableKvBridge::primary(
            cluster.primary_stores[0].clone(),
            cluster.follower_stores[0].clone(),
        ),
        Arc::new(LocalReader(cluster.slab.clone())),
        cluster.primary_engines[0].branch_frame_format.clone(),
    );
    let raw = cluster.primary_stores[0]
        .snapshot()?
        .get(&keys::row_key(id, &tkey("row", Some(1)))?)?
        .unwrap();
    assert!(!decode_slab_row_ptrs(&raw)?.is_empty());
    source.export_range_snapshot(id, &[], None)
}

#[test]
fn large_platform_split_replaces_reconciles_and_purges_after_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("split-limits")?;
    let schema = platform_schema(crate::test_support::simple_schema(
        TableId(1684),
        "split",
        "pk",
        true,
    ));
    let id = schema.id;
    let key = tkey("row", Some(1));
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
    }
    for round in 1..=2 {
        let item = large_item("row", round);
        put(&cluster.primary_engines[0], id, item.clone())?;
        let page = export_local(&cluster, id)?;
        let parsed = decode_split_snapshot(SplitSnapshotHeader::read(&page)?)?;
        assert!(
            matches!(parsed.rows.as_slice(), [SplitSnapshotRow::InlineItem {item: copied, ..}] if copied == &item)
        );
        for target in cluster.primary_engines.iter().skip(1) {
            put(target, id, large_item("row", 99))?;
            put(target, id, large_item("stale", 98))?;
        }
        let op = u64::from(round) * 2;
        import_pages(&cluster, &page, &page, op, false)?;
        for target in cluster.primary_engines.iter().skip(1) {
            target.seal_split_range(&SplitSealReq::target_seal(id, vec![], None, op))?;
        }
        let keys = vec![vec![key.clone()]; cluster.shard_count()];
        assert_primary_to_follower_failover_parity(&mut cluster, id, &keys)?;
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        for engine in &cluster.primary_engines {
            assert_eq!(get(engine, id, key.clone(), true)?.as_ref(), Some(&item));
            assert!(get(engine, id, tkey("stale", Some(1)), true)?.is_none());
            assert_eq!(engine.table_metrics(id)?.item_count, 1);
            let end = Some(vec![0]);
            let cleanup = op + 1;
            engine.seal_split_range(
                &SplitSealReq::conditional(id, vec![], end.clone(), 0, cleanup).with_op_id(cleanup),
            )?;
            let page = engine.purge_fenced_out_split_range(&SplitPurgeReq {
                table_id: id,
                keep_start_pk: vec![],
                keep_end_pk: end,
                after_row_key: None,
                op_id: cleanup,
            })?;
            assert_eq!(
                (page.purged, page.complete, page.next_cursor),
                (1, true, None)
            );
            engine.seal_split_range(&SplitSealReq::source_abort(
                id,
                vec![],
                None,
                cleanup,
                cleanup,
            ))?;
        }
        cluster.restart();
        for engine in cluster
            .primary_engines
            .iter()
            .chain(&cluster.follower_engines)
        {
            assert!(get(engine, id, key.clone(), true)?.is_none());
            let metrics = engine.table_metrics(id)?;
            assert_eq!((metrics.item_count, metrics.total_bytes), (0, 0));
        }
    }
    cleanup(&cluster, id)
}

fn cleanup(cluster: &K4TableCluster, id: TableId) -> Result<()> {
    for engine in &cluster.primary_engines {
        engine.delete_table(id)?;
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[id], &cluster.slab)?;
    }
    Ok(())
}

fn pinned_page(schema: &TableSchema, rows: &[(&TableKey, &[u8])]) -> Result<Vec<u8>> {
    let (mut page, last, count) = begin_split_snapshot(schema, 1, &[], None, None)?;
    page[last] = 1;
    page[count..count + 4].copy_from_slice(&(rows.len() as u32).to_be_bytes());
    for (key, raw) in rows {
        append_split_snapshot_raw_row(&mut page, key, raw)?;
    }
    Ok(page)
}

#[test]
fn invalid_pinned_pages_unwind_before_publication_across_promotion() -> Result<()> {
    let mut cluster = K4TableCluster::new("split-pinned-validation")?;
    assert!(cluster.shard_count() >= 4);
    let cases = schemas();
    for (case, mut schema) in [platform_schema(cases[0].clone()), cases[7].clone()]
        .into_iter()
        .enumerate()
    {
        let id = TableId(1685 + case as u64);
        schema.id = id;
        assert_eq!(
            SecondaryProjections::for_schema(&schema).is_empty(),
            case == 0
        );
        let key = tkey("row", Some(1));
        let other = tkey("wrong", Some(1));
        let mut item = large_item("row", 42);
        item.insert("sk".into(), AttributeValue::N("1.00".into()));
        for engine in &cluster.primary_engines {
            engine.create_table(&schema)?;
        }
        put(&cluster.primary_engines[0], id, item.clone())?;
        let raw = cluster.primary_stores[0]
            .snapshot()?
            .get(&keys::row_key(id, &key)?)?
            .unwrap();
        assert!(!decode_slab_row_ptrs(&raw)?.is_empty());
        let valid = pinned_page(&schema, &[(&key, &raw)])?;
        let mut inline = vec![0];
        inline.extend(crate::engine::codec::encode_item_bytes(&make_item(
            "row", 1, 42, "tag", "title", None, None,
        ))?);
        let mut expired = raw.to_vec();
        crate::engine::codec::mark_row_expired(&mut expired)?;
        let malformed = [
            pinned_page(&schema, &[(&other, &inline)])?,
            pinned_page(&schema, &[(&key, &[])])?,
            pinned_page(&schema, &[(&key, &raw[..raw.len() - 1])])?,
            pinned_page(&schema, &[(&key, &expired)])?,
            // The second descriptor must unwind both the current and preceding pins.
            pinned_page(&schema, &[(&key, &raw), (&other, &raw)])?,
        ];
        let reserved = pinned_page(&schema, &[(&tkey("__reserved", Some(1)), &raw)])?;
        let oversized = pinned_page(
            &crate::test_support::simple_schema(TableId(1690), "small", "pk", true),
            &[(&key, &raw)],
        )?;

        for round in 0..2 {
            for shard in 1..cluster.shard_count() {
                let engine = &cluster.primary_engines[shard];
                let generations = || -> Result<_> {
                    Ok((
                        cluster.primary_stores[shard].generation()?,
                        cluster.follower_stores[shard].generation()?,
                    ))
                };
                let before = generations()?;
                for page in &malformed {
                    assert!(matches!(
                        engine.import_range_snapshot_for_op(page, 99),
                        Err(Error::Corruption(_))
                    ));
                }
                assert!(matches!(
                    engine.import_range_snapshot_for_op(&reserved, 99),
                    Err(Error::InvalidArgument(_))
                ));
                assert!(engine.import_range_snapshot_for_op(&oversized, 99).is_err());
                assert!(matches!(
                    engine.get_table_schema(TableId(1690)),
                    Err(Error::NotFound)
                ));
                assert_eq!(generations()?, before);
                assert_eq!(engine.table_metrics(id)?.item_count, round);
                assert!(get(engine, id, other.clone(), true)?.is_none());
            }
            import_pages(&cluster, &valid, &valid, 72, round != 0)?;
            let keys = vec![vec![key.clone()]; cluster.shard_count()];
            assert_primary_to_follower_failover_parity(&mut cluster, id, &keys)?;
            std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
            cluster.restart();
            for engine in cluster
                .primary_engines
                .iter()
                .chain(&cluster.follower_engines)
            {
                assert_eq!(get(engine, id, key.clone(), true)?.as_ref(), Some(&item));
                assert_eq!(engine.table_metrics(id)?.item_count, 1);
                assert!(get(engine, id, other.clone(), true)?.is_none());
            }
        }
        cleanup(&cluster, id)?;
    }
    Ok(())
}
