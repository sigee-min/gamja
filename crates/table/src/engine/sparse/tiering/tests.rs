use super::*;
use crate::{
    engine::hybrid::codec::SparseDocRecord,
    test_support::{
        K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
        del, get, hybrid_schema, make_item, put, slab_live_extent_count, tkey,
    },
    workers::TtlReaper,
};
use contracts::slab::ScopedSlabWrite;
use contracts::table::{AttributeValue, TtlSpec};

const INDEX: &str = "splade_idx";
const TERM: u32 = 1;
const TABLE: TableId = TableId(1644);

fn write_doc(engine: &TableEngine, sk: i64, weight: f32, ttl: Option<u64>) -> Result<()> {
    let mut item = make_item("pk", sk, 1, "tag", "title", ttl, None);
    item.insert(
        "sv".into(),
        AttributeValue::SparseVector(vec![(TERM, weight)]),
    );
    put(engine, TABLE, item)
}

fn check_postings(engine: &TableEngine, expected: &[f32], cold: bool) -> Result<()> {
    let snap = engine.store.snapshot()?;
    let slab = engine.slab_port().as_ref();
    let index = keys::deterministic_index_id(INDEX);
    let bucket = keys::sparse_bucket_id(TERM);
    let manifest = load_cold_sparse_manifest_snap(&snap, slab, TABLE, index)?;
    let hot = snap.get(&keys::sparse_extent_key(TABLE, index, bucket)?)?;
    let lists = if cold {
        assert!(hot.is_none());
        load_cold_sparse_bucket_direct(slab, &manifest.unwrap(), bucket)?.0
    } else {
        assert!(manifest.is_none());
        decode_sparse_bucket(&decode_raw_or_slab(slab, &hot.unwrap())?)?
    };
    let mut docs = Vec::new();
    let prefix = keys::sparse_doc_prefix(TABLE, index)?;
    store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |key, raw| {
        assert_eq!(SparseDocRecord::decode(raw)?.term_ids, [TERM]);
        docs.push(u64::from(keys::decode_sparse_doc_id(TABLE, index, key)?));
        Ok(true)
    })?;
    let blocks = &lists[&TERM].blocks;
    assert_eq!(
        blocks
            .iter()
            .flat_map(|b| &b.doc_ids)
            .copied()
            .collect::<Vec<_>>(),
        docs
    );
    assert_eq!(
        blocks
            .iter()
            .flat_map(|b| &b.weights)
            .copied()
            .collect::<Vec<_>>(),
        expected
    );
    Ok(())
}

#[test]
fn sparse_seal_conflicts_preserve_postings_and_release_staging() -> Result<()> {
    let mut cluster = K4TableCluster::new("sparse-seal")?;
    let mut schema = hybrid_schema(TABLE, "sparse-seal");
    schema.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    let mut survivors = Vec::new();
    let expected: [&[f32]; 4] = [&[1., 2.], &[1., 3.], &[1.], &[1.]];
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&schema)?;
        write_doc(engine, 1, 1., None)?;
        if shard != 0 {
            write_doc(engine, 2, 2., (shard == 3).then_some(500))?;
        }
        // Force a committed projection between the last slab put and shard acquisition.
        let result = engine.seal_cold_sparse_lists_inner(TABLE, INDEX, None, || {
            assert_eq!(slab_live_extent_count(&cluster.slab), 1);
            match shard {
                0 => write_doc(engine, 2, 2., None)?,
                1 => write_doc(engine, 2, 3., None)?,
                2 => del(engine, TABLE, tkey("pk", Some(2)))?,
                3 => assert_eq!(
                    TtlReaper::new(engine).reap_expired_once(TABLE, 1000, 16)?,
                    1
                ),
                _ => unreachable!(),
            }
            Ok(())
        });
        assert!(matches!(result, Err(Error::Conflict(_))), "{result:?}");
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
        assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
        check_postings(engine, expected[shard], false)?;
        let mut keys = vec![tkey("pk", Some(1))];
        if shard < 2 {
            keys.push(tkey("pk", Some(2)));
        } else {
            assert!(get(engine, TABLE, tkey("pk", Some(2)), true)?.is_none());
        }
        survivors.push(keys);
    }
    assert_primary_to_follower_failover_parity(&mut cluster, TABLE, &survivors)?;
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        check_postings(&cluster.follower_engines[shard], expected[shard], false)?;
        let report = engine.seal_cold_sparse_lists(TABLE, INDEX, None)?;
        assert_eq!(report.sealed_lists, 1);
        assert!(report.deleted_hot_bytes > 0);
    }
    cluster.restart();
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        check_postings(engine, expected[shard], true)?;
        check_postings(&cluster.follower_engines[shard], expected[shard], true)?;
        engine.delete_table(TABLE)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[TABLE], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TABLE], &cluster.slab)
}

#[test]
fn chunk_boundaries_repeated_pins_and_partial_failure() -> Result<()> {
    use crate::engine::codec::read_slab_sequence;
    let cluster = K4TableCluster::new("chunk-edges")?;
    let slab = cluster.slab.as_ref();
    let cap = MAX_CHUNK_BYTES as usize;
    for len in [cap - 1, cap, cap + 1, cap * 2] {
        let mut bytes = vec![71; len];
        if len == cap + 1 {
            bytes[cap] = 93;
        }
        {
            let mut guard = ScopedSlabWrite::new(slab);
            let (chunks, _) = stage_bucket(slab, &bytes, |part| guard.put(part))?;
            assert_eq!(chunks.len(), len.div_ceil(cap));
            if len == cap * 2 {
                assert_eq!(chunks[0], chunks[1]);
            }
            let manifest = ColdSparseManifest {
                manifest_epoch: 7,
                buckets: [(3, chunks)].into(),
            };
            let decoded = ColdSparseManifest::decode(&manifest.encode()?)?;
            assert_eq!(decoded.total_logical_bytes(), len as u64);
            assert_eq!(read_slab_sequence(slab, &decoded.buckets[&3])?, bytes);
        }
        assert_eq!(slab_live_extent_count(slab), 0);
    }
    {
        let mut guard = ScopedSlabWrite::new(slab);
        let result = stage_bucket(slab, &vec![27; cap + 1], |part| {
            if !guard.is_empty() {
                return Err(Error::Conflict("second put failed".into()));
            }
            guard.put(part)
        });
        assert!(matches!(result, Err(Error::Conflict(_))));
        assert_eq!(guard.len(), 1);
    }
    assert_eq!(slab_live_extent_count(slab), 0);
    assert_eq!(slab.cas_index().live_bytes(), 0);
    Ok(())
}

#[test]
fn rejects_inconsistent_sparse_sequences_with_valid_checksums() -> Result<()> {
    use model::binary::{Magic, seal_blake3_frame};
    let manifest = ColdSparseManifest {
        manifest_epoch: 1,
        buckets: [(
            0,
            vec![ExtentPtr::zero(MAX_CHUNK_BYTES), ExtentPtr::zero(1)],
        )]
        .into(),
    };
    let frame = manifest.encode()?;
    let magic = Magic::TableColdSparse.as_6();
    // After version, epoch, bucket count and id come the total and chunk count.
    let body = &frame[magic.len()..frame.len() - 32];
    for (offset, field) in [
        (18, 0u64.to_le_bytes().to_vec()),
        (18, u64::MAX.to_le_bytes().to_vec()),
        (18, (u64::from(MAX_CHUNK_BYTES) + 2).to_le_bytes().to_vec()),
        (26, 0u32.to_le_bytes().to_vec()),
        (26, u32::MAX.to_le_bytes().to_vec()),
    ] {
        let mut invalid = body.to_vec();
        invalid[offset..offset + field.len()].copy_from_slice(&field);
        assert!(matches!(
            ColdSparseManifest::decode(&seal_blake3_frame(&magic, &invalid)),
            Err(Error::Corruption(_))
        ));
    }
    let mut invalid = manifest;
    invalid.buckets.get_mut(&0).unwrap().reverse();
    assert!(invalid.encode().is_err());
    Ok(())
}

#[test]
fn large_sparse_seal_restart_failover_thaw_and_drop() -> Result<()> {
    use crate::{
        engine::{
            codec::encode_raw_or_slab_owned_tx, hybrid::codec::encode_sparse_bucket,
            visit_table_snapshot_extents,
        },
        test_support::ReplicatedTableKvBridge,
    };
    use contracts::slab::TracedExtentRoot;
    use vector::sparse::{BLOCK_SIZE, PostingBlock};
    let mut cluster = K4TableCluster::new("chunked-postings")?;
    let name = "quartz_terms_71";
    let mut schema = hybrid_schema(TABLE, "quartz");
    schema.sparse_indexes[1].name = name.into();
    let index = keys::deterministic_index_id(name);
    let bucket = keys::sparse_bucket_id(TERM);
    let key = keys::sparse_extent_key(TABLE, index, bucket)?;
    let mut list = PostingList::new();
    while list.doc_freq < 90_000 {
        let first = list.doc_freq + 10;
        list.doc_freq += BLOCK_SIZE as u64;
        list.blocks.push(PostingBlock {
            max_doc_id: list.doc_freq + 9,
            block_max_score: 1.,
            built_avg_dl: 1.,
            max_tf: 1.,
            min_doc_len: 1,
            doc_ids: (first..first + BLOCK_SIZE as u64).collect(),
            weights: vec![1.; BLOCK_SIZE],
        });
    }
    let lists = BTreeMap::from([(TERM, list)]);
    let bytes = encode_sparse_bucket(&lists)?;
    assert!(bytes.len() > MAX_CHUNK_BYTES as usize);
    for engine in &cluster.primary_engines {
        engine.create_table(&schema)?;
        engine.execute_write_tx(
            TABLE,
            &WriteContext {
                table_id: TABLE,
                kind: WriteOpKind::BatchWrite,
            },
            |tx| {
                let stored = encode_raw_or_slab_owned_tx(tx, bytes.clone(), None)?;
                tx.put_owned(key.clone(), stored)
            },
        )?;
        let report = engine.seal_cold_sparse_lists(TABLE, name, Some(&[TERM]))?;
        assert_eq!(report.segment_bytes, bytes.len() as u64);
        assert_eq!(report.deleted_hot_bytes, report.segment_bytes);
    }
    cluster.restart();
    for s in 0..cluster.shard_count() {
        let follower = cluster.follower_stores[s].clone();
        let primary = cluster.primary_stores[s].clone();
        let engine = TableEngine::with_bridge(
            follower.clone(),
            ReplicatedTableKvBridge::primary(follower, primary),
            cluster.slab.clone(),
            cluster.follower_engines[s].branch_frame_format.clone(),
        );
        let slab = engine.slab_port().as_ref();
        let snap = engine.store.snapshot()?;
        assert!(snap.get(&key)?.is_none());
        let cold = load_cold_sparse_manifest_snap(&snap, slab, TABLE, index)?.unwrap();
        assert_eq!(cold.buckets[&bucket].len(), 2);
        assert_eq!(
            engine.vector_perf_metrics().cold_lrc_segment_bytes,
            bytes.len() as u64
        );
        assert_eq!(
            load_cold_sparse_bucket_direct(slab, &cold, bucket)?.0,
            lists
        );
        let mut roots = Vec::new();
        visit_table_snapshot_extents(&snap, slab, &mut |root: TracedExtentRoot| {
            roots.push(root.ptr);
            Ok(())
        })?;
        assert_eq!(roots, cold.buckets[&bucket]);
        drop(snap);
        if s % 2 == 0 {
            write_doc(&engine, 1, 2., None)?;
            let snap = engine.store.snapshot()?;
            assert!(load_cold_sparse_manifest_snap(&snap, slab, TABLE, index)?.is_none());
            let hot = snap.get(&key)?.unwrap();
            let thawed = decode_sparse_bucket(&decode_raw_or_slab(slab, &hot)?)?;
            assert_eq!(thawed[&TERM].doc_freq, lists[&TERM].doc_freq + 1);
            assert_eq!(engine.vector_perf_metrics().cold_lrc_segment_bytes, 0);
        }
        engine.delete_table(TABLE)?;
    }
    cluster.restart();
    assert_zero_residual_storage(&cluster.primary_stores, &[TABLE], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TABLE], &cluster.slab)
}

#[test]
fn lost_seal_receipt_keeps_published_chunks_readable() -> Result<()> {
    use crate::{engine::KvDurabilityPort, test_support::ReplicatedTableKvBridge};
    struct LostReceipt(Arc<ReplicatedTableKvBridge>);
    impl KvDurabilityPort for LostReceipt {
        fn acquisition_epoch(&self) -> Result<contracts::slab::publication::Epoch> {
            self.0.acquisition_epoch()
        }
        fn approve_acquisition(
            &self,
            d: &contracts::slab::publication::Decision<'_>,
        ) -> Result<u64> {
            let generation = self.0.approve_acquisition(d)?;
            if d.publishing() {
                return Err(Error::outcome_unknown("lost seal receipt"));
            }
            Ok(generation)
        }

        fn before_write(&self, scope: u64) -> Result<()> {
            self.0.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
            assert!(self.0.commit_kv_ops(scope, encoded)?);
            Err(Error::outcome_unknown("lost seal receipt"))
        }
    }
    let mut cluster = K4TableCluster::new("lost-seal")?;
    for (s, primary) in cluster.primary_engines.iter().enumerate() {
        primary.create_table(&hybrid_schema(TABLE, "lost-seal"))?;
        write_doc(primary, 1, 1., None)?;
        let store = cluster.primary_stores[s].clone();
        let bridge =
            ReplicatedTableKvBridge::primary(store.clone(), cluster.follower_stores[s].clone());
        let engine = TableEngine::with_bridge(
            store,
            Arc::new(LostReceipt(bridge)),
            cluster.slab.clone(),
            cluster.primary_engines[s].branch_frame_format.clone(),
        );
        assert!(matches!(
            engine.seal_cold_sparse_lists(TABLE, INDEX, None),
            Err(Error::OutcomeUnknown(_))
        ));
    }
    cluster.restart();
    for (s, engine) in cluster.primary_engines.iter().enumerate() {
        check_postings(&cluster.follower_engines[s], &[1.], true)?;
        engine.delete_table(TABLE)?;
    }
    assert_zero_residual_storage(&cluster.primary_stores, &[TABLE], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TABLE], &cluster.slab)
}

#[test]
fn reopen_single_pointer_sparse_manifest_enumerate_thaw_and_drop() -> Result<()> {
    use crate::{engine::visit_table_snapshot_extents, test_support::ReplicatedTableKvBridge};
    use contracts::slab::TracedExtentRoot;
    use model::binary::{Magic, seal_blake3_frame};
    let mut cluster = K4TableCluster::new("single-pointer-sparse")?;
    let index = keys::deterministic_index_id(INDEX);
    let key = ColdSparseManifest::meta_key(TABLE, index)?;
    let bucket = keys::sparse_bucket_id(TERM);
    let magic = Magic::TableColdSparse.as_6();
    for engine in &cluster.primary_engines {
        engine.create_table(&hybrid_schema(TABLE, "single-pointer"))?;
        write_doc(engine, 1, 1., None)?;
        engine.seal_cold_sparse_lists(TABLE, INDEX, None)?;
        let cold = load_cold_sparse_manifest_snap(
            &engine.store.snapshot()?,
            engine.slab_port().as_ref(),
            TABLE,
            index,
        )?
        .unwrap();
        assert_eq!(cold.buckets[&bucket].len(), 1);
        let ptr = cold.buckets[&bucket][0].encode()?;
        // Original v2 layout, independent of the current writer.
        let mut body = 2u16.to_le_bytes().to_vec();
        body.extend_from_slice(&cold.manifest_epoch.to_le_bytes());
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&bucket.to_le_bytes());
        body.push(ptr.len() as u8);
        body.extend_from_slice(&ptr);
        let fixture = seal_blake3_frame(&magic, &body);
        engine.execute_write_tx(
            TABLE,
            &WriteContext {
                table_id: TABLE,
                kind: WriteOpKind::BatchWrite,
            },
            |tx| tx.put_owned(key.clone(), fixture.clone()),
        )?;
    }
    cluster.restart();
    for s in 0..cluster.shard_count() {
        let follower = cluster.follower_stores[s].clone();
        let engine = TableEngine::with_bridge(
            follower.clone(),
            ReplicatedTableKvBridge::primary(follower, cluster.primary_stores[s].clone()),
            cluster.slab.clone(),
            cluster.follower_engines[s].branch_frame_format.clone(),
        );
        check_postings(&engine, &[1.], true)?;
        let snap = engine.store.snapshot()?;
        let slab = engine.slab_port().as_ref();
        let cold = load_cold_sparse_manifest_snap(&snap, slab, TABLE, index)?.unwrap();
        let mut roots = Vec::new();
        visit_table_snapshot_extents(&snap, slab, &mut |root: TracedExtentRoot| {
            roots.push(root.ptr);
            Ok(())
        })?;
        assert_eq!(roots, cold.buckets[&bucket]);
        assert_eq!(roots.len(), 1);
        drop(snap);
        if s % 2 == 0 {
            write_doc(&engine, 2, 2., None)?;
            check_postings(&engine, &[1., 2.], false)?;
            engine.seal_cold_sparse_lists(TABLE, INDEX, None)?;
            let raw = engine.store.snapshot()?.get(&key)?.unwrap();
            assert_eq!(&raw[6..8], &3u16.to_le_bytes());
            check_postings(&engine, &[1., 2.], true)?;
        }
        engine.delete_table(TABLE)?;
    }
    cluster.restart();
    assert_zero_residual_storage(&cluster.primary_stores, &[TABLE], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[TABLE], &cluster.slab)
}
