use super::*;
use crate::test_support::{
    K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
    make_item, simple_schema,
};
use vector::sparse::{
    BLOCK_SIZE, BlockMaxWandIndex, Bm25Params, PostingList, bm25::BlockChange, bm25_tf,
    decode_posting_block, encode_posting_block, term_id, tokenize_for_bm25,
};

#[test]
fn changes_are_atomic_and_local() -> Result<()> {
    let mut list = PostingList::new();
    let p = Bm25Params::default();
    let fail = |_| Err(Error::Corruption("lookup failed".into()));
    for weight in [0., -1., f32::INFINITY, f32::NAN] {
        assert!(list.upsert(0, weight, 1, 1., p, fail).is_err());
    }
    assert_eq!(list, PostingList::new());
    for i in 1..=BLOCK_SIZE as u64 {
        assert_eq!(
            list.upsert(i * 2, 2., 7, 7., p, fail)?,
            BlockChange::Updated(0)
        );
    }
    let before = list.clone();
    assert!(list.upsert(2, 3., 5, 7., p, fail).is_err());
    assert!(list.remove(2, 7., p, fail).is_err());
    assert!(
        list.upsert(3, 8., 1, 7., p, |id| if id == 256 {
            fail(id)
        } else {
            Ok(7)
        })
        .is_err()
    );
    assert_eq!(list, before);
    assert_eq!(
        list.upsert(3, 8., 1, 7., p, |_| Ok(7))?,
        BlockChange::Split(0)
    );
    assert_eq!(list.doc_freq, 129);
    assert_eq!(
        list.blocks
            .iter()
            .flat_map(|b| b.doc_ids.iter().copied())
            .collect::<Vec<_>>(),
        [2, 3]
            .into_iter()
            .chain((4..=256).step_by(2))
            .collect::<Vec<_>>()
    );
    assert_eq!((list.blocks[0].max_tf, list.blocks[0].min_doc_len), (8., 1));
    let right = list.blocks[1].clone();
    let left_only = |id| -> Result<u32> {
        assert!(id < right.doc_ids[0]);
        Ok(7)
    };
    list.upsert(3, 1., 9, 8., p, left_only)?;
    assert_eq!((list.blocks[0].max_tf, list.blocks[0].min_doc_len), (2., 7));
    assert_eq!(list.blocks[0].block_max_score, bm25_tf(2., 7., 8., p));
    assert_eq!(
        list.remove(3, 7., p, left_only)?,
        Some(BlockChange::Updated(0))
    );
    assert_eq!(list.remove(3, 7., p, fail)?, None);
    assert_eq!(list.blocks[1], right);
    assert_eq!(list.doc_freq, 128);
    let mut single = PostingList::new();
    single.upsert(0, 1., 0, 1., p, fail)?;
    assert_eq!(
        single.remove(0, 1., p, fail)?,
        Some(BlockChange::Removed(0))
    );
    assert_eq!(single, PostingList::new());
    Ok(())
}

#[test]
fn version_one_frame_uses_current_scoring_parameters() -> Result<()> {
    // v1, doc 7, score 1, average 4, TF 2 (k1=0), length 4, one posting.
    let frame = model::binary::seal_blake3_frame(
        &vector::sparse::SPARSE_BLOCK_MAGIC,
        &[
            1, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128, 63, 0, 0, 128, 64, 0, 0, 0, 64, 4, 0, 0,
            0, 1, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 64,
        ],
    );
    let block = decode_posting_block(&frame)?;
    assert_eq!(encode_posting_block(&block)?, frame);
    for avg in [1., 4., 24.] {
        let params = Bm25Params { k1: 3., b: 1. };
        assert!(block.bm25_upper_bound(avg, params) >= bm25_tf(2., 4., avg, params));
    }
    Ok(())
}

const INDEX: &str = "larch_terms";
const TERM: &str = "quartzite";

fn check_scores(
    engine: &TableEngine,
    tid: TableId,
    pk: &str,
    index: &BlockMaxWandIndex,
) -> Result<()> {
    let query = [(term_id(TERM), 1)];
    let snap = engine.store.snapshot()?;
    let schema = engine.get_table_schema(tid)?;
    let cached = engine.get_or_open_sparse_index(&snap, tid, &schema.sparse_indexes[0])?;
    let list = cached.get_or_load_posting_list(
        engine,
        &snap,
        tid,
        keys::deterministic_index_id(INDEX),
        term_id(TERM),
    )?;
    let all = index.brute_force_bm25(&query, 140, |_| true)?;
    assert_eq!(list.is_none(), all.is_empty());
    if let Some(list) = list {
        assert_eq!(list.doc_freq, all.len() as u64);
        assert_eq!(list.total_postings(), all.len());
        if all.len() > BLOCK_SIZE {
            assert_eq!(
                list.blocks.iter().map(|b| b.len()).collect::<Vec<_>>(),
                [64, 65]
            );
        }
        for block in &list.blocks {
            let min_dl = block
                .doc_ids
                .iter()
                .map(|&id| cached.doc_lens.get(id).unwrap())
                .min()
                .unwrap();
            assert_eq!(block.min_doc_len, min_dl);
            assert_eq!(
                block.max_tf,
                block.weights.iter().copied().fold(0., f32::max)
            );
            assert_eq!(
                block.block_max_score,
                bm25_tf(
                    block.max_tf,
                    min_dl as f32,
                    block.built_avg_dl,
                    Bm25Params::default()
                )
            );
        }
    }
    for k in [7, 140] {
        let expected = index.brute_force_bm25(&query, k, |_| true)?;
        assert_eq!(index.search_bm25(&query, k, |_| true)?, expected);
        let mut req = hybrid_req(tid, k);
        req.sparse_index = Some(INDEX.into());
        req.text_query = Some(TERM.into());
        let result = engine.hybrid_query(&req)?;
        assert_eq!(result.items.len(), expected.len());
        for (hit, (id, score)) in result.items.iter().zip(expected) {
            assert_eq!(hit.key.pk, KeyScalar::String(pk.into()));
            assert!(
                hit.key
                    .sk
                    .as_ref()
                    .unwrap()
                    .eq_canonical(&KeyScalar::Number(id.to_string()))?
            );
            assert!((hit.score - score).abs() < 1e-6);
        }
    }
    Ok(())
}

#[test]
fn persisted_split_replace_delete_and_failover() -> Result<()> {
    let tid = TableId(1413);
    let mut cluster = K4TableCluster::new("larch")?;
    let mut schema = simple_schema(tid, "larch", "pk", true);
    let mut spec = hybrid_schema(tid, "seed").sparse_indexes.remove(0);
    spec.name = INDEX.into();
    spec.attribute = "title".into();
    schema.sparse_indexes.push(spec);
    let mut keys = Vec::new();
    let mut indexes = Vec::new();
    for (shard, engine) in cluster.primary_engines.iter().enumerate() {
        engine.create_table(&schema)?;
        let pk = (0..)
            .map(|n| format!("grove-{n}"))
            .find(|pk| cluster.shard_for_pk(pk) == shard)
            .unwrap();
        let mut index = BlockMaxWandIndex::with_default_bm25();
        let write = |index: &mut BlockMaxWandIndex, id: u64, body: &str| -> Result<()> {
            put(
                engine,
                tid,
                make_item(&pk, id as i64, 1, "tree", body, None, None),
            )?;
            let (terms, len) = tokenize_for_bm25(body);
            index.upsert_bm25_doc(id, &terms, len)
        };
        // Reserve the first doc ID so adding the term later splits a full block.
        write(&mut index, 0, "mica")?;
        let count = if shard == 0 { BLOCK_SIZE as u64 } else { 3 };
        for id in 1..=count {
            write(
                &mut index,
                id,
                if id % 2 == 0 { TERM } else { "quartzite mica" },
            )?;
        }
        check_scores(engine, tid, &pk, &index)?;
        write(&mut index, 0, "quartzite quartzite quartzite")?;
        check_scores(engine, tid, &pk, &index)?;
        write(&mut index, 0, "quartzite mica mica mica mica")?;
        check_scores(engine, tid, &pk, &index)?;
        del(engine, tid, tkey(&pk, Some(1)))?;
        assert!(index.remove_doc(1));
        check_scores(engine, tid, &pk, &index)?;
        keys.push(
            (0..=count)
                .filter(|&id| id != 1)
                .map(|id| tkey(&pk, Some(id as i64)))
                .collect(),
        );
        indexes.push((pk, index));
    }
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &keys)?;
    for (shard, (pk, index)) in indexes.iter().enumerate() {
        check_scores(&cluster.follower_engines[shard], tid, pk, index)?;
        let engine = &cluster.primary_engines[shard];
        for key in &keys[shard] {
            del(engine, tid, key.clone())?;
        }
        check_scores(engine, tid, pk, &BlockMaxWandIndex::with_default_bm25())?;
        engine.delete_table(tid)?;
    }
    cluster.restart();
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
    }
    Ok(())
}
