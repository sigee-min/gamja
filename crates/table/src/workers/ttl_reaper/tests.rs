use super::*;
use crate::{
    engine::{
        codec::{
            TableCounters, decode_slab_row_ptrs, snapshot_row_is_visible, stored_row_logical_bytes,
        },
        store_io,
    },
    test_support::{
        branch_ctx, create_branch_meta, get, hybrid_req, hybrid_schema, make_hybrid_item, put,
        temp_engine, temp_store, tkey, vec_req,
    },
    workers::SpfreshMaintainer,
};
use contracts::table::{
    AttributeValue, ConditionCheck, ConditionExpr, MultiVectorQueryReq, PutItemReq, ReturnValues,
    TablePort, TtlSpec, UpdateExpr, UpdateItemReq, VectorSearchPort,
};
use replication::slab::SlabFabric;
use std::{collections::BTreeMap, sync::Arc};

const TABLE: TableId = TableId(321);
const EXPIRY: u64 = 100;
const NAME: &str = "marked-ttl";

fn schema() -> TableSchema {
    let mut schema = hybrid_schema(TABLE, NAME);
    schema.ttl = Some(TtlSpec {
        attr_name: "ttl".into(),
        enabled: true,
    });
    schema
}

fn condition(expression: &str) -> ConditionExpr {
    ConditionExpr {
        expression: expression.into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

fn item(sk: i64, embedding: [f32; 4], expires: bool) -> Item {
    let mut item = make_hybrid_item(
        "doc",
        sk,
        embedding,
        "document",
        vec![(1, 1.0)],
        "test",
        10,
        true,
        &["test"],
    );
    if expires {
        item.insert("ttl".into(), AttributeValue::N(EXPIRY.to_string()));
    }
    item
}

fn mark_for_sparse_cleanup(reaper: &TtlReaper<'_>, key: &TableKey) -> Result<()> {
    let candidates = reaper.collect_expired_keys(TABLE, EXPIRY, 10)?;
    let pending = candidates
        .iter()
        .find(|(_, candidate)| candidate == key)
        .unwrap();
    let ctx = WriteContext {
        table_id: TABLE,
        kind: WriteOpKind::TtlReap,
    };
    reaper.engine.bridge.before_write(&ctx)?;
    assert!(reaper.advance_sparse_cleanup(&ctx, pending, 0)?);
    let snap = reaper.engine.store.snapshot()?;
    assert_eq!(
        snap.get_with(&keys::row_key(TABLE, key)?, |raw| Ok(row_is_expired(raw)))?,
        Some(true)
    );
    assert_eq!(snap.get_with(&pending.0, |_| Ok(()))?, Some(()));
    assert!(get(reaper.engine, TABLE, key.clone(), true)?.is_none());
    Ok(())
}

#[test]
fn marked_rows_are_absent_to_write_conditions_and_updates() -> Result<()> {
    let (_dir, store) = temp_store("marked-write.img", 32 << 20)?;
    let slab = Arc::new(SlabFabric::open_embedded_container(
        store.block_container(),
        None,
    )?);
    let engine = TableEngine::new(
        Arc::clone(&store),
        slab.clone(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    engine.create_table(&schema())?;
    let first = tkey("doc", Some(1));
    let second = tkey("doc", Some(2));
    let mut expired = item(1, [1.0, 0.0, 0.0, 0.0], true);
    expired.insert("blob".into(), AttributeValue::S("x".repeat(8 * 1024)));
    put(&engine, TABLE, expired)?;
    put(&engine, TABLE, item(2, [0.0, 1.0, 0.0, 0.0], true))?;

    let reaper = TtlReaper::new(&engine);
    mark_for_sparse_cleanup(&reaper, &first)?;
    mark_for_sparse_cleanup(&reaper, &second)?;
    let old_extents = store
        .snapshot()?
        .get_with(&keys::row_key(TABLE, &first)?, decode_slab_row_ptrs)?
        .unwrap();
    assert!(!old_extents.is_empty());
    for extent in &old_extents {
        assert!(
            slab.cas_index()
                .lookup_live_ptr(extent.content_id)
                .is_some()
        );
    }

    let mut update = UpdateItemReq {
        table_id: TABLE,
        key: second.clone(),
        update: UpdateExpr {
            expression: "SET price = if_not_exists(price, :zero) + :one".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":zero".into(), AttributeValue::N("0".into())),
                (":one".into(), AttributeValue::N("1".into())),
            ]),
        },
        condition: Some(condition("attribute_exists(pk)")),
        return_values: ReturnValues::AllOld,
    };
    let err = engine.update_item(&update).unwrap_err();
    assert_eq!(
        TableConflict::of(&err),
        Some(TableConflict::Condition(ConditionCheck::Update))
    );
    update.condition = Some(condition("attribute_not_exists(pk)"));
    assert_eq!(engine.update_item(&update)?.attributes, None);

    let replacement = item(1, [0.0, 0.0, 1.0, 0.0], false);
    let replaced = engine.put_item(&PutItemReq {
        table_id: TABLE,
        item: replacement.clone(),
        condition: Some(condition("attribute_not_exists(pk)")),
        return_values: ReturnValues::AllOld,
    })?;
    assert_eq!(replaced.attributes, None);
    assert_eq!(reaper.reap_expired_once(TABLE, EXPIRY, 10)?, 0);
    assert!(reaper.collect_expired_keys(TABLE, EXPIRY, 10)?.is_empty());
    assert_eq!(get(&engine, TABLE, first.clone(), true)?, Some(replacement));
    assert_eq!(
        get(&engine, TABLE, second.clone(), true)?.unwrap(),
        Item::from([
            ("pk".into(), AttributeValue::S("doc".into())),
            ("sk".into(), AttributeValue::N("2".into())),
            ("price".into(), AttributeValue::N("1".into())),
        ])
    );
    let snap = store.snapshot()?;
    let counters = snap
        .get_with(&keys::meta_key(TABLE, b"counters")?, TableCounters::decode)?
        .unwrap();
    let row_bytes = |key| -> Result<u64> {
        Ok(snap
            .get_with(&keys::row_key(TABLE, key)?, stored_row_logical_bytes)?
            .unwrap() as u64)
    };
    assert_eq!(counters.item_count, 2);
    assert_eq!(
        counters.total_bytes,
        row_bytes(&first)? + row_bytes(&second)?
    );
    // Retained CDC records carry the same payload, so the slab may delta-encode them against the
    // row extent and hold their own reference to it. Drop those before checking the row's release.
    let mut cdc_extents = Vec::new();
    store_io::scan_snapshot_prefix(&snap, &keys::cdc_prefix(TABLE)?, None, true, |_, raw| {
        cdc_extents.extend(decode_slab_row_ptrs(raw)?);
        Ok(true)
    })?;
    assert!(!cdc_extents.is_empty());
    slab.cas_index().release_batch(&cdc_extents)?;
    for extent in &old_extents {
        assert!(
            slab.cas_index()
                .lookup_live_ptr(extent.content_id)
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn marked_best_match_leaves_top_slot_for_live_dense_and_multivec_hits() -> Result<()> {
    let (_dir, store, engine) = temp_engine("marked-search.img")?;
    engine.create_table(&schema())?;
    let target = [1.0, 0.0, 0.0, 0.0];
    let best = tkey("doc", Some(1));
    let live_key = tkey("doc", Some(2));
    put(&engine, TABLE, item(1, target, true))?;
    put(&engine, TABLE, item(2, [0.0, 0.0, 1.0, 0.0], false))?;
    let reaper = TtlReaper::new(&engine);
    let mut dense = vec_req(TABLE, "dense_idx", target.to_vec(), 1);
    let mut hybrid = hybrid_req(TABLE, 1);
    hybrid.dense_index = Some("dense_idx".into());
    hybrid.dense_vector = Some(target.to_vec());
    let mut multivec = MultiVectorQueryReq {
        table_id: TABLE,
        index_name: "mv_f32".into(),
        query_vectors: vec![target.to_vec()],
        payload_filter: None,
        top_k: 1,
        consistent_read: false,
        include_item: false,
        explain: false,
    };

    assert_eq!(engine.vector_query(&dense)?.hits[0].key, best);
    assert_eq!(engine.hybrid_query(&hybrid)?.items[0].key, best);
    assert_eq!(engine.multi_vector_query(&multivec)?.items[0].key, best);
    mark_for_sparse_cleanup(&reaper, &best)?;

    for published in [false, true] {
        if published {
            assert_eq!(
                SpfreshMaintainer::new(&engine)
                    .maintain_once(TABLE, "dense_idx")?
                    .compacted_vectors,
                2
            );
        }
        let branch_name = if published { "published" } else { "hot" };
        create_branch_meta(&store, branch_name, None, NAME, None, 1000);
        let branch = branch_ctx(branch_name, None);
        for include_item in [false, true] {
            dense.include_item = include_item;
            hybrid.include_item = include_item;
            multivec.include_item = include_item;
            for result in [
                engine.vector_query(&dense)?.hits,
                engine.vector_query_branch(&dense, Some(&branch))?.hits,
                engine.multi_vector_query(&multivec)?.items,
                engine
                    .multi_vector_query_branch(&multivec, Some(&branch))?
                    .items,
            ] {
                assert_eq!(result.len(), 1);
                assert_eq!(result[0].key, live_key);
                assert_eq!(result[0].item.is_some(), include_item);
            }
            for result in [
                engine.hybrid_query(&hybrid)?.items,
                engine.hybrid_query_branch(&hybrid, Some(&branch))?.items,
            ] {
                assert_eq!(result.len(), 1);
                assert_eq!(result[0].key, live_key);
                assert_eq!(result[0].item.is_some(), include_item);
            }
        }
    }
    assert_eq!(reaper.reap_expired_once(TABLE, EXPIRY, 10)?, 1);
    let snap = store.snapshot()?;
    let row_key = keys::row_key(TABLE, &best)?;
    assert!(!snapshot_row_is_visible(&snap, &row_key)?);
    assert!(snap.get(&row_key)?.is_none());
    assert!(reaper.collect_expired_keys(TABLE, EXPIRY, 10)?.is_empty());
    Ok(())
}
