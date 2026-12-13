//! `crates/table` read-only benchmark driver (`PutItem`, `GetItem`, `Query`, `VectorQuery`).

use super::{BenchMetric, summarize_metric};
use crate::{
    Result,
    metrics::Series,
    settings::Args,
    vector::data::{
        DIM_DENSE, NPROBE, OVERSAMPLE, TOP_K, build_hybrid_schema, generate_dense_corpus, nanos,
        populate_dense_table,
    },
};
use contracts::table::{
    AttributeType, AttributeValue, GetItemReq, Item, KeyAttribute, KeyCondition, KeyScalar,
    KeySchema, ProvisionedThroughput, PutItemReq, QueryReq, ReturnValues, TableId, TableKey,
    TablePort, TableSchema, VectorQueryReq, VectorSearchPort,
};
use std::{collections::BTreeMap, fs, hint::black_box, sync::Arc, time::Instant};
use table::engine::TableEngine;
use volume::{Store, device::Group};

fn build_kv_table_schema(id: TableId) -> TableSchema {
    TableSchema {
        id,
        name: "suite_kv".into(),
        ownership: contracts::table::TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

pub(super) fn run(
    args: &Args,
    branch_frame_format: contracts::branch::BranchFrameFormatSource,
) -> Result<Vec<BenchMetric>> {
    let dir = args.directory.join("table");
    fs::create_dir(&dir)?;

    let group = Group::create_image(dir.join("table.img"), args.settings.capacity_bytes)?;
    let mut limits = args.settings.native_limits()?;
    limits.max_read_views = limits.max_read_views.max(64);
    let store = Arc::new(Store::new(group, limits)?);
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let engine = Arc::new(TableEngine::new(store, slab, branch_frame_format));

    let tid_kv = TableId(301);
    let tid_vec = TableId(302);
    engine.create_table(&build_kv_table_schema(tid_kv))?;
    engine.create_table(&build_hybrid_schema(tid_vec))?;

    let put_iters = args.settings.iterations.clamp(64, 512);
    let mut put_series = Series::new(put_iters);
    let wall = Instant::now();
    for i in 0..put_iters {
        let mut item: Item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S(format!("part-{}", i % 8)));
        item.insert("sk".into(), AttributeValue::N(i.to_string()));
        item.insert(
            "payload".into(),
            AttributeValue::S(format!("record-{i:08}-{}", "x".repeat(96))),
        );
        let req = PutItemReq {
            table_id: tid_kv,
            item,
            condition: None,
            return_values: ReturnValues::None,
        };
        let t0 = Instant::now();
        let ok = engine.put_item(&req).is_ok();
        put_series.push(nanos(t0), 0, ok);
    }
    let put_elapsed = nanos(wall);

    let get_iters = args.settings.iterations.clamp(128, 1024);
    let mut get_series = Series::new(get_iters);
    let wall = Instant::now();
    for i in 0..get_iters {
        let idx = i % put_iters;
        let req = GetItemReq {
            table_id: tid_kv,
            key: TableKey {
                pk: KeyScalar::String(format!("part-{}", idx % 8)),
                sk: Some(KeyScalar::Number(idx.to_string())),
            },
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        };
        let t0 = Instant::now();
        let res = engine.get_item(&req);
        let dt = nanos(t0);
        let ok = matches!(res, Ok(resp) if resp.item.is_some());
        get_series.push(dt, 0, ok);
    }
    let get_elapsed = nanos(wall);

    let query_iters = args.settings.iterations.clamp(64, 512);
    let mut query_series = Series::new(query_iters);
    let wall = Instant::now();
    for i in 0..query_iters {
        let req = QueryReq {
            table_id: tid_kv,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":p".into(),
                    AttributeValue::S(format!("part-{}", i % 8)),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 16,
            exclusive_start_key: None,
        };
        let t0 = Instant::now();
        let res = engine.query(&req);
        let dt = nanos(t0);
        let ok = match res {
            Ok(resp) => {
                black_box(resp.items.len());
                !resp.items.is_empty()
            }
            Err(_) => false,
        };
        query_series.push(dt, 0, ok);
    }
    let query_elapsed = nanos(wall);

    let vec_queries = args.settings.iterations.clamp(24, 200);
    let corpus = generate_dense_corpus(args.settings.seed, vec_queries);
    let _ = populate_dense_table(&engine, tid_vec, &corpus)?;
    let warm = VectorQueryReq {
        table_id: tid_vec,
        index_name: "dense_idx".into(),
        partition_key: None,
        vector: corpus.queries[0].clone(),
        top_k: TOP_K,
        nprobe: Some(NPROBE),
        oversample: Some(OVERSAMPLE),
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: false,
    };
    let _ = engine.vector_query(&warm)?;
    let mut vec_series = Series::new(vec_queries);
    let wall = Instant::now();
    for q in &corpus.queries {
        let req = VectorQueryReq {
            vector: q.clone(),
            ..warm.clone()
        };
        let t0 = Instant::now();
        let res = engine.vector_query(&req);
        let dt = nanos(t0);
        let ok = match res {
            Ok(resp) => {
                black_box(resp.hits.len());
                resp.hits.len() <= TOP_K && !resp.hits.is_empty()
            }
            Err(_) => false,
        };
        vec_series.push(dt, 0, ok);
    }
    let vec_elapsed = nanos(wall);

    let _ = DIM_DENSE;
    Ok(vec![
        summarize_metric("table", "put_item", put_series, put_elapsed, 1, None),
        summarize_metric("table", "get_item", get_series, get_elapsed, 1, None),
        summarize_metric(
            "table",
            "query_limit16",
            query_series,
            query_elapsed,
            1,
            None,
        ),
        summarize_metric(
            "table",
            "vector_query_top10_128d",
            vec_series,
            vec_elapsed,
            1,
            None,
        ),
    ])
}
