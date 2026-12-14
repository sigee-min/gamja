//! Deterministic `table` (`table::engine::TableEngine`) and `s3` (`s3::Gateway`) scenarios.

use super::{DeterministicRng, Result, StoreFixture, build_current_thread_rt};
use bytes::Bytes;
use contracts::table::{
    AttributeType, AttributeValue, GetItemReq, Item, KeyAttribute, KeyCondition, KeyScalar,
    KeySchema, ProvisionedThroughput, PutItemReq, QueryReq, ReturnValues, TableId, TableKey,
    TableOwnership, TablePort, TableSchema,
};
use model::DatasetId;
use std::{
    collections::{BTreeMap, BTreeMap as ObjectMap},
    hint::black_box,
    sync::Arc,
};
#[path = "../s3_fixture.rs"]
mod fixture;
const DIRECTORY_ERROR: &str = "static directory";
use table::engine::TableEngine;

const TABLE_ITEMS: usize = 8;
const TABLE_PARTITIONS: usize = 4;

const BUCKET: &str = "ci-metrics-bucket";
const DATASET: DatasetId = DatasetId(11);
const ACCESS_KEY: &str = "AKCIMETRICS1";
const SECRET_KEY: &str = "SKCIMETRICS1SECRET";
const S3_SEED: u64 = 0x5300_0526_0004;
const S3_ITERS: usize = 24;
const S3_OBJECT_LEN: usize = 4096;

fn build_table_schema(id: TableId) -> TableSchema {
    TableSchema {
        id,
        name: "ci_metrics_kv".into(),
        ownership: TableOwnership::default(),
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

pub(super) fn run_table(
    branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let dir = tempfile::tempdir()?;
    let store = StoreFixture::Table.open(dir.path())?;
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let engine = TableEngine::new(store, slab, branch_frame_format.clone());
    let table_id = TableId(526);
    engine.create_table(&build_table_schema(table_id))?;

    let mut ops = 0u64;
    let payload_suffix = "a".repeat(64);
    for i in 0..TABLE_ITEMS {
        let mut item: Item = BTreeMap::new();
        item.insert(
            "pk".into(),
            AttributeValue::S(format!("part-{}", i % TABLE_PARTITIONS)),
        );
        item.insert("sk".into(), AttributeValue::N(i.to_string()));
        item.insert(
            "payload".into(),
            AttributeValue::S(format!("row-{i:06}-{payload_suffix}")),
        );
        let req = PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        };
        engine.put_item(&req)?;
        ops += 1;
    }

    for i in 0..TABLE_ITEMS {
        let req = GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(format!("part-{}", i % TABLE_PARTITIONS)),
                sk: Some(KeyScalar::Number(i.to_string())),
            },
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        };
        let resp = engine.get_item(&req)?;
        if resp.item.is_none() {
            return Err("table get_item returned None".into());
        }
        black_box(resp.item);
        ops += 1;
    }

    for p in 0..TABLE_PARTITIONS {
        let req = QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":p".into(),
                    AttributeValue::S(format!("part-{p}")),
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
        let resp = engine.query(&req)?;
        if resp.items.len() != TABLE_ITEMS / TABLE_PARTITIONS {
            return Err("table query item count mismatch".into());
        }
        black_box(resp.items.len());
        ops += 1;
    }

    Ok(ops)
}

pub(super) fn run_s3(
    _branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let gateway = fixture::gateway(1, 8, None)?;
    let mut rng = DeterministicRng::new(S3_SEED);
    let payload = Bytes::from(rng.fill_bytes(S3_OBJECT_LEN));
    let rt = build_current_thread_rt()?;

    rt.block_on(async {
        let mut ops = 0u64;
        for i in 0..S3_ITERS {
            let key = format!("ci/obj-{i:04}.bin");
            fixture::put(&gateway, &key, payload.clone()).await?;
            ops += 1;
            let total = fixture::drain(&gateway, &key, S3_OBJECT_LEN).await?;
            black_box(total);
            ops += 1;
        }
        Ok(ops)
    })
}
