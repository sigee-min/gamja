//! Unit tests for `BranchName`/`AsOfMs` parsing, validation, and Dynamo/Vector branch routing.
#![allow(clippy::disallowed_types)]

use crate::{
    branch::{TableBranchPort, parse_table_branch_context},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DynamoError, DynamoErrorCode},
    gateway::{GatewayApp, GatewayLimits},
    mapper::{TableControlPlane, dispatch_target},
    test_support::{StubPort, make_schema, make_verifier, split_dir, test_adm},
    vector::{VectorGatewayBackend, handle_target_query_vectors, hybrid},
};
use contracts::table::{
    AttributeValue, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    DistanceMetric, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    Item, MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectorySnapshot, PartitionId,
    PartitionRange, PutItemReq, PutItemResp, QuantizationKind, QueryReq, QueryResp, ScanReq,
    ScanResp, SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableBranchContext, TableId,
    TableKey, TablePort, TableSchema, UpdateItemReq, UpdateItemResp, VectorIndexSpec,
    VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

fn branch_schema() -> TableSchema {
    let mut s = make_schema(42, "items", true, 0, 0);
    s.vector_indexes.push(VectorIndexSpec {
        name: "vec-idx".into(),
        vector_attr: "emb".into(),
        dimension: 2,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::Float32,
        nlist: 2,
    });
    s.sparse_indexes.push(SparseIndexSpec {
        name: "bm25-idx".into(),
        attribute: "body".into(),
        metric: SparseMetric::Bm25 {
            k1_millis: 1200,
            b_millis: 750,
        },
        tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
    });
    s
}

#[derive(Default)]
struct BranchBackend {
    main: Mutex<BTreeMap<String, Item>>,
    branch: Mutex<BTreeMap<(String, String), Option<Item>>>,
    history: Mutex<Vec<(u64, String, Item)>>,
}
impl BranchBackend {
    fn lookup(&self, key: &str, ctx: &TableBranchContext) -> Option<Item> {
        if let Some(ts) = ctx.as_of_ms
            && ctx.branch_name.is_none()
        {
            return self
                .history
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|(t, k, _)| *t <= ts && k == key)
                .map(|(_, _, it)| it.clone());
        }
        if let Some(br) = &ctx.branch_name
            && let Some(e) = self.branch.lock().unwrap().get(&(br.clone(), key.into()))
        {
            return e.clone();
        }
        self.main.lock().unwrap().get(key).cloned()
    }
    fn visible(&self, ctx: &TableBranchContext) -> Vec<Item> {
        let main = self.main.lock().unwrap();
        let mut items: Vec<_> = main.keys().filter_map(|k| self.lookup(k, ctx)).collect();
        if let Some(br) = &ctx.branch_name {
            for ((b, k), v) in self.branch.lock().unwrap().iter() {
                if b == br
                    && !main.contains_key(k)
                    && let Some(it) = v
                {
                    items.push(it.clone());
                }
            }
        }
        items
    }
}
fn rk(k: &TableKey) -> String {
    format!("{:?}:{:?}", k.pk, k.sk)
}
fn unused() -> DynamoError {
    DynamoError::new(DynamoErrorCode::InternalServerError, "unused")
}

impl TableControlPlane for BranchBackend {
    fn region(&self) -> &str {
        "us-east-1"
    }
    fn update_table_schema(
        &self,
        _: &str,
        _: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        Err(DynamoError::validation("unexpected test schema update"))
    }

    fn create_table(&self, _: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        Err(unused())
    }
    fn describe_table(&self, _: &str) -> Result<DescribeTableReply, DynamoError> {
        Err(unused())
    }
    fn list_tables(&self, _: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        Err(unused())
    }
    fn delete_table(&self, _: &str) -> Result<DeleteTableReply, DynamoError> {
        Err(unused())
    }
}
impl TableBranchPort for BranchBackend {
    fn describe_table_branch(
        &self,
        table_name: &str,
        _: &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError> {
        if table_name != "items" {
            return Err(DynamoError::not_found(table_name));
        }
        Ok(Arc::new(branch_schema()))
    }

    fn put_item_branch(
        &self,
        r: &PutItemReq,
        ctx: &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError> {
        let br = ctx
            .branch_name
            .clone()
            .ok_or_else(|| DynamoError::validation("main"))?;
        let key = TableKey::from_item(&r.item, &branch_schema().key_schema)
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        self.branch
            .lock()
            .unwrap()
            .insert((br, rk(&key)), Some(r.item.clone()));
        Ok(PutItemResp { attributes: None })
    }
    fn get_item_branch(
        &self,
        r: &GetItemReq,
        ctx: &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError> {
        Ok(GetItemResp {
            item: self.lookup(&rk(&r.key), ctx),
        })
    }
    fn update_item_branch(
        &self,
        _: &UpdateItemReq,
        _: &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError> {
        Ok(UpdateItemResp { attributes: None })
    }
    fn delete_item_branch(
        &self,
        r: &DeleteItemReq,
        ctx: &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError> {
        let br = ctx
            .branch_name
            .clone()
            .ok_or_else(|| DynamoError::validation("main"))?;
        self.branch.lock().unwrap().insert((br, rk(&r.key)), None);
        Ok(DeleteItemResp { attributes: None })
    }
    fn query_branch(
        &self,
        _: &QueryReq,
        ctx: &TableBranchContext,
    ) -> Result<QueryResp, DynamoError> {
        let items = self.visible(ctx);
        let n = items.len();
        Ok(QueryResp {
            items,
            last_evaluated_key: None,
            scanned_count: n,
        })
    }
    fn scan_branch(&self, _: &ScanReq, ctx: &TableBranchContext) -> Result<ScanResp, DynamoError> {
        let items = self.visible(ctx);
        let n = items.len();
        Ok(ScanResp {
            items,
            last_evaluated_key: None,
            scanned_count: n,
        })
    }
    fn vector_query_branch(
        &self,
        _: &VectorQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError> {
        let ks = branch_schema().key_schema;
        let hits = self
            .visible(ctx)
            .into_iter()
            .filter_map(|it| {
                Some(VectorSearchHit {
                    key: TableKey::from_item(&it, &ks).ok()?,
                    item: Some(it),
                    score: 0.1,
                })
            })
            .collect();
        Ok(VectorQueryResp {
            hits,
            probed_lists: 0,
        })
    }
    fn hybrid_query_branch(
        &self,
        r: &HybridQueryReq,
        ctx: &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError> {
        let v = self.vector_query_branch(
            &VectorQueryReq {
                table_id: r.table_id,
                index_name: "vec-idx".into(),
                partition_key: None,
                vector: vec![1.0, 0.0],
                top_k: r.top_k,
                nprobe: None,
                oversample: None,
                filter: None,
                consistent_read: false,
                include_vector: false,
                include_item: true,
            },
            ctx,
        )?;
        let items = v
            .hits
            .into_iter()
            .enumerate()
            .map(|(i, h)| HybridScoredItem {
                key: h.key,
                item: h.item,
                score: 1.0 - i as f32 * 0.1,
                dense_rank: Some((i + 1) as u32),
                sparse_rank: Some(1),
            })
            .collect();
        Ok(HybridQueryResp { items, plan: None })
    }
    fn multi_vector_query_branch(
        &self,
        _: &MultiVectorQueryReq,
        _: &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError> {
        Ok(MultiVectorQueryResp {
            items: vec![],
            plan: None,
        })
    }
}
impl PartitionExecutor for BranchBackend {
    fn resolve_schema(&self, n: &str) -> Result<Arc<TableSchema>, DynamoError> {
        (n == "items")
            .then(|| Arc::new(branch_schema()))
            .ok_or_else(|| DynamoError::not_found("missing"))
    }
    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::new(branch_schema()))
    }
    fn directory(&self, id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        Ok(Arc::new(split_dir(id, 1, &[])))
    }
    fn refresh_directory(
        &self,
        id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(id)
    }
    fn route_key(&self, id: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        Ok(split_dir(id, 1, &[]).partitions.remove(0))
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::new(StubPort))
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(unused())
    }
    fn branch_port(&self) -> Option<&dyn TableBranchPort> {
        Some(self)
    }
}
impl VectorGatewayBackend for BranchBackend {
    fn vector_port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::new(StubPort))
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::new(StubPort))
    }
    fn compact_vectors_cluster(
        &self,
        _: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
    fn branch_vector_port(&self) -> Option<&dyn TableBranchPort> {
        Some(self)
    }
}

#[test]
fn branch_context_validation_and_mapper_vector_isolation() {
    for raw in [json!({}), json!({"BranchName":"main","AsOfMs":"latest"})] {
        assert!(parse_table_branch_context(&raw, false).unwrap().is_none());
    }
    let ctx = parse_table_branch_context(
        &json!({"BranchName":"feat-1","AsOfMs":1700000123000u64}),
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        (ctx.branch_name.as_deref(), ctx.as_of_ms),
        (Some("feat-1"), Some(1_700_000_123_000))
    );
    for (raw, w) in [
        (json!({"BranchName":"bad name"}), false),
        (json!({"AsOfMs":"abc"}), false),
        (json!({"AsOfMs":-5}), false),
        (json!({"BranchName":"feat-1","AsOfMs":100}), true),
        (json!({"branch_name":"feat-1"}), false),
        (json!({"as_of_ms":100}), false),
        (json!({"BranchName":"feat-1","branch_name":"feat-1"}), false),
    ] {
        assert!(parse_table_branch_context(&raw, w).is_err());
    }

    let b = Arc::new(BranchBackend::default());
    let kid = "String(\"p1\"):Some(Number(\"1\"))".to_owned();
    b.history.lock().unwrap().push((
        1000,
        kid.clone(),
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("p1".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("val".into(), AttributeValue::S("main-t1".into())),
        ]),
    ));
    b.main.lock().unwrap().insert(
        kid,
        BTreeMap::from([
            ("pk".into(), AttributeValue::S("p1".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("val".into(), AttributeValue::S("main-live".into())),
            ("emb".into(), AttributeValue::V(vec![1.0, 0.0])),
            ("body".into(), AttributeValue::S("main body".into())),
        ]),
    );

    let adm = Arc::new(test_adm());
    let coord = Arc::new(TransactCoordinator::new(Arc::clone(&b) as _));
    let call = |t, body: serde_json::Value| {
        dispatch_target(t, &body, b.as_ref(), b.as_ref(), b.as_ref(), &coord, &adm).unwrap()
    };

    call(
        "DynamoDB_20120810.PutItem",
        json!({"TableName":"items","BranchName":"feat-x","Item":{"pk":{"S":"p1"},"sk":{"N":"2"},"val":{"S":"br"},"emb":{"V":[0.0,1.0]},"body":{"S":"branch text"}}}),
    );
    assert_eq!(b.main.lock().unwrap().len(), 1);
    call(
        "DynamoDB_20120810.DeleteItem",
        json!({"TableName":"items","BranchName":"feat-x","Key":{"pk":{"S":"p1"},"sk":{"N":"1"}}}),
    );
    assert!(call("DynamoDB_20120810.GetItem", json!({"TableName":"items","BranchName":"feat-x","Key":{"pk":{"S":"p1"},"sk":{"N":"1"}}})).get("Item").is_none());
    assert_eq!(
        call(
            "DynamoDB_20120810.Scan",
            json!({"TableName":"items","BranchName":"feat-x"})
        )["Count"],
        1
    );
    assert_eq!(
        call(
            "DynamoDB_20120810.GetItem",
            json!({"TableName":"items","AsOfMs":1000,"Key":{"pk":{"S":"p1"},"sk":{"N":"1"}}})
        )["Item"]["val"]["S"],
        "main-t1"
    );

    let vr = handle_target_query_vectors(
        &json!({"TableName":"items","BranchName":"feat-x","IndexName":"vec-idx","Vector":[0.0,1.0],"TopK":5}),
        b.as_ref(),
        b.as_ref(),
        &adm,
    )
    .unwrap();
    let hr = hybrid::handle_target_hybrid_search(&json!({"TableName":"items","BranchName":"feat-x","DenseIndex":"vec-idx","DenseVector":[0.0,1.0],"SparseIndex":"bm25-idx","TextQuery":"branch","Fusion":{"Rrf":{"k":60}},"TopK":5}), b.as_ref(), b.as_ref(), &adm).unwrap();
    assert_eq!(
        (
            vr["Hits"].as_array().unwrap().len(),
            hr["Items"].as_array().unwrap().len()
        ),
        (1, 1)
    );
    let plane = gateway_kit::PlaneIsolation::new(
        gateway_kit::PlaneIsolationLimits::default_for_max_active(16),
    )
    .unwrap();
    let _app = GatewayApp::new(
        Arc::clone(&b) as _,
        Arc::clone(&b) as _,
        b,
        adm,
        plane,
        make_verifier(false, None),
        GatewayLimits::new(1 << 20, Duration::from_secs(5)),
    );
}

#[test]
fn live_table_backend_branch_adapter_borrows_requests_without_owned_copies() {
    use crate::{
        branch::{BranchTableRpcReqRef, BranchTableRpcResp},
        gateway::gateway_backend::LiveTableBackend,
    };

    assert!(std::mem::size_of::<BranchTableRpcReqRef<'_>>() <= 3 * std::mem::size_of::<usize>());

    // Compile-time signature contracts: every TableBranchPort method on LiveTableBackend
    // borrows requests and contexts, and the underlying transport clients accept only the
    // borrowed BranchTableRpcReqRef<'_> wire view.
    let _: fn(
        &LiveTableBackend,
        &str,
        &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError> =
        <LiveTableBackend as TableBranchPort>::describe_table_branch;
    let _: fn(
        &LiveTableBackend,
        &PutItemReq,
        &TableBranchContext,
    ) -> Result<PutItemResp, DynamoError> = <LiveTableBackend as TableBranchPort>::put_item_branch;
    let _: fn(
        &LiveTableBackend,
        &GetItemReq,
        &TableBranchContext,
    ) -> Result<GetItemResp, DynamoError> = <LiveTableBackend as TableBranchPort>::get_item_branch;
    let _: fn(
        &LiveTableBackend,
        &UpdateItemReq,
        &TableBranchContext,
    ) -> Result<UpdateItemResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::update_item_branch;
    let _: fn(
        &LiveTableBackend,
        &DeleteItemReq,
        &TableBranchContext,
    ) -> Result<DeleteItemResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::delete_item_branch;
    let _: fn(&LiveTableBackend, &QueryReq, &TableBranchContext) -> Result<QueryResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::query_branch;
    let _: fn(&LiveTableBackend, &ScanReq, &TableBranchContext) -> Result<ScanResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::scan_branch;
    let _: fn(
        &LiveTableBackend,
        &VectorQueryReq,
        &TableBranchContext,
    ) -> Result<VectorQueryResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::vector_query_branch;
    let _: fn(
        &LiveTableBackend,
        &HybridQueryReq,
        &TableBranchContext,
    ) -> Result<HybridQueryResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::hybrid_query_branch;
    let _: fn(
        &LiveTableBackend,
        &MultiVectorQueryReq,
        &TableBranchContext,
    ) -> Result<MultiVectorQueryResp, DynamoError> =
        <LiveTableBackend as TableBranchPort>::multi_vector_query_branch;
    let _: fn(
        &transport::PooledTableClient,
        BranchTableRpcReqRef<'_>,
    ) -> model::Result<BranchTableRpcResp> = transport::PooledTableClient::call_branch_table;
    let _: fn(
        &transport::TableClient,
        BranchTableRpcReqRef<'_>,
    ) -> model::Result<BranchTableRpcResp> = transport::TableClient::call_branch_table;
}
