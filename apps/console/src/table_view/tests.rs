use super::*;
use contracts::{
    agent::{
        AgentStatus, AgentTelemetry, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters,
        NodeState, StoreActivity,
    },
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
    table::*,
};
use std::collections::BTreeMap;

fn mock_agent_telemetry(node_id: &str, table: Option<TableTelemetrySummary>) -> AgentTelemetry {
    AgentTelemetry {
        io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
        status: AgentStatus {
            replica_id: ReplicaId([1; 16]),
            pool_id: "pool-1".into(),
            node_id: node_id.into(),
            rack: "rack-a".into(),
            node_state: NodeState::Active,
            role: ReplicaRole::Primary,
            group_id: None,
            last_term: AuthorityTerm(1),
            last_order: 1,
            committed_order: 1,
            applied_order: 1,
            generation: 1,
            uptime_secs: 10,
            version: "0.1.0".into(),
            disk: DiskGcStats::default(),
            memory: ElasticMemoryStats::default(),
            replication: None,
            activity: StoreActivity::default(),
            rpc_addr: "127.0.0.1:7000".into(),
            metrics_addr: None,
            in_flight_maintenance: Vec::new(),
        },
        io: IoTelemetryCounters::default(),
        devices: Vec::new(),
        table,
    }
}

#[test]
fn aggregates_structured_agent_telemetry_builds_view_and_parses_hybrid_inputs() {
    let a = TableTelemetrySummary {
        read_ops_total: 42,
        write_ops_total: 17,
        cdc_events_pending: 3,
        vector_queries_total: 15,
        vector_recall_ratio: 0.945,
        vector_oversample: 4,
        vector_nprobe: 8,
        vector_segments: 2,
        vector_segment_bytes: 16_384,
        vector_compacted_delta_total: 100,
        vector_hot_extent_bytes: 12_288,
        vector_cold_lrc_range_bytes_total: 2_048,
        vector_cold_lrc_segment_bytes: 65_536,
        vector_cold_cache_hits_total: 9,
        vector_cold_cache_misses_total: 2,
        vector_spfresh_splits_total: 4,
        vector_spfresh_merges_total: 1,
        vector_rabitq4_fastscan_queries_total: 13,
        tables: vec![TableMetricsSnapshot {
            table_id: TableId(9),
            item_count: 120,
            total_bytes: 4096,
            read_ops_total: 42,
            write_ops_total: 17,
            vector_queries_total: 15,
            cdc_events_pending: 3,
            captured_at_ms: 1700000000000,
        }],
        ..Default::default()
    };
    let b = TableTelemetrySummary {
        read_ops_total: 8,
        write_ops_total: 3,
        vector_queries_total: 5,
        vector_recall_ratio: 0.995,
        vector_oversample: 6,
        vector_nprobe: 4,
        vector_segments: 1,
        tables: vec![TableMetricsSnapshot {
            table_id: TableId(11),
            item_count: 10,
            total_bytes: 512,
            read_ops_total: 8,
            write_ops_total: 3,
            vector_queries_total: 5,
            cdc_events_pending: 0,
            captured_at_ms: 1700000000000,
        }],
        ..Default::default()
    };
    let agents = [
        mock_agent_telemetry("node-1", Some(a)),
        mock_agent_telemetry("node-2", Some(b)),
        mock_agent_telemetry("node-3", None),
    ];
    let (agg, ids) = aggregate_agent_table_telemetry(&agents);
    let p = agg.expect("cluster summary");
    assert_eq!(ids, vec![9, 11]);
    assert_eq!(
        [
            p.read_ops_total,
            p.write_ops_total,
            p.cdc_events_pending,
            p.vector_queries_total,
            p.vector_segments,
            p.vector_segment_bytes,
            p.vector_compacted_delta_total,
            p.vector_hot_extent_bytes,
            p.vector_cold_lrc_range_bytes_total,
            p.vector_cold_lrc_segment_bytes,
            p.vector_cold_cache_hits_total,
            p.vector_cold_cache_misses_total,
            p.vector_spfresh_splits_total,
            p.vector_spfresh_merges_total,
            p.vector_rabitq4_fastscan_queries_total,
            p.vector_nprobe,
            p.vector_oversample,
        ],
        [
            50, 20, 3, 20, 3, 16_384, 100, 12_288, 2_048, 65_536, 9, 2, 4, 1, 13, 8, 6
        ]
    );
    assert!((p.vector_recall_ratio - 0.97).abs() < 1e-6);

    let (none_agg, empty_ids) =
        aggregate_agent_table_telemetry(&[mock_agent_telemetry("node-only", None)]);
    assert!(none_agg.is_none() && empty_ids.is_empty());

    let schema: TableSchema = serde_json::from_str(r#"{"id":11,"name":"rag-docs","ownership":"User","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null},"lsis":[],"gsis":[],"vector_indexes":[],"sparse_indexes":[{"name":"bm25_idx","attribute":"text","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"tag_idx","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_idx","attribute":"tokens","dimensions":128,"metric":"Dot","compression":"RaBitQ4"}],"ttl":null,"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":42,"incarnation":1,"stream_specification":null,"schema_version":0}"#).unwrap();
    let v = models::build_table_view(
        schema,
        None,
        Some(TableMetricsSnapshot {
            table_id: TableId(11),
            item_count: 55,
            total_bytes: 2048,
            read_ops_total: 12,
            write_ops_total: 4,
            vector_queries_total: 6,
            cdc_events_pending: 1,
            captured_at_ms: 42,
        }),
    );
    assert!(
        v.sparse_indexes[0].metric == "BM25"
            && v.sparse_indexes[0].k1_millis == Some(1200)
            && v.payload_indexes[0].field_type == PayloadFieldType::TagSet
            && v.multi_vector_indexes[0].compression == QuantizationKind::RaBitQ4
    );
    let merged = merge_telemetry(None, &[v]).expect("fallback merge from TablePort metrics");
    assert_eq!(
        (
            merged.items_total,
            merged.total_bytes,
            merged.read_ops_total,
            merged.write_ops_total,
            merged.vector_queries_total,
            merged.cdc_events_pending
        ),
        (55, 2048, 12, 4, 6, 1)
    );

    let j = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
    assert!(matches!(
        query::parse_fusion_value(&j(
            r#"{"type":"weighted_linear","dense_weight":0.7,"sparse_weight":0.3}"#
        ))
        .unwrap(),
        FusionStrategy::WeightedLinear { .. }
    ));
    assert!(
        matches!(query::parse_payload_predicate(&j(r#"{"And":[{"Eq":{"attribute":"tenant","value":"acme"}},{"TagContainsAny":{"attribute":"tags","tags":["rag","rust"]}}]}"#), 0).unwrap(), PayloadPredicate::And(v) if v.len() == 2)
    );
    assert_eq!(
        query::parse_payload_predicate(&j(r#"{"Eq":{"attribute":"k","value":"v"}}"#), 0).unwrap(),
        PayloadPredicate::Eq {
            attribute: "k".into(),
            value: PayloadValue::Keyword("v".into())
        }
    );
}

#[test]
fn table_overview_view_preserves_dashboard_web_json_wire_shape() {
    let schema: TableSchema = serde_json::from_str(
        r#"{
            "id": 7,
            "name": "docs_rag",
            "ownership": "User",
            "key_schema": {
                "partition_key": {"name": "pk", "kind": "String"},
                "sort_key": {"name": "sk", "kind": "Number"}
            },
            "lsis": [],
            "gsis": [],
            "vector_indexes": [{
                "name": "vec_idx",
                "vector_attr": "embedding",
                "dimension": 384,
                "metric": "Cosine",
                "quantization": "RaBitQ4",
                "nlist": 16
            }],
            "sparse_indexes": [{
                "name": "bm25_idx",
                "attribute": "body",
                "metric": {"Bm25": {"k1_millis": 1200, "b_millis": 750}},
                "tokenizer": "UnicodeWordCjk2Gram"
            }],
            "payload_indexes": [{
                "name": "tenant_idx",
                "attribute": "tenant",
                "field_type": "Keyword"
            }],
            "multi_vector_indexes": [{
                "name": "colbert_idx",
                "attribute": "tokens",
                "dimensions": 128,
                "metric": "Dot",
                "compression": "Float32"
            }],
            "ttl": null,
            "throughput": {"read_capacity_units": 100, "write_capacity_units": 50},
            "created_at_ms": 1700000000000,
            "incarnation": 1,
            "stream_specification": null,
            "schema_version": 0
        }"#,
    )
    .unwrap();
    let view = models::build_table_view(schema, None, None);
    let encoded = serde_json::to_value(&view).unwrap();

    assert_eq!(
        encoded["partition_key"],
        serde_json::json!({"name": "pk", "kind": "String"})
    );
    assert_eq!(
        encoded["sort_key"],
        serde_json::json!({"name": "sk", "kind": "Number"})
    );
    assert_eq!(
        encoded["vector_indexes"],
        serde_json::json!([{
            "name": "vec_idx",
            "vector_attr": "embedding",
            "dimension": 384,
            "metric": "Cosine",
            "quantization": "RaBitQ4",
            "nlist": 16
        }])
    );
    assert_eq!(
        encoded["payload_indexes"],
        serde_json::json!([{
            "name": "tenant_idx",
            "attribute": "tenant",
            "field_type": "Keyword"
        }])
    );
    assert_eq!(
        encoded["multi_vector_indexes"],
        serde_json::json!([{
            "name": "colbert_idx",
            "attribute": "tokens",
            "dimensions": 128,
            "metric": "Dot",
            "compression": "Float32"
        }])
    );

    let decoded: TableOverviewView = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, view);
    assert_eq!(
        serde_json::to_value(view.metrics).unwrap(),
        serde_json::json!({
            "item_count": null,
            "total_bytes": null,
            "read_ops_total": null,
            "write_ops_total": null,
            "vector_queries_total": null,
            "cdc_events_pending": null,
            "captured_at_ms": null
        })
    );
    let populated_metrics = models::TableMetricsView(Some(TableMetricsSnapshot {
        table_id: TableId(7),
        item_count: 55,
        total_bytes: 2048,
        read_ops_total: 12,
        write_ops_total: 4,
        vector_queries_total: 6,
        cdc_events_pending: 1,
        captured_at_ms: 42,
    }));
    let metrics_wire = serde_json::to_value(populated_metrics).unwrap();
    assert_eq!(
        metrics_wire,
        serde_json::json!({
            "item_count": 55,
            "total_bytes": 2048,
            "read_ops_total": 12,
            "write_ops_total": 4,
            "vector_queries_total": 6,
            "cdc_events_pending": 1,
            "captured_at_ms": 42
        })
    );
    assert_eq!(
        serde_json::from_value::<models::TableMetricsView>(metrics_wire)
            .unwrap()
            .0
            .unwrap()
            .item_count,
        55
    );

    // Verify Console hybrid & multi-vector search request/response JSON wire shapes.
    let hreq: HybridSearchReq = serde_json::from_str(
        r#"{"dense_index":"emb_idx","dense_vector":[0.1,0.2],"sparse_index":"  ","fusion":null,"payload_filter":{"Eq":{"attribute":"tenant","value":"acme"}},"top_k":5}"#,
    )
    .unwrap();
    assert_eq!(hreq.0.dense_index.as_deref(), Some("emb_idx"));
    assert_eq!(hreq.0.sparse_index, None);
    assert_eq!(hreq.0.fusion, FusionStrategy::Rrf { k: 60 });
    assert_eq!(hreq.0.top_k, 5);
    assert!(hreq.0.include_item && hreq.0.explain);

    let mreq: MultiVecSearchReq = serde_json::from_str(
        r#"{"index_name":"colbert_idx","query_vectors":[[0.5,0.5]],"payload_filter":null}"#,
    )
    .unwrap();
    assert_eq!(mreq.0.index_name, "colbert_idx");
    assert_eq!(mreq.0.top_k, 10);
    assert!(mreq.0.include_item && mreq.0.explain);

    let hresp = query::HybridSearchResp {
        table: "docs_rag".into(),
        table_id: 7,
        result: HybridQueryResp {
            items: Vec::new(),
            plan: None,
        },
    };
    assert_eq!(
        serde_json::to_value(&hresp).unwrap(),
        serde_json::json!({"table": "docs_rag", "table_id": 7, "items": [], "plan": null})
    );
}

#[test]
fn console_hybrid_and_multivec_search_fan_out_across_partitions_via_pooled_table() {
    use contracts::{controller::ReplicaGroupRecord, replication::ReplicaGroupId};
    use std::{
        net::SocketAddr,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use transport::{AgentEndpoint, AgentPool, MultiplexServices, TableServices};

    struct SearchPart {
        tid: TableId,
        split_dir: PartitionDirectorySnapshot,
        hybrid_hits: Vec<HybridScoredItem>,
        multivec_hits: Vec<ScoredTableItem>,
        hybrid_calls: AtomicUsize,
        multivec_calls: AtomicUsize,
    }

    impl contracts::test_support::TestTablePort for SearchPart {
        fn unexpected_call(&self) -> model::Error {
            model::Error::NotFound
        }
        fn commit_transact(&self, _: &CommitTransactReq) -> model::Result<()> {
            Ok(())
        }
        fn abort_transact(&self, _: &AbortTransactReq) -> model::Result<()> {
            Ok(())
        }
        fn table_metrics(&self, _: TableId) -> model::Result<TableMetricsSnapshot> {
            Err(model::Error::NotFound)
        }
    }
    contracts::test_support::impl_table_port!(SearchPart);

    impl VectorSearchPort for SearchPart {
        fn vector_query(&self, _: &VectorQueryReq) -> model::Result<VectorQueryResp> {
            Err(model::Error::NotFound)
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
            Err(model::Error::NotFound)
        }
        fn hybrid_query(&self, _: &HybridQueryReq) -> model::Result<HybridQueryResp> {
            self.hybrid_calls.fetch_add(1, Ordering::AcqRel);
            Ok(HybridQueryResp {
                items: self.hybrid_hits.clone(),
                plan: None,
            })
        }
        fn multi_vector_query(
            &self,
            _: &MultiVectorQueryReq,
        ) -> model::Result<MultiVectorQueryResp> {
            self.multivec_calls.fetch_add(1, Ordering::AcqRel);
            Ok(MultiVectorQueryResp {
                items: self.multivec_hits.clone(),
                plan: None,
            })
        }
    }

    impl StreamConsumerPort for SearchPart {
        fn poll_cdc(&self, _: &PollCdcReq) -> model::Result<PollCdcResp> {
            Err(model::Error::NotFound)
        }
    }

    impl PartitionDirectoryPort for SearchPart {
        fn get_table_schema(&self, _: TableId) -> model::Result<TableSchema> {
            Ok(TableSchema {
                id: self.tid,
                name: "docs_rag".into(),
                ownership: contracts::table::TableOwnership::default(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: vec![],
                gsis: vec![],
                vector_indexes: vec![],
                sparse_indexes: vec![],
                payload_indexes: vec![],
                multi_vector_indexes: vec![],
                ttl: None,
                throughput: ProvisionedThroughput::default(),
                created_at_ms: 1_700_000_000_000,
                incarnation: 0,
                stream_specification: None,
                schema_version: 0,
            })
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
            let mut s = self.get_table_schema(self.tid)?;
            s.name = name.as_str().into();
            Ok(s)
        }
        fn get_directory(&self, _: TableId) -> model::Result<PartitionDirectorySnapshot> {
            Ok(self.split_dir.clone())
        }
        fn route_key(&self, tid: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
            self.get_directory(tid)?.locate(pk).cloned()
        }
    }

    let tid = TableId(77);
    let group1 = ReplicaGroupId([1; 16]);
    let group2 = ReplicaGroupId([2; 16]);
    let rep1 = ReplicaId([11; 16]);
    let rep2 = ReplicaId([22; 16]);
    let split_key = KeyScalar::String("m".into()).encode_order_key().unwrap();
    let split_dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split_key.clone()),
                group_id: group1,
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split_key,
                end_key: None,
                group_id: group2,
                epoch: 1,
            },
        ],
    };

    let h_hit = |pk: &str, score: f32| HybridScoredItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(pk.into()),
        )])),
        score,
        dense_rank: None,
        sparse_rank: None,
    };
    let mv_hit = |pk: &str, score: f32| ScoredTableItem {
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        item: Some(BTreeMap::from([(
            "pk".into(),
            AttributeValue::S(pk.into()),
        )])),
        score,
    };

    let part_a = Arc::new(SearchPart {
        tid,
        split_dir: split_dir.clone(),
        hybrid_hits: vec![h_hit("alpha", 0.6), h_hit("beta", 0.4)],
        multivec_hits: vec![mv_hit("alpha", 0.6), mv_hit("beta", 0.4)],
        hybrid_calls: AtomicUsize::new(0),
        multivec_calls: AtomicUsize::new(0),
    });
    let part_b = Arc::new(SearchPart {
        tid,
        split_dir,
        hybrid_hits: vec![h_hit("zeta", 0.95), h_hit("mango", 0.75)],
        multivec_hits: vec![mv_hit("zeta", 0.95), mv_hit("mango", 0.75)],
        hybrid_calls: AtomicUsize::new(0),
        multivec_calls: AtomicUsize::new(0),
    });

    let mtls = crate::test_mtls::get();
    let srv_a = mtls
        .serve(
            MultiplexServices::default().with_table(
                TableServices::from_ports(part_a.clone(), part_a.clone(), part_a.clone())
                    .with_directory(part_a.clone()),
            ),
        )
        .unwrap();
    let srv_b = mtls
        .serve(
            MultiplexServices::default().with_table(
                TableServices::from_ports(part_b.clone(), part_b.clone(), part_b.clone())
                    .with_directory(part_b.clone()),
            ),
        )
        .unwrap();

    let ep = |node_id: &str, replica_id: ReplicaId, address: SocketAddr, is_primary: bool| {
        AgentEndpoint {
            node_id: node_id.into(),
            replica_id: Some(replica_id),
            address,
            is_primary,
            ready: true,
        }
    };
    let ep_a = ep("a", rep1, srv_a.address(), true);
    let ep_b = ep("b", rep2, srv_b.address(), false);
    let groups = vec![
        ReplicaGroupRecord {
            group_id: group1,
            leader_replica: rep1,
            term: AuthorityTerm(1),
            members: vec![rep1],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
        ReplicaGroupRecord {
            group_id: group2,
            leader_replica: rep2,
            term: AuthorityTerm(1),
            members: vec![rep2],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        },
    ];
    let pool = AgentPool::new(vec![ep_a.clone(), ep_b.clone()], mtls.pool_cfg()).unwrap();
    pool.replace_topology(1, vec![ep_a, ep_b], &groups).unwrap();

    let hreq: HybridSearchReq = serde_json::from_str(
        r#"{"dense_index":"emb_idx","dense_vector":[1.0,0.0],"fusion":{"type":"weighted_linear","dense_weight":0.7,"sparse_weight":0.3},"top_k":3}"#,
    )
    .unwrap();
    let hresp = execute_hybrid_search(&pool, None, "docs_rag", hreq).unwrap();
    let hpks: Vec<&str> = hresp
        .result
        .items
        .iter()
        .map(|h| match &h.key.pk {
            KeyScalar::String(s) => s.as_str(),
            _ => panic!("expected String pk"),
        })
        .collect();
    assert_eq!(hresp.table, "docs_rag");
    assert_eq!(hresp.table_id, 77);
    assert_eq!(hpks, vec!["zeta", "mango", "alpha"]);
    assert_eq!(
        (
            part_a.hybrid_calls.load(Ordering::Acquire),
            part_b.hybrid_calls.load(Ordering::Acquire)
        ),
        (1, 1)
    );

    let mreq: MultiVecSearchReq = serde_json::from_str(
        r#"{"index_name":"colbert_idx","query_vectors":[[1.0,0.0]],"top_k":3}"#,
    )
    .unwrap();
    let mresp = execute_multivec_search(&pool, None, "docs_rag", mreq).unwrap();
    let mpks: Vec<&str> = mresp
        .result
        .items
        .iter()
        .map(|h| match &h.key.pk {
            KeyScalar::String(s) => s.as_str(),
            _ => panic!("expected String pk"),
        })
        .collect();
    assert_eq!(mresp.table, "docs_rag");
    assert_eq!(mresp.table_id, 77);
    assert_eq!(mpks, vec!["zeta", "mango", "alpha"]);
    assert_eq!(
        (
            part_a.multivec_calls.load(Ordering::Acquire),
            part_b.multivec_calls.load(Ordering::Acquire)
        ),
        (1, 1)
    );

    srv_a.shutdown().unwrap();
    srv_b.shutdown().unwrap();
}
