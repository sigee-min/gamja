use super::*;
use crate::{error::DynamoErrorCode, test_support::make_schema, vector::http::DensePlan};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionDirectorySnapshot, PartitionId, TablePort, VectorQueryReq,
    VectorQueryResp,
};
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

struct StaleVectorPort {
    expected_table_id: TableId,
    seen_table_ids: Mutex<Vec<TableId>>,
}

impl VectorSearchPort for StaleVectorPort {
    fn vector_query(&self, req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
        self.seen_table_ids.lock().push(req.table_id);
        if req.table_id != self.expected_table_id {
            return Err(model::Error::invalid_input(
                "vector_query",
                "schema mismatch: stale table_id",
            ));
        }
        Ok(VectorQueryResp {
            hits: Vec::new(),
            probed_lists: 0,
        })
    }

    fn hybrid_query(&self, _req: &HybridQueryReq) -> model::Result<HybridQueryResp> {
        unreachable!()
    }

    fn multi_vector_query(
        &self,
        _req: &MultiVectorQueryReq,
    ) -> model::Result<MultiVectorQueryResp> {
        unreachable!()
    }

    fn compact_vectors(&self, _req: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
        unreachable!()
    }
}

struct RetryVectorHarness {
    v2: Arc<TableSchema>,
    port: Arc<StaleVectorPort>,
    refresh_calls: AtomicUsize,
    routed_table_ids: Mutex<Vec<TableId>>,
}

impl PartitionExecutor for RetryVectorHarness {
    fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::clone(&self.v2))
    }
    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::clone(&self.v2))
    }
    fn directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.routed_table_ids.lock().push(table_id);
        Ok(Arc::new(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id,
                group_id: contracts::table::ReplicaGroupId([1; 16]),
                start_key: Vec::new(),
                end_key: None,
                epoch: 1,
            }],
        }))
    }
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(table_id)
    }
    fn route_key(&self, table_id: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        self.routed_table_ids.lock().push(table_id);
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            group_id: contracts::table::ReplicaGroupId([1; 16]),
            start_key: Vec::new(),
            end_key: None,
            epoch: 1,
        })
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused",
        ))
    }
    fn try_refresh_schema_on_mismatch(
        &self,
        _: &str,
    ) -> Result<Option<Arc<TableSchema>>, DynamoError> {
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(Arc::clone(&self.v2)))
    }
}

impl VectorGatewayBackend for RetryVectorHarness {
    fn vector_port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::clone(&self.port) as Arc<dyn VectorSearchPort>)
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(Arc::clone(&self.port) as Arc<dyn VectorSearchPort>)
    }
    fn compact_vectors_cluster(
        &self,
        _req: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError> {
        unreachable!()
    }
}

#[test]
fn vector_retry_consumes_refreshed_schema_table_id_for_first_and_routed_paths() {
    let v1 = make_schema(1, "vecs", false, 100, 100);
    let v2 = Arc::new(make_schema(2, "vecs", false, 100, 100));
    let port = Arc::new(StaleVectorPort {
        expected_table_id: v2.id,
        seen_table_ids: Mutex::new(Vec::new()),
    });
    let harness = RetryVectorHarness {
        v2: Arc::clone(&v2),
        port: Arc::clone(&port),
        refresh_calls: AtomicUsize::new(0),
        routed_table_ids: Mutex::new(Vec::new()),
    };
    let req = VectorQueryReq {
        table_id: v1.id,
        index_name: "emb".to_owned(),
        vector: vec![1.0, 0.0],
        top_k: 5,
        nprobe: None,
        oversample: None,
        filter: None,
        partition_key: None,
        consistent_read: false,
        include_item: false,
        include_vector: false,
    };

    // First-partition retry consumes refreshed V2 table_id.
    VectorSearchPipeline::<DensePlan>::execute_with_stats(&req, None, &v1, &harness, &harness)
        .expect("first-partition retry must succeed with refreshed V2 table_id");
    assert_eq!(harness.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(*port.seen_table_ids.lock(), vec![v1.id, v2.id]);
    assert_eq!(*harness.routed_table_ids.lock(), vec![v1.id, v2.id]);

    // Partition-routed retry also consumes refreshed V2 table_id.
    port.seen_table_ids.lock().clear();
    harness.routed_table_ids.lock().clear();
    let pk_attr = AttributeValue::S("tenant-1".to_owned());
    VectorSearchPipeline::<DensePlan>::execute_with_stats(
        &req,
        Some(&pk_attr),
        &v1,
        &harness,
        &harness,
    )
    .expect("partition-routed retry must succeed with refreshed V2 table_id");
    assert_eq!(harness.refresh_calls.load(Ordering::SeqCst), 2);
    assert_eq!(*port.seen_table_ids.lock(), vec![v1.id, v2.id]);
    assert_eq!(*harness.routed_table_ids.lock(), vec![v1.id, v2.id]);
}

/// Finding 6: HTTP vector search entry point (`dispatch_http`) refreshes a stale schema,
/// routes across ALL partitions of a multi-partition replacement table, merges nonempty
/// hits, and encodes hit keys using the refreshed schema's key attribute names.
#[test]
fn dispatch_http_applies_refreshed_schema_to_multi_partition_hits_and_encoding() {
    use contracts::table::{
        DistanceMetric, KeyAttribute, KeyScalar, KeySchema, QuantizationKind, TableKey,
        VectorIndexSpec, VectorSearchHit,
    };
    use serde_json::json;

    fn vector_schema(id: u64, pk_name: &str) -> Arc<TableSchema> {
        let mut s = make_schema(id, "vecs", false, 100, 100);
        s.key_schema = KeySchema {
            partition_key: KeyAttribute {
                name: pk_name.to_owned(),
                kind: contracts::table::AttributeType::String,
            },
            sort_key: None,
        };
        s.vector_indexes.push(VectorIndexSpec {
            name: "emb".to_owned(),
            vector_attr: "vec".to_owned(),
            dimension: 2,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        });
        Arc::new(s)
    }

    struct PartitionHitPort {
        partition_id: PartitionId,
        expected_table_id: TableId,
        hit_pk: String,
        score: f32,
        seen_calls: Arc<Mutex<Vec<(TableId, PartitionId)>>>,
    }

    impl VectorSearchPort for PartitionHitPort {
        fn vector_query(
            &self,
            req: &VectorQueryReq,
        ) -> model::Result<contracts::table::VectorQueryResp> {
            self.seen_calls
                .lock()
                .push((req.table_id, self.partition_id));
            if req.table_id != self.expected_table_id {
                return Err(model::Error::NotFound);
            }
            Ok(contracts::table::VectorQueryResp {
                hits: vec![VectorSearchHit {
                    key: TableKey {
                        pk: KeyScalar::String(self.hit_pk.clone()),
                        sk: None,
                    },
                    score: self.score,
                    item: None,
                }],
                probed_lists: 1,
            })
        }
        fn compact_vectors(
            &self,
            _: &contracts::table::CompactVectorsReq,
        ) -> model::Result<contracts::table::CompactVectorsResp> {
            unreachable!()
        }
    }

    struct MultiPartRefreshHarness {
        v1: Arc<TableSchema>,
        v2: Arc<TableSchema>,
        seen_calls: Arc<Mutex<Vec<(TableId, PartitionId)>>>,
        refresh_calls: AtomicUsize,
    }

    impl PartitionExecutor for MultiPartRefreshHarness {
        fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(Arc::clone(&self.v1))
        }
        fn resolve_schema_by_id(&self, id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(if id == self.v2.id {
                Arc::clone(&self.v2)
            } else {
                Arc::clone(&self.v1)
            })
        }
        fn directory(
            &self,
            table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            let partitions = if table_id == self.v2.id {
                vec![
                    PartitionRange {
                        id: PartitionId(10),
                        table_id,
                        group_id: contracts::table::ReplicaGroupId([1; 16]),
                        start_key: Vec::new(),
                        end_key: Some(b"m".to_vec()),
                        epoch: 2,
                    },
                    PartitionRange {
                        id: PartitionId(20),
                        table_id,
                        group_id: contracts::table::ReplicaGroupId([2; 16]),
                        start_key: b"m".to_vec(),
                        end_key: None,
                        epoch: 2,
                    },
                ]
            } else {
                vec![PartitionRange {
                    id: PartitionId(1),
                    table_id,
                    group_id: contracts::table::ReplicaGroupId([1; 16]),
                    start_key: Vec::new(),
                    end_key: None,
                    epoch: 1,
                }]
            };
            Ok(Arc::new(PartitionDirectorySnapshot {
                table_id,
                epoch: 2,
                partitions,
            }))
        }
        fn refresh_directory(
            &self,
            table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            self.directory(table_id)
        }
        fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
            unreachable!()
        }
        fn port_for_partition(
            &self,
            _: TableId,
            _: PartitionId,
        ) -> Result<Arc<dyn TablePort>, DynamoError> {
            unreachable!()
        }
        fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
            unreachable!()
        }
        fn try_refresh_schema_on_mismatch(
            &self,
            _: &str,
        ) -> Result<Option<Arc<TableSchema>>, DynamoError> {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Arc::clone(&self.v2)))
        }
    }

    impl VectorGatewayBackend for MultiPartRefreshHarness {
        fn vector_port_for_partition(
            &self,
            _: TableId,
            pid: PartitionId,
        ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            let (hit_pk, score) = match pid {
                PartitionId(10) => ("doc-a".to_owned(), 0.75),
                PartitionId(20) => ("doc-z".to_owned(), 0.95),
                _ => ("stale".to_owned(), 0.01),
            };
            Ok(Arc::new(PartitionHitPort {
                partition_id: pid,
                expected_table_id: self.v2.id,
                hit_pk,
                score,
                seen_calls: Arc::clone(&self.seen_calls),
            }))
        }
        fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            unreachable!()
        }
        fn compact_vectors_cluster(
            &self,
            _: &CompactVectorsReq,
        ) -> Result<CompactVectorsResp, DynamoError> {
            unreachable!()
        }
    }

    let v1 = vector_schema(1, "old_pk");
    let v2 = vector_schema(2, "new_pk");
    let seen_calls = Arc::new(Mutex::new(Vec::new()));
    let harness = MultiPartRefreshHarness {
        v1: Arc::clone(&v1),
        v2: Arc::clone(&v2),
        seen_calls: Arc::clone(&seen_calls),
        refresh_calls: AtomicUsize::new(0),
    };
    let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();
    let body = json!({
        "TableName": "vecs",
        "IndexName": "emb",
        "Vector": [1.0, 0.0],
        "TopK": 5,
        "IncludeItem": false
    });

    let resp = VectorSearchPipeline::<DensePlan>::dispatch_http(
        None, &body, None, &harness, &harness, &admission, true,
    )
    .expect("dispatch_http must converge onto multi-partition v2");

    assert_eq!(harness.refresh_calls.load(Ordering::SeqCst), 1);
    let calls = seen_calls.lock();
    assert!(calls.contains(&(v1.id, PartitionId(1))));
    assert!(calls.contains(&(v2.id, PartitionId(10))));
    assert!(calls.contains(&(v2.id, PartitionId(20))));

    let hits = resp["Hits"].as_array().expect("Hits array");
    assert_eq!(hits.len(), 2, "must merge hits from both v2 partitions");
    // Sorted by ascending distance score: doc-a (0.75) then doc-z (0.95), encoded with v2's `new_pk`!
    assert_eq!(hits[0]["Key"]["new_pk"]["S"], "doc-a");
    assert!(hits[0]["Key"].get("old_pk").is_none());
    assert_eq!(hits[1]["Key"]["new_pk"]["S"], "doc-z");
    assert!(hits[1]["Key"].get("old_pk").is_none());
}
