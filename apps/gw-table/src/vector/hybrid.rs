//! Hybrid (Dense + Sparse + Payload) and Multi-Vector (`MaxSim`) HTTP adapters
//! powered by [`VectorSearchPipeline`], with A52 global multi-partition normalization.

use super::{
    codec::{
        decode_hybrid_query_req, decode_multivec_query_req, encode_hybrid_resp_with_pushdown,
        encode_multivec_resp_with_pushdown,
    },
    http::VectorGatewayBackend,
    pipeline::{QueryPlan, VectorSearchPipeline, apply_hydrated_hits},
    pushdown::{PushdownStats, scatter_gather_partitions},
};
use crate::{
    admission::TableAdmissionController, branch::TableBranchPort,
    coordinator_2pc::PartitionExecutor, error::DynamoError,
};
use contracts::table::{
    AttributeValue, HybridQueryReq, HybridQueryResp, Item, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionRange, TableBranchContext, TableId, TableKey, TableSchema,
    VectorSearchPort,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use serde_json::Value;
use std::collections::HashMap;
use transport::PooledTableClient;

/// Handle `X-Amz-Target: GamjaVector_20260101.HybridSearch` using a pre-parsed branch binding.
pub(crate) fn handle_target_hybrid_search_with_branch(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    VectorSearchPipeline::<HybridPlan>::dispatch_http(
        None,
        body,
        branch_ctx,
        executor,
        vector_backend,
        admission,
        true,
    )
}

/// Handle `X-Amz-Target: GamjaVector_20260101.HybridSearch`.
#[cfg(test)]
pub fn handle_target_hybrid_search(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    handle_target_hybrid_search_with_branch(
        body,
        branch_ctx.as_ref(),
        executor,
        vector_backend,
        admission,
    )
}

/// Handle `X-Amz-Target: GamjaVector_20260101.MultiVecSearch` using a pre-parsed branch binding.
pub(crate) fn handle_target_multivec_search_with_branch(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    VectorSearchPipeline::<MultiVecPlan>::dispatch_http(
        None,
        body,
        branch_ctx,
        executor,
        vector_backend,
        admission,
        true,
    )
}

pub(crate) struct HybridPlan;

impl QueryPlan for HybridPlan {
    type Req = HybridQueryReq;
    type Resp = HybridQueryResp;

    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self::Req, Option<AttributeValue>), DynamoError> {
        decode_hybrid_query_req(body, schema)
    }

    fn top_k(req: &Self::Req) -> usize {
        req.top_k
    }

    fn consistent_read(req: &Self::Req) -> bool {
        req.consistent_read
    }

    fn include_item(req: &Self::Req) -> bool {
        req.include_item
    }

    fn strip_attr<'a>(_req: &Self::Req, _schema: &'a TableSchema) -> Option<&'a str> {
        None
    }

    fn set_include_item(req: &mut Self::Req, include_item: bool) {
        req.include_item = include_item;
    }

    #[cfg(test)]
    fn set_table_id(req: &mut Self::Req, table_id: TableId) {
        req.table_id = table_id;
    }

    fn execute_branch(
        port: &dyn TableBranchPort,
        req: &Self::Req,
        ctx: &TableBranchContext,
    ) -> Result<Self::Resp, DynamoError> {
        port.hybrid_query_branch(req, ctx)
    }

    fn execute_partition(
        port: &dyn VectorSearchPort,
        req: &Self::Req,
    ) -> model::Result<Self::Resp> {
        port.hybrid_query(req)
    }

    fn scatter_and_merge(
        req: &Self::Req,
        partitions: &[PartitionRange],
        table_id: TableId,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Self::Resp, usize), DynamoError> {
        if !PooledTableClient::needs_global_leg_normalization(req) {
            return super::pipeline::default_scatter_and_merge::<Self>(
                req,
                partitions,
                table_id,
                vector_backend,
            );
        }

        let (mut dense_req, mut sparse_req) = PooledTableClient::split_hybrid_legs(req);
        dense_req.include_item = false;
        sparse_req.include_item = false;
        let pairs = scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
            Ok((
                port.hybrid_query(&dense_req)?,
                port.hybrid_query(&sparse_req)?,
            ))
        })?;
        let mut dense_resps = Vec::with_capacity(pairs.len());
        let mut sparse_resps = Vec::with_capacity(pairs.len());
        for (d, s) in pairs {
            dense_resps.push(d);
            sparse_resps.push(s);
        }
        let local_topk_merged = dense_resps.iter().map(|r| r.items.len()).sum::<usize>()
            + sparse_resps.iter().map(|r| r.items.len()).sum::<usize>();
        let merged = PooledTableClient::fuse_global_hybrid_legs(
            dense_resps,
            sparse_resps,
            req.fusion,
            req.top_k,
        );
        Ok((merged, local_topk_merged))
    }

    fn merge(req: &Self::Req, resps: Vec<Self::Resp>) -> (Self::Resp, usize) {
        let local_topk_merged: usize = resps.iter().map(|r| r.items.len()).sum();
        (
            merge_hybrid_responses(resps, req.fusion, req.top_k),
            local_topk_merged,
        )
    }

    fn hit_count(resp: &Self::Resp) -> usize {
        resp.items.len()
    }

    fn hydrated_count(resp: &Self::Resp) -> usize {
        resp.items.iter().filter(|h| h.item.is_some()).count()
    }

    fn missing_keys(resp: &Self::Resp) -> Vec<TableKey> {
        resp.items
            .iter()
            .filter(|h| h.item.is_none())
            .map(|h| h.key.clone())
            .collect()
    }

    fn apply_hydrated(
        resp: &mut Self::Resp,
        hydrated: &mut HashMap<Vec<u8>, Item>,
    ) -> Result<usize, DynamoError> {
        apply_hydrated_hits(&mut resp.items, |h| &h.key, |h| &mut h.item, hydrated)
    }

    fn encode(
        resp: &Self::Resp,
        schema: &TableSchema,
        pascal_case: bool,
        pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError> {
        encode_hybrid_resp_with_pushdown(resp, schema, pascal_case, Some(pushdown))
    }
}

struct MultiVecPlan;

impl QueryPlan for MultiVecPlan {
    type Req = MultiVectorQueryReq;
    type Resp = MultiVectorQueryResp;

    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self::Req, Option<AttributeValue>), DynamoError> {
        decode_multivec_query_req(body, schema)
    }

    fn top_k(req: &Self::Req) -> usize {
        req.top_k
    }

    fn consistent_read(req: &Self::Req) -> bool {
        req.consistent_read
    }

    fn include_item(req: &Self::Req) -> bool {
        req.include_item
    }

    fn strip_attr<'a>(_req: &Self::Req, _schema: &'a TableSchema) -> Option<&'a str> {
        None
    }

    fn set_include_item(req: &mut Self::Req, include_item: bool) {
        req.include_item = include_item;
    }

    #[cfg(test)]
    fn set_table_id(req: &mut Self::Req, table_id: TableId) {
        req.table_id = table_id;
    }

    fn execute_branch(
        port: &dyn TableBranchPort,
        req: &Self::Req,
        ctx: &TableBranchContext,
    ) -> Result<Self::Resp, DynamoError> {
        port.multi_vector_query_branch(req, ctx)
    }

    fn execute_partition(
        port: &dyn VectorSearchPort,
        req: &Self::Req,
    ) -> model::Result<Self::Resp> {
        port.multi_vector_query(req)
    }

    fn merge(req: &Self::Req, resps: Vec<Self::Resp>) -> (Self::Resp, usize) {
        let local_topk_merged: usize = resps.iter().map(|r| r.items.len()).sum();
        (
            merge_multivec_responses(resps, req.top_k),
            local_topk_merged,
        )
    }

    fn hit_count(resp: &Self::Resp) -> usize {
        resp.items.len()
    }

    fn hydrated_count(resp: &Self::Resp) -> usize {
        resp.items.iter().filter(|h| h.item.is_some()).count()
    }

    fn missing_keys(resp: &Self::Resp) -> Vec<TableKey> {
        resp.items
            .iter()
            .filter(|h| h.item.is_none())
            .map(|h| h.key.clone())
            .collect()
    }

    fn apply_hydrated(
        resp: &mut Self::Resp,
        hydrated: &mut HashMap<Vec<u8>, Item>,
    ) -> Result<usize, DynamoError> {
        apply_hydrated_hits(&mut resp.items, |h| &h.key, |h| &mut h.item, hydrated)
    }

    fn encode(
        resp: &Self::Resp,
        schema: &TableSchema,
        pascal_case: bool,
        pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError> {
        encode_multivec_resp_with_pushdown(resp, schema, pascal_case, Some(pushdown))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{
        AttributeType, CompactVectorsReq, CompactVectorsResp, ExecutionPath, FusionStrategy,
        HybridScoredItem, KeyAttribute, KeyScalar, KeySchema, PartitionDirectorySnapshot,
        PartitionId, ProvisionedThroughput, QueryPlanInfo, ReplicaGroupId, TablePort,
        VectorQueryReq, VectorQueryResp,
    };
    use std::sync::Arc;

    struct SkewedVectorPort {
        rows: Vec<(&'static str, f32, f32)>,
    }

    impl SkewedVectorPort {
        fn hit(pk: &str, score: f32) -> HybridScoredItem {
            HybridScoredItem {
                key: TableKey {
                    pk: KeyScalar::String(pk.into()),
                    sk: None,
                },
                item: None,
                score,
                dense_rank: Some(1),
                sparse_rank: None,
            }
        }
    }

    impl VectorSearchPort for SkewedVectorPort {
        fn vector_query(&self, _req: &VectorQueryReq) -> model::Result<VectorQueryResp> {
            unreachable!()
        }
        fn compact_vectors(&self, _req: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
            unreachable!()
        }
        fn multi_vector_query(
            &self,
            _req: &MultiVectorQueryReq,
        ) -> model::Result<MultiVectorQueryResp> {
            unreachable!()
        }
        fn hybrid_query(&self, req: &HybridQueryReq) -> model::Result<HybridQueryResp> {
            let has_d = req.dense_vector.is_some();
            let has_s = req.sparse_vector.is_some() || req.text_query.is_some();
            let items = match (has_d, has_s) {
                (true, false) => self
                    .rows
                    .iter()
                    .map(|(pk, dist, _)| Self::hit(pk, *dist))
                    .collect(),
                (false, true) => self
                    .rows
                    .iter()
                    .map(|(pk, _, sp)| Self::hit(pk, *sp))
                    .collect(),
                (true, true) => {
                    // Simulate per-partition local min-max rescaling (broken on 1-item partitions).
                    let d_min = self.rows.iter().map(|r| r.1).fold(f32::INFINITY, f32::min);
                    let d_max = self
                        .rows
                        .iter()
                        .map(|r| r.1)
                        .fold(f32::NEG_INFINITY, f32::max);
                    let s_min = self.rows.iter().map(|r| r.2).fold(f32::INFINITY, f32::min);
                    let s_max = self
                        .rows
                        .iter()
                        .map(|r| r.2)
                        .fold(f32::NEG_INFINITY, f32::max);
                    let d_span = d_max - d_min;
                    let s_span = s_max - s_min;
                    self.rows
                        .iter()
                        .map(|(pk, d, s)| {
                            let nd = if d_span <= f32::EPSILON {
                                1.0
                            } else {
                                (d_max - d) / d_span
                            };
                            let ns = if s_span <= f32::EPSILON {
                                1.0
                            } else {
                                (s - s_min) / s_span
                            };
                            Self::hit(pk, 0.5 * nd + 0.5 * ns)
                        })
                        .collect()
                }
                (false, false) => Vec::new(),
            };
            Ok(HybridQueryResp {
                items,
                plan: Some(QueryPlanInfo {
                    execution_path: ExecutionPath::HybridLinear,
                    estimated_candidates: self.rows.len() as u64,
                    selectivity_bps: 10_000,
                }),
            })
        }
    }

    struct SkewedHarness {
        schema: Arc<TableSchema>,
        dir: Arc<PartitionDirectorySnapshot>,
        p1: Arc<dyn VectorSearchPort>,
        p2: Arc<dyn VectorSearchPort>,
    }

    impl PartitionExecutor for SkewedHarness {
        fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(Arc::clone(&self.schema))
        }
        fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(Arc::clone(&self.schema))
        }
        fn directory(&self, _: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Ok(Arc::clone(&self.dir))
        }
        fn refresh_directory(
            &self,
            _: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Ok(Arc::clone(&self.dir))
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
    }

    impl VectorGatewayBackend for SkewedHarness {
        fn vector_port_for_partition(
            &self,
            _: TableId,
            pid: PartitionId,
        ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            Ok(if pid == PartitionId(1) {
                Arc::clone(&self.p1)
            } else {
                Arc::clone(&self.p2)
            })
        }
        fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
            Ok(Arc::clone(&self.p1))
        }
        fn compact_vectors_cluster(
            &self,
            _: &CompactVectorsReq,
        ) -> Result<CompactVectorsResp, DynamoError> {
            unreachable!()
        }
    }

    #[test]
    fn a52_gw_table_skewed_multi_partition_hybrid_preserves_global_ranking() {
        let tid = TableId(52);
        let mid = KeyScalar::String("m".into()).encode_order_key().unwrap();
        let harness = SkewedHarness {
            schema: Arc::new(TableSchema {
                id: tid,
                name: "skewed".into(),
                ownership: contracts::table::TableOwnership::default(),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: Vec::new(),
                gsis: Vec::new(),
                vector_indexes: Vec::new(),
                sparse_indexes: Vec::new(),
                payload_indexes: Vec::new(),
                multi_vector_indexes: Vec::new(),
                ttl: None,
                throughput: ProvisionedThroughput {
                    read_capacity_units: 10,
                    write_capacity_units: 10,
                },
                created_at_ms: 0,
                incarnation: 0,
                stream_specification: None,
                schema_version: 0,
            }),
            dir: Arc::new(PartitionDirectorySnapshot {
                table_id: tid,
                epoch: 1,
                partitions: vec![
                    PartitionRange {
                        id: PartitionId(1),
                        table_id: tid,
                        start_key: vec![],
                        end_key: Some(mid.clone()),
                        group_id: ReplicaGroupId([1; 16]),
                        epoch: 1,
                    },
                    PartitionRange {
                        id: PartitionId(2),
                        table_id: tid,
                        start_key: mid,
                        end_key: None,
                        group_id: ReplicaGroupId([2; 16]),
                        epoch: 1,
                    },
                ],
            }),
            p1: Arc::new(SkewedVectorPort {
                rows: vec![("z_p1_strong", 0.05, 12.0)],
            }),
            p2: Arc::new(SkewedVectorPort {
                rows: vec![("a_p2_mid", 0.25, 7.0), ("b_p2_weak", 0.95, 1.0)],
            }),
        };

        let req = HybridQueryReq {
            table_id: tid,
            dense_index: Some("d".into()),
            dense_vector: Some(vec![1.0, 0.0]),
            sparse_index: Some("s".into()),
            sparse_vector: Some(vec![(1, 1.0)]),
            text_query: None,
            fusion: FusionStrategy::WeightedLinear {
                dense_weight: 0.5,
                sparse_weight: 0.5,
            },
            payload_filter: None,
            top_k: 3,
            nprobe: None,
            ef_search: None,
            consistent_read: false,
            include_item: false,
            explain: true,
        };

        let (resp, _stats) = VectorSearchPipeline::<HybridPlan>::execute_with_stats(
            &req,
            None,
            &harness.schema,
            &harness,
            &harness,
        )
        .unwrap();
        let pks: Vec<&str> = resp
            .items
            .iter()
            .map(|h| match &h.key.pk {
                KeyScalar::String(s) => s.as_str(),
                _ => panic!("expected string pk"),
            })
            .collect();
        assert_eq!(pks, vec!["z_p1_strong", "a_p2_mid", "b_p2_weak"]);
    }
}
