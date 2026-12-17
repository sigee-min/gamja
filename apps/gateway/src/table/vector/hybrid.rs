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
use crate::table::{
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
