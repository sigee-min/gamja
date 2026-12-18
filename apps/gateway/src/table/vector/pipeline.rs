//! Unified pipeline for Dense, Hybrid, and MultiVector search execution across
//! `X-Amz-Target` endpoints, with global multi-partition normalization and selective hydration.

use super::{
    codec::{
        decode_hybrid_query_req, decode_multivec_query_req, decode_vector_query_req,
        encode_hybrid_resp, encode_multivec_resp, encode_vector_query_resp,
    },
    http::VectorGatewayBackend,
    pushdown::{PushdownStats, hydrate_hits, scatter_gather_partitions, single_partition_stats},
};
use crate::table::{
    admission::{TableAdmissionController, read_cost_rcu},
    branch::{call_branch_op, ensure_branch_port},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::{require_table_name, resolve_schema_and_extract},
};
use contracts::table::{
    AttributeValue, BranchTableOp, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq,
    MultiVectorQueryResp, PartitionId, PartitionRange, TableBranchContext, TableId, TableSchema,
    VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort, is_partition_moved_error,
    merge::{merge_hybrid_responses, merge_multivec_responses},
};
use serde_json::Value;
use transport::PooledTableClient;

/// Typed vector/hybrid/multi-vector search operation driving the shared gateway pipeline
/// directly on domain request/response types without intermediate wrapper enums.
pub(crate) trait SearchOp: BranchTableOp + Clone + Send + Sync + 'static
where
    Self::Resp: Send + 'static,
{
    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self, Option<AttributeValue>), DynamoError>;
    fn pk_hint<'a>(
        &'a self,
        decoded_hint: Option<&'a AttributeValue>,
    ) -> Option<&'a AttributeValue> {
        decoded_hint
    }
    fn top_k(&self) -> usize;
    fn consistent_read(&self) -> bool;
    fn include_item(&self) -> bool;
    fn set_include_item(&mut self, include_item: bool);
    fn strip_attr<'a>(&self, _schema: &'a TableSchema) -> Option<&'a str> {
        None
    }
    fn execute_partition(&self, port: &dyn VectorSearchPort) -> model::Result<Self::Resp>;
    fn scatter_and_merge(
        &self,
        partitions: &[PartitionRange],
        table_id: TableId,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Self::Resp, usize), DynamoError> {
        let mut effective = self.clone();
        effective.set_include_item(false);
        let per_partition =
            scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
                effective.execute_partition(port)
            })?;
        Ok(self.merge_partitions(per_partition))
    }
    fn merge_partitions(&self, per_partition: Vec<Self::Resp>) -> (Self::Resp, usize);
    fn single_partition_stats(resp: &Self::Resp) -> PushdownStats;
    fn hydrate_resp(
        resp: &mut Self::Resp,
        schema: &TableSchema,
        consistent_read: bool,
        strip_attr: Option<&str>,
        executor: &dyn PartitionExecutor,
    ) -> Result<usize, DynamoError>;
    fn encode_resp(
        resp: &Self::Resp,
        schema: &TableSchema,
        pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError>;
}

macro_rules! impl_search_op_common {
    ($port_method:ident, $resp:ty, $field:ident) => {
        fn top_k(&self) -> usize {
            self.top_k
        }
        fn consistent_read(&self) -> bool {
            self.consistent_read
        }
        fn include_item(&self) -> bool {
            self.include_item
        }
        fn set_include_item(&mut self, include_item: bool) {
            self.include_item = include_item;
        }
        fn execute_partition(&self, port: &dyn VectorSearchPort) -> model::Result<$resp> {
            port.$port_method(self)
        }
        fn single_partition_stats(resp: &$resp) -> PushdownStats {
            single_partition_stats(&resp.$field)
        }
        fn hydrate_resp(
            resp: &mut $resp,
            schema: &TableSchema,
            consistent_read: bool,
            strip_attr: Option<&str>,
            executor: &dyn PartitionExecutor,
        ) -> Result<usize, DynamoError> {
            hydrate_hits(
                &mut resp.$field,
                schema,
                consistent_read,
                strip_attr,
                executor,
            )
        }
    };
}

impl SearchOp for VectorQueryReq {
    impl_search_op_common!(vector_query, VectorQueryResp, hits);
    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self, Option<AttributeValue>), DynamoError> {
        Ok((decode_vector_query_req(body, schema)?, None))
    }
    fn pk_hint<'a>(&'a self, _: Option<&'a AttributeValue>) -> Option<&'a AttributeValue> {
        self.partition_key.as_ref()
    }
    fn strip_attr<'a>(&self, schema: &'a TableSchema) -> Option<&'a str> {
        (!self.include_vector).then(|| {
            schema
                .vector_indexes
                .iter()
                .find(|v| v.name == self.index_name)
                .map(|v| v.vector_attr.as_str())
        })?
    }
    fn merge_partitions(&self, per_partition: Vec<VectorQueryResp>) -> (VectorQueryResp, usize) {
        let (hits, probed_lists, merged_count) =
            merge_partition_vector_hits(per_partition, self.top_k);
        (VectorQueryResp { hits, probed_lists }, merged_count)
    }
    fn encode_resp(
        resp: &VectorQueryResp,
        schema: &TableSchema,
        _: &PushdownStats,
    ) -> Result<Value, DynamoError> {
        encode_vector_query_resp(resp, schema)
    }
}

impl SearchOp for HybridQueryReq {
    impl_search_op_common!(hybrid_query, HybridQueryResp, items);
    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self, Option<AttributeValue>), DynamoError> {
        decode_hybrid_query_req(body, schema)
    }
    fn scatter_and_merge(
        &self,
        partitions: &[PartitionRange],
        table_id: TableId,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(HybridQueryResp, usize), DynamoError> {
        if PooledTableClient::needs_global_leg_normalization(self) {
            let (mut dense_req, mut sparse_req) = PooledTableClient::split_hybrid_legs(self);
            dense_req.include_item = false;
            sparse_req.include_item = false;
            let pairs =
                scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
                    Ok((
                        port.hybrid_query(&dense_req)?,
                        port.hybrid_query(&sparse_req)?,
                    ))
                })?;
            let (dense_resps, sparse_resps): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
            let local_topk_merged = dense_resps.iter().map(|r| r.items.len()).sum::<usize>()
                + sparse_resps.iter().map(|r| r.items.len()).sum::<usize>();
            let merged = PooledTableClient::fuse_global_hybrid_legs(
                dense_resps,
                sparse_resps,
                self.fusion,
                self.top_k,
            );
            return Ok((merged, local_topk_merged));
        }
        let mut effective = self.clone();
        effective.set_include_item(false);
        let per_partition =
            scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
                effective.execute_partition(port)
            })?;
        Ok(self.merge_partitions(per_partition))
    }
    fn merge_partitions(&self, per_partition: Vec<HybridQueryResp>) -> (HybridQueryResp, usize) {
        let merged_count = per_partition.iter().map(|r| r.items.len()).sum();
        (
            merge_hybrid_responses(per_partition, self.fusion, self.top_k),
            merged_count,
        )
    }
    fn encode_resp(
        resp: &HybridQueryResp,
        schema: &TableSchema,
        pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError> {
        encode_hybrid_resp(resp, schema, pushdown)
    }
}

impl SearchOp for MultiVectorQueryReq {
    impl_search_op_common!(multi_vector_query, MultiVectorQueryResp, items);
    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self, Option<AttributeValue>), DynamoError> {
        decode_multivec_query_req(body, schema)
    }
    fn merge_partitions(
        &self,
        per_partition: Vec<MultiVectorQueryResp>,
    ) -> (MultiVectorQueryResp, usize) {
        let merged_count = per_partition.iter().map(|r| r.items.len()).sum();
        (
            merge_multivec_responses(per_partition, self.top_k),
            merged_count,
        )
    }
    fn encode_resp(
        resp: &MultiVectorQueryResp,
        schema: &TableSchema,
        pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError> {
        encode_multivec_resp(resp, schema, pushdown)
    }
}

pub(crate) fn dispatch_search<Op: SearchOp>(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError>
where
    Op::Resp: Send + 'static,
{
    let table_name = require_table_name(body)?;
    let (schema, (req, decoded_hint)) =
        resolve_schema_and_extract(executor, table_name, branch_ctx, |s| Op::decode(body, s))?;
    let admit = |req: &Op, s: &TableSchema| {
        let rcu = read_cost_rcu(req.consistent_read(), 4096 * req.top_k().max(1));
        admission.admit_read(s.id, s.throughput, rcu)
    };
    admit(&req, &schema)?;

    let (resp, pushdown, active_schema) = match branch_ctx {
        Some(ctx) => {
            let r = call_branch_op(
                ensure_branch_port(vector_backend.branch_vector_port())?,
                &req,
                ctx,
            )?;
            let stats = Op::single_partition_stats(&r);
            (r, stats, schema)
        }
        None => {
            let hint = req.pk_hint(decoded_hint.as_ref());
            match execute_once(&req, hint, &schema, executor, vector_backend) {
                Ok((resp, stats)) => (resp, stats, schema),
                Err(err) if is_stale_schema_dynamo_err(&err) => {
                    if let Some(fresh) = executor.try_refresh_schema_on_mismatch(table_name)?
                        && fresh.as_ref() != schema.as_ref()
                    {
                        let (retry_req, retry_decoded_hint) = Op::decode(body, &fresh)?;
                        admit(&retry_req, &fresh)?;
                        let retry_hint = retry_req.pk_hint(retry_decoded_hint.as_ref());
                        let (resp, stats) =
                            execute_once(&retry_req, retry_hint, &fresh, executor, vector_backend)?;
                        (resp, stats, fresh)
                    } else {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
    };
    Op::encode_resp(&resp, &active_schema, &pushdown)
}

fn execute_once<Op: SearchOp>(
    req: &Op,
    pk_hint: Option<&AttributeValue>,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(Op::Resp, PushdownStats), DynamoError>
where
    Op::Resp: Send + 'static,
{
    if let Some(pk_attr) = pk_hint {
        let resp = exec_partition_routed(pk_attr, req, schema, executor, vector_backend)?;
        let stats = Op::single_partition_stats(&resp);
        return Ok((resp, stats));
    }

    let dir = executor.directory(schema.id)?;
    if dir.partitions.len() <= 1 {
        let first_id = dir.partitions.first().map(|p| p.id);
        let resp = exec_first_partition(req, schema, first_id, vector_backend)?;
        let stats = Op::single_partition_stats(&resp);
        return Ok((resp, stats));
    }

    let (mut merged, local_topk_merged) =
        req.scatter_and_merge(&dir.partitions, schema.id, vector_backend)?;
    let hydrated_items = if req.include_item() {
        Op::hydrate_resp(
            &mut merged,
            schema,
            req.consistent_read(),
            req.strip_attr(schema),
            executor,
        )?
    } else {
        0
    };

    Ok((
        merged,
        PushdownStats {
            pushdown_partitions: dir.partitions.len(),
            local_topk_merged,
            hydrated_items,
        },
    ))
}

fn is_stale_schema_dynamo_err(err: &DynamoError) -> bool {
    match err.code {
        DynamoErrorCode::ResourceNotFoundException => true,
        DynamoErrorCode::ValidationException => {
            let m = err.message.to_ascii_lowercase();
            m.contains("schema") || m.contains("mismatch") || m.contains("index")
        }
        _ => false,
    }
}

fn exec_first_partition<Op: SearchOp>(
    req: &Op,
    schema: &TableSchema,
    first_id: Option<PartitionId>,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Op::Resp, DynamoError>
where
    Op::Resp: Send + 'static,
{
    let port = match first_id {
        Some(id) => vector_backend.vector_port_for_partition(schema.id, id)?,
        None => vector_backend.primary_vector_port()?,
    };
    req.execute_partition(port.as_ref())
        .map_err(DynamoErrorMapper::from_model_error)
}

fn exec_partition_routed<Op: SearchOp>(
    pk_attr: &AttributeValue,
    req: &Op,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Op::Resp, DynamoError>
where
    Op::Resp: Send + 'static,
{
    let scalar = pk_attr
        .as_key_scalar(schema.key_schema.partition_key.kind)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let pk_bytes = scalar
        .encode_order_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let range = executor.route_key(schema.id, &pk_bytes)?;
    let port = vector_backend.vector_port_for_partition(schema.id, range.id)?;
    match req.execute_partition(port.as_ref()) {
        Ok(resp) => Ok(resp),
        Err(err) if is_partition_moved_error(&err) => {
            let _ = executor.refresh_directory(schema.id)?;
            let fresh = executor.route_key(schema.id, &pk_bytes)?;
            let fresh_port = vector_backend.vector_port_for_partition(schema.id, fresh.id)?;
            req.execute_partition(fresh_port.as_ref())
                .map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

fn merge_partition_vector_hits(
    per_partition: Vec<VectorQueryResp>,
    top_k: usize,
) -> (Vec<VectorSearchHit>, usize, usize) {
    let mut all_hits: Vec<VectorSearchHit> = Vec::new();
    let mut total_probed = 0usize;
    for resp in per_partition {
        total_probed = total_probed.saturating_add(resp.probed_lists);
        all_hits.extend(resp.hits);
    }
    let local_topk_merged = all_hits.len();
    all_hits.sort_by(|a, b| {
        a.score
            .total_cmp(&b.score)
            .then_with(|| {
                a.key
                    .pk
                    .cmp_canonical(&b.key.pk)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| match (&a.key.sk, &b.key.sk) {
                (Some(sa), Some(sb)) => sa.cmp_canonical(sb).unwrap_or(std::cmp::Ordering::Equal),
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
            })
    });
    all_hits.truncate(top_k);
    (all_hits, total_probed, local_topk_merged)
}
