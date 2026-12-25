//! Unified pipeline for Dense, Hybrid, and MultiVector search execution across
//! `X-Amz-Target` endpoints, with global multi-partition normalization and selective hydration.

use super::{
    codec::{
        decode_hybrid_query_req, decode_multivec_query_req, decode_vector_query_req,
        encode_hybrid_resp, encode_multivec_resp, encode_vector_query_resp,
    },
    embedding,
    http::VectorGatewayBackend,
    pushdown::{PushdownStats, hydrate_hits, scatter_gather_partitions, single_partition_stats},
};
use crate::table::{
    admission::read_cost_rcu,
    branch::{TableBranchPort, ensure_branch_port},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::{DispatchContext, require_table_name, resolve_schema_and_extract},
};
use contracts::table::{
    AttributeValue, HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp,
    PartitionId, PartitionRange, TableBranchContext, TableId, TableSchema, VectorQueryReq,
    VectorQueryResp, VectorSearchPort, is_partition_moved_error,
    merge::{
        fuse_global_hybrid_legs, merge_hybrid_responses, merge_multivec_responses,
        merge_vector_responses, needs_global_leg_normalization, split_hybrid_legs,
    },
};
use serde_json::Value;

#[derive(Clone, Copy)]
pub(crate) enum SearchMode {
    Dense,
    Hybrid,
    MultiVec,
}

#[derive(Clone)]
enum SearchReq {
    Dense(VectorQueryReq),
    Hybrid(HybridQueryReq),
    MultiVec(MultiVectorQueryReq),
}

enum SearchResp {
    Dense(VectorQueryResp),
    Hybrid(HybridQueryResp),
    MultiVec(MultiVectorQueryResp),
}

impl SearchReq {
    fn decode(
        mode: SearchMode,
        body: &Value,
        schema: &TableSchema,
        generated: Option<&[f32]>,
    ) -> Result<(Self, Option<AttributeValue>), DynamoError> {
        match mode {
            SearchMode::Dense => Ok((
                Self::Dense(decode_vector_query_req(body, schema, generated)?),
                None,
            )),
            SearchMode::Hybrid => {
                decode_hybrid_query_req(body, schema, generated).map(|(r, h)| (Self::Hybrid(r), h))
            }
            SearchMode::MultiVec => decode_multivec_query_req(body, schema, generated)
                .map(|(r, h)| (Self::MultiVec(r), h)),
        }
    }

    fn pk_hint<'a>(
        &'a self,
        decoded_hint: Option<&'a AttributeValue>,
    ) -> Option<&'a AttributeValue> {
        match self {
            Self::Dense(r) => r.partition_key.as_ref(),
            Self::Hybrid(_) | Self::MultiVec(_) => decoded_hint,
        }
    }

    fn top_k(&self) -> usize {
        match self {
            Self::Dense(r) => r.top_k,
            Self::Hybrid(r) => r.top_k,
            Self::MultiVec(r) => r.top_k,
        }
    }

    fn consistent_read(&self) -> bool {
        match self {
            Self::Dense(r) => r.consistent_read,
            Self::Hybrid(r) => r.consistent_read,
            Self::MultiVec(r) => r.consistent_read,
        }
    }

    fn include_item(&self) -> bool {
        match self {
            Self::Dense(r) => r.include_item,
            Self::Hybrid(r) => r.include_item,
            Self::MultiVec(r) => r.include_item,
        }
    }

    fn set_include_item(&mut self, include_item: bool) {
        match self {
            Self::Dense(r) => r.include_item = include_item,
            Self::Hybrid(r) => r.include_item = include_item,
            Self::MultiVec(r) => r.include_item = include_item,
        }
    }

    fn strip_attr<'a>(&self, schema: &'a TableSchema) -> Option<&'a str> {
        match self {
            Self::Dense(r) if !r.include_vector => schema
                .vector_indexes
                .iter()
                .find(|v| v.name == r.index_name)
                .map(|v| v.vector_attr.as_str()),
            _ => None,
        }
    }

    fn execute_branch(
        &self,
        port: &dyn TableBranchPort,
        ctx: &TableBranchContext,
    ) -> Result<SearchResp, DynamoError> {
        match self {
            Self::Dense(r) => port.vector_query_branch(r, ctx).map(SearchResp::Dense),
            Self::Hybrid(r) => port.hybrid_query_branch(r, ctx).map(SearchResp::Hybrid),
            Self::MultiVec(r) => port
                .multi_vector_query_branch(r, ctx)
                .map(SearchResp::MultiVec),
        }
    }

    fn execute_partition(&self, port: &dyn VectorSearchPort) -> model::Result<SearchResp> {
        match self {
            Self::Dense(r) => port.vector_query(r).map(SearchResp::Dense),
            Self::Hybrid(r) => port.hybrid_query(r).map(SearchResp::Hybrid),
            Self::MultiVec(r) => port.multi_vector_query(r).map(SearchResp::MultiVec),
        }
    }

    fn scatter_and_merge(
        &self,
        partitions: &[PartitionRange],
        table_id: TableId,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(SearchResp, usize), DynamoError> {
        if let Self::Hybrid(req) = self
            && needs_global_leg_normalization(req)
        {
            let (mut dense_req, mut sparse_req) = split_hybrid_legs(req);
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
            let merged = fuse_global_hybrid_legs(dense_resps, sparse_resps, req.fusion, req.top_k);
            return Ok((SearchResp::Hybrid(merged), local_topk_merged));
        }

        let mut effective = self.clone();
        effective.set_include_item(false);
        let per_partition =
            scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
                effective.execute_partition(port)
            })?;
        Ok(match self {
            Self::Dense(req) => {
                let resps = per_partition
                    .into_iter()
                    .filter_map(|r| match r {
                        SearchResp::Dense(d) => Some(d),
                        _ => None,
                    })
                    .collect();
                let (merged, merged_count) = merge_vector_responses(resps, req.top_k, true, false);
                (SearchResp::Dense(merged), merged_count)
            }
            Self::Hybrid(req) => {
                let resps: Vec<_> = per_partition
                    .into_iter()
                    .filter_map(|r| match r {
                        SearchResp::Hybrid(h) => Some(h),
                        _ => None,
                    })
                    .collect();
                let merged_count = resps.iter().map(|r| r.items.len()).sum();
                (
                    SearchResp::Hybrid(merge_hybrid_responses(resps, req)),
                    merged_count,
                )
            }
            Self::MultiVec(req) => {
                let resps: Vec<_> = per_partition
                    .into_iter()
                    .filter_map(|r| match r {
                        SearchResp::MultiVec(m) => Some(m),
                        _ => None,
                    })
                    .collect();
                let merged_count = resps.iter().map(|r| r.items.len()).sum();
                (
                    SearchResp::MultiVec(merge_multivec_responses(resps, req.top_k)),
                    merged_count,
                )
            }
        })
    }
}

impl SearchResp {
    fn single_partition_stats(&self) -> PushdownStats {
        match self {
            Self::Dense(r) => single_partition_stats(&r.hits),
            Self::Hybrid(r) => single_partition_stats(&r.items),
            Self::MultiVec(r) => single_partition_stats(&r.items),
        }
    }

    fn hydrate(
        &mut self,
        schema: &TableSchema,
        consistent_read: bool,
        strip_attr: Option<&str>,
        executor: &dyn PartitionExecutor,
    ) -> Result<usize, DynamoError> {
        match self {
            Self::Dense(r) => {
                hydrate_hits(&mut r.hits, schema, consistent_read, strip_attr, executor)
            }
            Self::Hybrid(r) => {
                hydrate_hits(&mut r.items, schema, consistent_read, strip_attr, executor)
            }
            Self::MultiVec(r) => {
                hydrate_hits(&mut r.items, schema, consistent_read, strip_attr, executor)
            }
        }
    }

    fn encode(&self, schema: &TableSchema, pushdown: &PushdownStats) -> Result<Value, DynamoError> {
        match self {
            Self::Dense(r) => encode_vector_query_resp(r, schema),
            Self::Hybrid(r) => encode_hybrid_resp(r, schema, pushdown),
            Self::MultiVec(r) => encode_multivec_resp(r, schema, pushdown),
        }
    }
}

pub(crate) fn dispatch_search(
    mode: SearchMode,
    body: &Value,
    ctx: &DispatchContext<'_>,
) -> Result<Value, DynamoError> {
    use contracts::auto_rag::rpc::{EMBED_QUERY_MS, IndexVersion, QueryInput};
    let (branch_ctx, executor, vector_backend, admission) = (
        ctx.branch_ctx,
        ctx.executor,
        ctx.vector_backend,
        ctx.admission,
    );
    let table_name = require_table_name(body)?;
    let input = super::codec::embedding_input(mode, body)?;
    let deadline = model::time::now_ms().saturating_add(EMBED_QUERY_MS);
    let call = |index: &str, input| {
        embedding::call(
            ctx.embedding
                .ok_or_else(|| DynamoError::access_denied("missing signed request"))?,
            index,
            input,
            deadline,
        )
    };
    let prepared = input
        .as_ref()
        .map(|(idx, text)| call(idx, QueryInput::Text(text.clone())))
        .transpose()?;
    let decode = |schema: &TableSchema| {
        SearchReq::decode(
            mode,
            body,
            schema,
            prepared.as_ref().map(|e| e.vector.as_slice()),
        )
    };
    let revalidate = |schema: &TableSchema| {
        if let Some(e) = &prepared {
            let check = call(&e.version.index, QueryInput::Revalidate)?;
            if check.scope != e.scope
                || IndexVersion::resolve(schema, &e.version.index)
                    .ok()
                    .as_ref()
                    != Some(&check.version)
            {
                return Err(DynamoError::validation("stale embedding binding"));
            }
        }
        Ok(())
    };
    let (schema, (req, decoded_hint)) =
        resolve_schema_and_extract(executor, table_name, branch_ctx, decode)?;
    if let Some(e) = &prepared
        && schema.schema_version != e.version.schema_version
    {
        revalidate(&schema)?;
    }
    let admit = |req: &SearchReq, s: &TableSchema| {
        let rcu = read_cost_rcu(req.consistent_read(), 4096 * req.top_k().max(1));
        admission.admit_read(s.id, s.throughput, rcu)
    };
    admit(&req, &schema)?;

    let (resp, pushdown, active_schema) = match branch_ctx {
        Some(ctx) => {
            let r = req.execute_branch(
                ensure_branch_port(vector_backend.branch_vector_port())?,
                ctx,
            )?;
            let stats = r.single_partition_stats();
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
                        revalidate(&fresh)?;
                        let (retry_req, retry_decoded_hint) = decode(&fresh)?;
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
    let mut response = resp.encode(&active_schema, &pushdown)?;
    revalidate(&active_schema)?;
    if let (Some(e), Some((_, text))) = (prepared, input) {
        response["Embedding"] = serde_json::json!({"ProviderId":e.version.binding.provider_id,"Generation":e.version.binding.generation,"Cached":e.cached});
        if !e.cached {
            ctx.cache.insert(
                embedding::key(e.scope, active_schema.schema_version, &text),
                e.vector,
            );
        }
    }
    Ok(response)
}

fn execute_once(
    req: &SearchReq,
    pk_hint: Option<&AttributeValue>,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(SearchResp, PushdownStats), DynamoError> {
    if let Some(pk_attr) = pk_hint {
        let resp = exec_partition_routed(pk_attr, req, schema, executor, vector_backend)?;
        let stats = resp.single_partition_stats();
        return Ok((resp, stats));
    }

    let dir = executor.directory(schema.id)?;
    if dir.partitions.len() <= 1 {
        let first_id = dir.partitions.first().map(|p| p.id);
        let resp = exec_first_partition(req, schema, first_id, vector_backend)?;
        let stats = resp.single_partition_stats();
        return Ok((resp, stats));
    }

    let (mut merged, local_topk_merged) =
        req.scatter_and_merge(&dir.partitions, schema.id, vector_backend)?;
    let hydrated_items = if req.include_item() {
        merged.hydrate(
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

fn exec_first_partition(
    req: &SearchReq,
    schema: &TableSchema,
    first_id: Option<PartitionId>,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<SearchResp, DynamoError> {
    let port = match first_id {
        Some(id) => vector_backend.vector_port_for_partition(schema.id, id)?,
        None => vector_backend.primary_vector_port()?,
    };
    req.execute_partition(port.as_ref())
        .map_err(DynamoErrorMapper::from_model_error)
}

fn exec_partition_routed(
    pk_attr: &AttributeValue,
    req: &SearchReq,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<SearchResp, DynamoError> {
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
