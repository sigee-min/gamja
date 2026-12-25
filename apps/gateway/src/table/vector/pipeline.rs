//! Unified pipeline for Dense, Hybrid, and MultiVector search execution across
//! `X-Amz-Target` endpoints, with global multi-partition normalization and selective hydration.

use super::{
    codec::{
        decode_hybrid_query_req, decode_multivec_query_req, decode_vector_query_req,
        encode_hybrid_resp, encode_multivec_resp, encode_vector_query_resp,
    },
    embedding,
    http::VectorGatewayBackend,
    pushdown::{
        HitSlot, PushdownStats, hydrate_hits, scatter_gather_partitions, single_partition_stats,
    },
};
use crate::table::{
    admission::read_cost_rcu,
    branch::ensure_branch_port,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::{DispatchContext, TableScope, require_table_name, resolve_schema_and_extract},
};
use contracts::table::{
    AttributeValue, HybridQueryReq, HybridQueryResp, PartitionRange, TableSchema, VectorSearchPort,
    branch_rpc::BranchTableOp,
    is_partition_moved_error,
    merge::{
        fuse_global_hybrid_legs, merge_hybrid_responses, merge_multivec_responses,
        merge_vector_responses, needs_global_leg_normalization, split_hybrid_legs,
    },
};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SearchMode {
    Dense,
    Hybrid,
    MultiVec,
}

type Page<T> = Result<(T, PushdownStats), DynamoError>;

pub(crate) fn dense(ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
    dispatch_search(
        ctx,
        body,
        decode_vector_query_req,
        |r| (r.consistent_read, r.top_k),
        |req, schema| {
            let hint = req.partition_key.as_ref();
            route(
                ctx,
                schema,
                &req,
                hint,
                |p, r| p.vector_query(r),
                |r| &mut r.hits,
                |parts| {
                    let strip = schema
                        .vector_indexes
                        .iter()
                        .find(|v| !req.include_vector && v.name == req.index_name)
                        .map(|v| v.vector_attr.as_str());
                    let mut local = req.clone();
                    local.include_item = false;
                    let replies = scatter_gather_partitions(
                        parts,
                        schema.id,
                        ctx.vector_backend,
                        move |p| p.vector_query(&local),
                    )?;
                    let (merged, count) = merge_vector_responses(replies, req.top_k, true, false);
                    Ok((merged, count, req.include_item, req.consistent_read, strip))
                },
            )
        },
        |r, s, _| encode_vector_query_resp(r, s),
    )
}

pub(crate) fn hybrid(ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
    dispatch_search(
        ctx,
        body,
        decode_hybrid_query_req,
        |(r, _)| (r.consistent_read, r.top_k),
        |(req, hint), schema| {
            route(
                ctx,
                schema,
                &req,
                hint.as_ref(),
                |p, r| p.hybrid_query(r),
                |r| &mut r.items,
                |parts| {
                    let (merged, count) = scatter_hybrid(&req, parts, ctx.vector_backend)?;
                    Ok((merged, count, req.include_item, req.consistent_read, None))
                },
            )
        },
        encode_hybrid_resp,
    )
}

fn scatter_hybrid(
    req: &HybridQueryReq,
    parts: &[PartitionRange],
    backend: &dyn VectorGatewayBackend,
) -> Result<(HybridQueryResp, usize), DynamoError> {
    if needs_global_leg_normalization(req) {
        let (mut dense, mut sparse) = split_hybrid_legs(req);
        dense.include_item = false;
        sparse.include_item = false;
        let pairs = scatter_gather_partitions(parts, req.table_id, backend, move |p| {
            Ok((p.hybrid_query(&dense)?, p.hybrid_query(&sparse)?))
        })?;
        let count = pairs
            .iter()
            .map(|(d, s)| d.items.len() + s.items.len())
            .sum();
        let (dense, sparse) = pairs.into_iter().unzip();
        return Ok((
            fuse_global_hybrid_legs(dense, sparse, req.fusion, req.top_k),
            count,
        ));
    }
    let mut local = req.clone();
    local.include_item = false;
    let replies = scatter_gather_partitions(parts, req.table_id, backend, move |p| {
        p.hybrid_query(&local)
    })?;
    let count = replies.iter().map(|r| r.items.len()).sum();
    Ok((merge_hybrid_responses(replies, req), count))
}

pub(crate) fn multivec(ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
    dispatch_search(
        ctx,
        body,
        decode_multivec_query_req,
        |(r, _)| (r.consistent_read, r.top_k),
        |(req, hint), schema| {
            route(
                ctx,
                schema,
                &req,
                hint.as_ref(),
                |p, r| p.multi_vector_query(r),
                |r| &mut r.items,
                |parts| {
                    let mut local = req.clone();
                    local.include_item = false;
                    let replies = scatter_gather_partitions(
                        parts,
                        schema.id,
                        ctx.vector_backend,
                        move |p| p.multi_vector_query(&local),
                    )?;
                    let count = replies.iter().map(|r| r.items.len()).sum();
                    Ok((
                        merge_multivec_responses(replies, req.top_k),
                        count,
                        req.include_item,
                        req.consistent_read,
                        None,
                    ))
                },
            )
        },
        encode_multivec_resp,
    )
}

fn dispatch_search<R, T>(
    ctx: &DispatchContext<'_>,
    body: &Value,
    decode_req: impl Fn(&Value, &TableSchema, Option<&[f32]>) -> Result<R, DynamoError>,
    read: impl Fn(&R) -> (bool, usize),
    execute: impl Fn(R, &TableSchema) -> Page<T>,
    encode: impl Fn(&T, &TableSchema, &PushdownStats) -> Result<Value, DynamoError>,
) -> Result<Value, DynamoError> {
    use contracts::auto_rag::rpc::{EMBED_QUERY_MS, IndexVersion, QueryInput};
    let (branch_ctx, executor) = (ctx.branch_ctx, ctx.executor);
    let table_name = require_table_name(body)?;
    let TableScope::Search(mode) = ctx.spec.table_scope else {
        return Err(DynamoError::access_denied("query embedding denied"));
    };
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
        decode_req(body, schema, prepared.as_ref().map(|e| e.vector.as_slice()))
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
    let (mut schema, req) = resolve_schema_and_extract(executor, table_name, branch_ctx, decode)?;
    if let Some(e) = &prepared
        && schema.schema_version != e.version.schema_version
    {
        revalidate(&schema)?;
    }
    let admit = |req: &R, s: &TableSchema| {
        let (consistent, top_k) = read(req);
        ctx.admission.admit_read(
            s.id,
            s.throughput,
            read_cost_rcu(consistent, 4096 * top_k.max(1)),
        )
    };
    admit(&req, &schema)?;
    let (resp, pushdown) = match execute(req, &schema) {
        Err(err) if branch_ctx.is_none() && is_stale_schema_dynamo_err(&err) => {
            let Some(fresh) = executor
                .try_refresh_schema_on_mismatch(table_name)?
                .filter(|s| **s != *schema)
            else {
                return Err(err);
            };
            schema = fresh;
            revalidate(&schema)?;
            let req = decode(&schema)?;
            admit(&req, &schema)?;
            execute(req, &schema)?
        }
        result => result?,
    };
    let mut response = encode(&resp, &schema, &pushdown)?;
    revalidate(&schema)?;
    if let (Some(e), Some((_, text))) = (prepared, input) {
        response["Embedding"] = serde_json::json!({"ProviderId":e.version.binding.provider_id,"Generation":e.version.binding.generation,"Cached":e.cached});
        if !e.cached {
            ctx.cache.insert(
                embedding::key(e.scope, schema.schema_version, &text),
                e.vector,
            );
        }
    }
    Ok(response)
}

fn route<'a, R: BranchTableOp, H: HitSlot>(
    ctx: &DispatchContext<'_>,
    schema: &'a TableSchema,
    req: &R,
    hint: Option<&AttributeValue>,
    live: impl Fn(&dyn VectorSearchPort, &R) -> model::Result<R::Response>,
    hits: impl Fn(&mut R::Response) -> &mut [H],
    scatter: impl FnOnce(
        &[PartitionRange],
    ) -> Result<(R::Response, usize, bool, bool, Option<&'a str>), DynamoError>,
) -> Page<R::Response> {
    let backend = ctx.vector_backend;
    let executor = ctx.executor;
    let single = |mut r| {
        let stats = single_partition_stats(hits(&mut r));
        Ok((r, stats))
    };
    if let Some(branch) = ctx.branch_ctx {
        return single(ensure_branch_port(executor.branch_port())?.execute(req, branch)?);
    }
    if let Some(pk) = hint {
        let bytes = pk
            .as_key_scalar(schema.key_schema.partition_key.kind)
            .and_then(|scalar| scalar.encode_order_key())
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let send = || {
            let range = executor.route_key(schema.id, &bytes)?;
            let port = backend.vector_port_for_partition(schema.id, range.id)?;
            Ok::<_, DynamoError>(live(port.as_ref(), req))
        };
        let response = match send()? {
            Err(err) if is_partition_moved_error(&err) => {
                executor.refresh_directory(schema.id)?;
                send()?
            }
            other => other,
        };
        return single(response.map_err(DynamoErrorMapper::from_model_error)?);
    }
    let dir = executor.directory(schema.id)?;
    let parts = &dir.partitions;
    if parts.len() <= 1 {
        let port = match parts.first() {
            Some(p) => backend.vector_port_for_partition(schema.id, p.id)?,
            None => backend.primary_vector_port()?,
        };
        return single(live(port.as_ref(), req).map_err(DynamoErrorMapper::from_model_error)?);
    }
    let (mut merged, local_topk_merged, include_item, consistent_read, strip) = scatter(parts)?;
    let hydrated_items = if include_item {
        hydrate_hits(hits(&mut merged), schema, consistent_read, strip, executor)?
    } else {
        0
    };
    Ok((
        merged,
        PushdownStats {
            pushdown_partitions: parts.len(),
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
