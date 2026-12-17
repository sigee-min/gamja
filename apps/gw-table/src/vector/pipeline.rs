//! Unified template-method pipeline for Dense, Hybrid, and MultiVector search
//! execution across `gw-table` REST and `X-Amz-Target` endpoints (Audit Wave 5d A65 + A52).

use super::{
    http::VectorGatewayBackend,
    pushdown::{
        PushdownStats, canonical_key_bytes, hydrate_missing_items, scatter_gather_partitions,
    },
};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    branch::{TableBranchPort, ensure_branch_port},
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorMapper},
    mapper::require_table_name,
};
use contracts::table::{
    AttributeValue, Item, PartitionRange, TableBranchContext, TableId, TableKey, TableSchema,
    VectorSearchPort, is_partition_moved_error,
};
use serde_json::Value;
use std::{collections::HashMap, marker::PhantomData};

/// Protocol-level strategy hook plugged into [`VectorSearchPipeline`].
pub(crate) trait QueryPlan {
    type Req: Clone + Send + Sync + 'static;
    type Resp: Send + 'static;

    fn decode(
        body: &Value,
        schema: &TableSchema,
    ) -> Result<(Self::Req, Option<AttributeValue>), DynamoError>;

    fn pk_hint<'a>(
        req: &'a Self::Req,
        decoded_hint: Option<&'a AttributeValue>,
    ) -> Option<&'a AttributeValue> {
        let _ = req;
        decoded_hint
    }

    fn top_k(req: &Self::Req) -> usize;
    fn consistent_read(req: &Self::Req) -> bool;
    fn include_item(req: &Self::Req) -> bool;
    fn strip_attr<'a>(req: &Self::Req, schema: &'a TableSchema) -> Option<&'a str>;
    fn set_include_item(req: &mut Self::Req, include_item: bool);
    #[cfg(test)]
    fn set_table_id(req: &mut Self::Req, table_id: TableId);

    fn execute_branch(
        port: &dyn TableBranchPort,
        req: &Self::Req,
        ctx: &TableBranchContext,
    ) -> Result<Self::Resp, DynamoError>;

    fn execute_partition(port: &dyn VectorSearchPort, req: &Self::Req)
    -> model::Result<Self::Resp>;

    fn scatter_and_merge(
        req: &Self::Req,
        partitions: &[PartitionRange],
        table_id: TableId,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Self::Resp, usize), DynamoError> {
        default_scatter_and_merge::<Self>(req, partitions, table_id, vector_backend)
    }

    fn merge(req: &Self::Req, resps: Vec<Self::Resp>) -> (Self::Resp, usize);
    fn hit_count(resp: &Self::Resp) -> usize;
    fn hydrated_count(resp: &Self::Resp) -> usize;
    fn missing_keys(resp: &Self::Resp) -> Vec<TableKey>;
    fn apply_hydrated(
        resp: &mut Self::Resp,
        hydrated: &mut HashMap<Vec<u8>, Item>,
    ) -> Result<usize, DynamoError>;
    fn encode(
        resp: &Self::Resp,
        schema: &TableSchema,
        pascal_case: bool,
        pushdown: &PushdownStats,
    ) -> Result<Value, DynamoError>;
}

pub(super) fn default_scatter_and_merge<Q: QueryPlan + ?Sized>(
    req: &Q::Req,
    partitions: &[PartitionRange],
    table_id: TableId,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<(Q::Resp, usize), DynamoError> {
    let mut effective = req.clone();
    Q::set_include_item(&mut effective, false);
    let per_partition =
        scatter_gather_partitions(partitions, table_id, vector_backend, move |port| {
            Q::execute_partition(port, &effective)
        })?;
    Ok(Q::merge(req, per_partition))
}

/// Shared Template Method pipeline handling admission, branch routing, pk-hint routing,
/// multi-partition scatter-gather + global fusion, and selective `BatchGet` hydration.
pub(crate) struct VectorSearchPipeline<Q: QueryPlan>(PhantomData<Q>);

impl<Q: QueryPlan> VectorSearchPipeline<Q> {
    pub(crate) fn dispatch_http(
        table_override: Option<&str>,
        body: &Value,
        branch_ctx: Option<&TableBranchContext>,
        executor: &dyn PartitionExecutor,
        vector_backend: &dyn VectorGatewayBackend,
        admission: &TableAdmissionController,
        pascal_case: bool,
    ) -> Result<Value, DynamoError> {
        let table_name = match table_override {
            Some(t) => t,
            None => require_table_name(body)?,
        };
        let (schema, (req, decoded_hint)) =
            crate::mapper::resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
                Q::decode(body, s)
            })?;
        let rcu = read_cost_rcu(Q::consistent_read(&req), 4096 * Q::top_k(&req).max(1));
        admission.admit_read(schema.id, schema.throughput, rcu)?;
        let (resp, pushdown, active_schema) = match branch_ctx {
            Some(ctx) => {
                let r = Q::execute_branch(
                    ensure_branch_port(vector_backend.branch_vector_port())?,
                    &req,
                    ctx,
                )?;
                let stats = single_partition_stats::<Q>(&r);
                (r, stats, schema)
            }
            None => {
                let hint = Q::pk_hint(&req, decoded_hint.as_ref());
                match Self::execute_once(&req, hint, &schema, executor, vector_backend) {
                    Ok((resp, stats)) => (resp, stats, schema),
                    Err(err) if is_stale_schema_dynamo_err(&err) => {
                        if let Some(fresh) = executor.try_refresh_schema_on_mismatch(table_name)?
                            && fresh.as_ref() != schema.as_ref()
                        {
                            let (retry_req, retry_decoded_hint) = Q::decode(body, &fresh)?;
                            let retry_rcu = read_cost_rcu(
                                Q::consistent_read(&retry_req),
                                4096 * Q::top_k(&retry_req).max(1),
                            );
                            admission.admit_read(fresh.id, fresh.throughput, retry_rcu)?;
                            let retry_hint = Q::pk_hint(&retry_req, retry_decoded_hint.as_ref());
                            let (resp, stats) = Self::execute_once(
                                &retry_req,
                                retry_hint,
                                &fresh,
                                executor,
                                vector_backend,
                            )?;
                            (resp, stats, fresh)
                        } else {
                            return Err(err);
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        };
        Q::encode(&resp, &active_schema, pascal_case, &pushdown)
    }

    #[cfg(test)]
    pub(crate) fn execute_with_stats(
        req: &Q::Req,
        pk_hint: Option<&AttributeValue>,
        schema: &TableSchema,
        executor: &dyn PartitionExecutor,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Q::Resp, PushdownStats), DynamoError> {
        match Self::execute_once(req, pk_hint, schema, executor, vector_backend) {
            Ok(out) => Ok(out),
            Err(err) if is_stale_schema_dynamo_err(&err) => {
                let Some(fresh) = executor.try_refresh_schema_on_mismatch(&schema.name)? else {
                    return Err(err);
                };
                if fresh.as_ref() == schema {
                    return Err(err);
                }
                let mut retry_req = req.clone();
                Q::set_table_id(&mut retry_req, fresh.id);
                Self::execute_once(&retry_req, pk_hint, &fresh, executor, vector_backend)
            }
            Err(err) => Err(err),
        }
    }

    fn execute_once(
        req: &Q::Req,
        pk_hint: Option<&AttributeValue>,
        schema: &TableSchema,
        executor: &dyn PartitionExecutor,
        vector_backend: &dyn VectorGatewayBackend,
    ) -> Result<(Q::Resp, PushdownStats), DynamoError> {
        if let Some(pk_attr) = pk_hint {
            let resp = exec_partition_routed::<Q>(pk_attr, req, schema, executor, vector_backend)?;
            let stats = single_partition_stats::<Q>(&resp);
            return Ok((resp, stats));
        }

        let dir = executor.directory(schema.id)?;
        if dir.partitions.len() <= 1 {
            let first_id = dir.partitions.first().map(|p| p.id);
            let resp = exec_first_partition::<Q>(req, schema, first_id, vector_backend)?;
            let stats = single_partition_stats::<Q>(&resp);
            return Ok((resp, stats));
        }

        let (mut merged, local_topk_merged) =
            Q::scatter_and_merge(req, &dir.partitions, schema.id, vector_backend)?;
        let hydrated_items = if Q::include_item(req) {
            let missing_keys = Q::missing_keys(&merged);
            if missing_keys.is_empty() {
                0
            } else {
                let mut hydrated = hydrate_missing_items(
                    schema,
                    &missing_keys,
                    Q::consistent_read(req),
                    Q::strip_attr(req, schema),
                    executor,
                )?;
                Q::apply_hydrated(&mut merged, &mut hydrated)?
            }
        } else {
            0
        };

        let stats = PushdownStats {
            pushdown_partitions: dir.partitions.len(),
            local_topk_merged,
            hydrated_items,
        };
        Ok((merged, stats))
    }
}

fn is_stale_schema_dynamo_err(err: &DynamoError) -> bool {
    use crate::error::DynamoErrorCode;
    match err.code {
        DynamoErrorCode::ResourceNotFoundException => true,
        DynamoErrorCode::ValidationException => {
            let m = err.message.to_ascii_lowercase();
            m.contains("schema") || m.contains("mismatch") || m.contains("index")
        }
        _ => false,
    }
}

fn single_partition_stats<Q: QueryPlan>(resp: &Q::Resp) -> PushdownStats {
    PushdownStats {
        pushdown_partitions: 1,
        local_topk_merged: Q::hit_count(resp),
        hydrated_items: Q::hydrated_count(resp),
    }
}

fn exec_first_partition<Q: QueryPlan>(
    req: &Q::Req,
    schema: &TableSchema,
    first_id: Option<contracts::table::PartitionId>,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Q::Resp, DynamoError> {
    let port = match first_id {
        Some(id) => vector_backend.vector_port_for_partition(schema.id, id)?,
        None => vector_backend.primary_vector_port()?,
    };
    Q::execute_partition(port.as_ref(), req).map_err(DynamoErrorMapper::from_model_error)
}

fn exec_partition_routed<Q: QueryPlan>(
    pk_attr: &AttributeValue,
    req: &Q::Req,
    schema: &TableSchema,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Q::Resp, DynamoError> {
    let scalar = pk_attr
        .as_key_scalar(schema.key_schema.partition_key.kind)
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let pk_bytes = scalar
        .encode_order_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let range = executor.route_key(schema.id, &pk_bytes)?;
    let port = vector_backend.vector_port_for_partition(schema.id, range.id)?;
    match Q::execute_partition(port.as_ref(), req) {
        Ok(resp) => Ok(resp),
        Err(err) if is_partition_moved_error(&err) => {
            let _ = executor.refresh_directory(schema.id)?;
            let fresh = executor.route_key(schema.id, &pk_bytes)?;
            let fresh_port = vector_backend.vector_port_for_partition(schema.id, fresh.id)?;
            Q::execute_partition(fresh_port.as_ref(), req)
                .map_err(DynamoErrorMapper::from_model_error)
        }
        Err(err) => Err(DynamoErrorMapper::from_model_error(err)),
    }
}

/// Apply pre-fetched items onto hit slots in `items` and return how many slots were populated.
pub(super) fn apply_hydrated_hits<T>(
    items: &mut [T],
    key_of: impl Fn(&T) -> &TableKey,
    item_of: impl Fn(&mut T) -> &mut Option<Item>,
    hydrated: &mut HashMap<Vec<u8>, Item>,
) -> Result<usize, DynamoError> {
    let mut populated = 0usize;
    for hit in items {
        let key_bytes = canonical_key_bytes(key_of(hit))?;
        let slot = item_of(hit);
        if slot.is_none()
            && let Some(item) = hydrated.remove(&key_bytes)
        {
            *slot = Some(item);
            populated += 1;
        }
    }
    Ok(populated)
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;
