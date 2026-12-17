//! Parallel partition scatter-gather pushdown and selective `BatchGet` hydration
//! for multi-partition vector, hybrid, and multi-vector queries.

use super::http::VectorGatewayBackend;
use crate::table::mapper::batch::ReadRoutes;
use crate::table::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, Item, MAX_BATCH_GET_ITEMS, PartitionRange, TableId, TableKey,
    TableSchema, VectorSearchPort, batch_read,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

/// Telemetry summarizing multi-partition pushdown fan-out and selective winner hydration.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PushdownStats {
    pub pushdown_partitions: usize,
    pub local_topk_merged: usize,
    pub hydrated_items: usize,
}

/// Dispatches a read-only vector/hybrid/multivec query concurrently across `partitions`.
pub(crate) fn scatter_gather_partitions<Resp, F>(
    partitions: &[PartitionRange],
    table_id: TableId,
    vector_backend: &dyn VectorGatewayBackend,
    op: F,
) -> Result<Vec<Resp>, DynamoError>
where
    Resp: Send + 'static,
    F: Fn(&dyn VectorSearchPort) -> model::Result<Resp> + Send + Sync + 'static,
{
    let ports: Vec<Arc<dyn VectorSearchPort>> = partitions
        .iter()
        .map(|part| vector_backend.vector_port_for_partition(table_id, part.id))
        .collect::<Result<_, _>>()?;

    if ports.len() <= 1 {
        return ports
            .into_iter()
            .map(|port| op(port.as_ref()).map_err(DynamoErrorMapper::from_model_error))
            .collect();
    }

    let results = model::exec::global_fanout_pool()
        .map(ports, move |port| {
            op(port.as_ref()).map_err(DynamoErrorMapper::from_model_error)
        })
        .map_err(|_| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "partition scatter-gather worker panicked",
            )
        })?;
    results.into_iter().collect()
}

/// The merge pipeline visits winners in rank order. Keep their original keys
/// even when the projected response no longer contains the stripped attribute.
pub(crate) fn hydrate_missing_items(
    schema: &TableSchema,
    keys: &[TableKey],
    consistent_read: bool,
    strip_attr: Option<&str>,
    executor: &dyn PartitionExecutor,
) -> Result<HashMap<Vec<u8>, Item>, DynamoError> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for key in keys {
        if seen.insert(canonical_key_bytes(key)?) {
            unique.push(key.clone());
        }
    }
    drop(seen);
    let mut hydrated = HashMap::new();
    // One result across all chunks. Each visit also applies the schema's
    // per-frame ceiling, so user-table pages can never exceed 8 MiB.
    let mut remaining = contracts::table::MAX_PLATFORM_WIRE_FRAME_BYTES;
    for chunk in unique.chunks(MAX_BATCH_GET_ITEMS) {
        let mut pending = chunk;
        // At most one page per winner. Every successful page consumes at
        // least one occurrence, even if the row was deleted after ranking.
        while !pending.is_empty() {
            let req = BatchGetReq {
                page_bytes: None,
                tables: vec![BatchGetTableKeys {
                    table_id: schema.id,
                    keys: pending.to_vec(),
                    consistent_read,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                }],
            };
            let mut keys = pending.iter();
            let consumed = batch_read::visit(
                &req,
                schema.max_item_bytes(),
                remaining,
                &ReadRoutes(executor),
                |_, item| {
                    let key = keys.next().ok_or_else(|| {
                        DynamoError::new(
                            DynamoErrorCode::InternalServerError,
                            "unexpected vector hydration occurrence",
                        )
                    })?;
                    if let Some(mut row) = item {
                        if let Some(attr) = strip_attr {
                            row.remove(attr);
                        }
                        let key = canonical_key_bytes(key)?;
                        let bytes = key.len()
                            + contracts::table::codec::BatchGetBudget::item_bytes(&row)
                                .map_err(DynamoErrorMapper::from_model_error)?;
                        remaining = remaining.checked_sub(bytes).ok_or_else(|| {
                            DynamoError::validation("vector hydration exceeds response size limit")
                        })?;
                        hydrated.insert(key, row);
                    }
                    Ok(true)
                },
            )?
            .processed;
            if consumed == 0 {
                return Err(DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "vector hydration made no progress",
                ));
            }
            pending = &pending[consumed..];
        }
    }
    Ok(hydrated)
}

pub(crate) fn canonical_key_bytes(key: &TableKey) -> Result<Vec<u8>, DynamoError> {
    key.encode_composite_key()
        .map_err(|e| DynamoError::validation(e.to_string()))
}
