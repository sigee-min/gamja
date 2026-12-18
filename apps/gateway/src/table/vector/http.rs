//! Vector gateway backend port and compaction HTTP adapter (`GamjaVector_20260101.CompactVectors`).

use super::codec::get_str;
use crate::table::{coordinator_2pc::PartitionExecutor, error::DynamoError};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, PartitionId, TableId, VectorSearchPort,
};
use serde_json::Value;
use std::sync::Arc;

/// Port exposing vector search + optional controller-backed compaction.
pub trait VectorGatewayBackend: Send + Sync {
    fn vector_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError>;
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError>;
    fn compact_vectors_cluster(
        &self,
        req: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError>;
    fn branch_vector_port(&self) -> Option<&dyn crate::table::branch::TableBranchPort> {
        None
    }
}

/// Handle `X-Amz-Target: GamjaVector_20260101.CompactVectors`.
pub fn handle_target_compact_vectors(
    body: &Value,
    executor: &dyn PartitionExecutor,
    vector_backend: &dyn VectorGatewayBackend,
) -> Result<Value, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("CompactVectors body must be a JSON object"))?;
    let table_name = crate::table::mapper::require_table_name(body)?;
    let schema = executor.resolve_schema(table_name)?;
    let index_name = get_str(obj, &["IndexName", "index_name"])
        .ok_or_else(|| DynamoError::validation("CompactVectors requires IndexName"))?;
    let partition_id = match obj.get("PartitionId").or_else(|| obj.get("partition_id")) {
        Some(v) => Some(PartitionId(v.as_u64().ok_or_else(|| {
            DynamoError::validation("PartitionId must be a positive integer")
        })?)),
        None => None,
    };
    let req = CompactVectorsReq {
        table_id: schema.id,
        index_name: index_name.to_owned(),
        partition_id,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let resp = vector_backend.compact_vectors_cluster(&req)?;
    Ok(serde_json::json!({
        "CompactedVectors": resp.compacted_vectors,
        "SegmentBytes": resp.segment_bytes,
    }))
}
