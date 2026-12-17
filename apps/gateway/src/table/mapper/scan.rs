//! `Scan` mapper (single- and multi-partition) for DynamoDB JSON 1.0.

use super::{as_obj, opt_str, require_table_name};
use crate::table::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_attr_values, decode_key, encode_item, encode_key},
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{
    FilterExpr, PartitionId, PartitionRange, ScanReq, ScanResp, TableBranchContext,
};
use serde_json::Value;

pub(super) fn handle_scan(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "Scan")?;
    let table_name = require_table_name(body)?;
    let schema = match branch_ctx {
        Some(ctx) => executor.resolve_branch_schema(table_name, ctx)?,
        None => executor.resolve_schema(table_name)?,
    };
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    admission.admit_read(
        schema.id,
        schema.throughput,
        read_cost_rcu(consistent_read, 4096),
    )?;

    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let filter = obj
        .get("FilterExpression")
        .and_then(Value::as_str)
        .map(|expr| FilterExpr {
            expression: expr.to_owned(),
            expr_attr_names: names.clone(),
            expr_attr_values: values,
        });
    let exclusive_start_key = match obj.get("ExclusiveStartKey") {
        Some(v) => Some(decode_key(v, &schema.key_schema)?),
        None => None,
    };
    let req = ScanReq {
        table_id: schema.id,
        index_name: opt_str(obj, "IndexName"),
        filter,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        expr_attr_names: names,
        consistent_read,
        segment: obj.get("Segment").and_then(Value::as_u64).unwrap_or(0) as u32,
        total_segments: obj
            .get("TotalSegments")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32,
        limit,
        exclusive_start_key,
    };

    let resp = if let Some(ctx) = branch_ctx {
        crate::table::branch::ensure_branch_port(executor.branch_port())?.scan_branch(&req, ctx)?
    } else {
        let dir = executor.directory(schema.id)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.scan_port_for_partition(schema.id, p.id)?,
                None => executor.primary_scan_port()?,
            };
            port.scan(&req)
                .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            scan_multi_partition(req, &dir.partitions, executor)?
        }
    };

    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|it| encode_item(it).map(Value::Object))
        .collect::<Result<_, _>>()?;
    let mut out = serde_json::json!({
        "Items": items,
        "Count": resp.items.len(),
        "ScannedCount": resp.scanned_count,
    });
    if let Some(lek) = &resp.last_evaluated_key {
        out["LastEvaluatedKey"] = Value::Object(encode_key(lek, &schema.key_schema));
    }
    Ok(out)
}

fn find_start_partition(partitions: &[PartitionRange], pk: &[u8]) -> usize {
    let idx = partitions.partition_point(|p| p.start_key.as_slice() <= pk);
    if idx > 0 && partitions[idx - 1].contains(pk) {
        idx - 1
    } else {
        0
    }
}

fn scan_single_partition(
    req: &ScanReq,
    part_id: PartitionId,
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let port = executor.scan_port_for_partition(req.table_id, part_id)?;
    port.scan(req).map_err(DynamoErrorMapper::from_model_error)
}

fn scan_multi_partition(
    mut req: ScanReq,
    partitions: &[PartitionRange],
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let start_idx = match &req.exclusive_start_key {
        Some(k) => {
            let pk = k
                .encode_partition_key()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            find_start_partition(partitions, &pk)
        }
        None => 0,
    };
    let mut items = Vec::new();
    let mut scanned_count = 0;
    let mut last_key = None;

    for part in &partitions[start_idx..] {
        if req.limit == 0 {
            break;
        }
        let sub = scan_single_partition(&req, part.id, executor)?;
        req.exclusive_start_key = None;
        req.limit = req.limit.saturating_sub(sub.scanned_count);
        scanned_count += sub.scanned_count;
        items.extend(sub.items);
        if sub.last_evaluated_key.is_some() {
            last_key = sub.last_evaluated_key;
            break;
        }
    }

    Ok(ScanResp {
        items,
        last_evaluated_key: last_key,
        scanned_count,
    })
}
