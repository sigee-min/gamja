//! `Scan` mapper (single- and multi-partition) for DynamoDB JSON 1.0.

use super::{as_obj, item::Selection, opt_bool, opt_str, opt_uint, require_table_name};
use crate::table::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_attr_values, decode_key, encode_key},
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{FilterExpr, ScanReq, ScanResp, TableBranchContext};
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
    let consistent_read = opt_bool(obj, &["ConsistentRead"])?.unwrap_or(false);
    let limit = opt_uint(obj, &["Limit"])?.unwrap_or(100);
    let mut names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let filter = super::read_filter_expression(obj, "ScanFilter")?.map(|expression| FilterExpr {
        expression,
        expr_attr_names: names.clone(),
        expr_attr_values: values,
    });
    let exclusive_start_key = obj
        .get("ExclusiveStartKey")
        .map(|v| decode_key(v, &schema.key_schema))
        .transpose()?;
    let index_name = opt_str(obj, &["IndexName"])?;
    let (selection, projection_expr) =
        Selection::decode(obj, &schema, index_name.as_deref(), &mut names)?;
    let (segment, total_segments) = match (
        opt_uint(obj, &["Segment"])?,
        opt_uint(obj, &["TotalSegments"])?,
    ) {
        (None, None) => (0, 1),
        (Some(segment), Some(total)) => (segment, total),
        _ => {
            return Err(DynamoError::validation(
                "Segment and TotalSegments must be supplied together",
            ));
        }
    };
    let mut req = ScanReq {
        table_id: schema.id,
        index_name,
        filter,
        projection_expr,
        expr_attr_names: names,
        consistent_read,
        segment,
        total_segments,
        limit,
        exclusive_start_key,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    admission.admit_read(
        schema.id,
        schema.throughput,
        read_cost_rcu(consistent_read, 4096),
    )?;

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
            let start_idx = match &req.exclusive_start_key {
                Some(k) => {
                    let pk = k
                        .encode_partition_key()
                        .map_err(|e| DynamoError::validation(e.to_string()))?;
                    let idx = dir
                        .partitions
                        .partition_point(|p| p.start_key.as_slice() <= pk.as_slice());
                    if idx > 0 && dir.partitions[idx - 1].contains(&pk) {
                        idx - 1
                    } else {
                        0
                    }
                }
                None => 0,
            };
            let mut items = Vec::new();
            let mut scanned_count = 0;
            let mut last_evaluated_key = None;
            for part in &dir.partitions[start_idx..] {
                if req.limit == 0 {
                    break;
                }
                let sub = executor
                    .scan_port_for_partition(req.table_id, part.id)?
                    .scan(&req)
                    .map_err(DynamoErrorMapper::from_model_error)?;
                req.exclusive_start_key = None;
                req.limit = req.limit.saturating_sub(sub.scanned_count);
                scanned_count += sub.scanned_count;
                items.extend(sub.items);
                if sub.last_evaluated_key.is_some() {
                    last_evaluated_key = sub.last_evaluated_key;
                    break;
                }
            }
            ScanResp {
                items,
                last_evaluated_key,
                scanned_count,
            }
        }
    };

    let lek = resp
        .last_evaluated_key
        .as_ref()
        .map(|k| Value::Object(encode_key(k, &schema.key_schema)));
    selection.encode_page(&resp.items, resp.scanned_count, lek)
}
