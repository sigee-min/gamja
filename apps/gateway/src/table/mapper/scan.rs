//! `Scan` mapper for DynamoDB JSON 1.0.

use super::{
    DispatchContext, as_obj, item::Selection, opt_bool, opt_str, opt_uint, require_table_name,
};
use crate::table::{
    admission::read_cost_rcu,
    dynamo::{decode_attr_names, decode_attr_values, decode_key, encode_key},
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{FilterExpr, ScanReq};
use serde_json::Value;

pub(super) fn handle_scan(ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
    let (branch_ctx, executor, admission) = (ctx.branch_ctx, ctx.executor, ctx.admission);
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
    let req = ScanReq {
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

    let resp = if let Some(branch) = branch_ctx {
        ctx.backend.execute_branch(&req, branch)?
    } else {
        executor
            .scan_port()?
            .scan(&req)
            .map_err(DynamoErrorMapper::from_model_error)?
    };

    let lek = resp
        .last_evaluated_key
        .as_ref()
        .map(|k| Value::Object(encode_key(k, &schema.key_schema)));
    selection.encode_page(&resp.items, resp.scanned_count, lek)
}
