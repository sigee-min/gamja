//! Single-item and Query mappers for DynamoDB JSON 1.0 (`PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Query`).

use super::{
    as_obj, encode_attributes_resp, exec_for_key, opt_str, parse_opt_condition, require_table_name,
    resolve_schema_and_extract,
};
use crate::table::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    branch::{TableBranchPort, ensure_branch_port},
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_attr_values, decode_item, decode_key, decode_return_values,
        encode_item, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, Item, KeyCondition, PutItemReq, QueryReq,
    TableBranchContext, TableId, TableKey, TablePort, TableSchema, UpdateExpr, UpdateItemReq,
    json_codec::QueryCursor,
};
use serde_json::{Map, Value};
use std::sync::Arc;

/// Execute `run` against `initial_schema`, retrying once against a refreshed schema when the
/// retired `TableId` fails with a definitive `ResourceNotFoundException` (e.g. table recreated
/// with an identical key schema under a new `TableId`, where item key extraction succeeded on
/// the stale pin).
///
/// Fails closed if the refreshed schema changes `key_schema` (partition key or sort key),
/// preserving authorization invariants and ensuring the refreshed target is fenced via the
/// request-scoped `PinnedSchemaExecutor`.
fn exec_with_stale_table_retry<T>(
    executor: &dyn PartitionExecutor,
    retry_name: Option<&str>,
    initial_schema: Arc<TableSchema>,
    mut run: impl FnMut(&TableSchema) -> Result<T, DynamoError>,
) -> Result<(Arc<TableSchema>, T), DynamoError> {
    match run(&initial_schema) {
        Ok(val) => Ok((initial_schema, val)),
        Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException => {
            let Some(table_name) = retry_name else {
                return Err(err);
            };
            executor.invalidate_table(initial_schema.id);
            if let Some(fresh) = executor.try_refresh_schema_on_mismatch(table_name)?
                && fresh.id != initial_schema.id
                && fresh.key_schema == initial_schema.key_schema
            {
                let val = run(&fresh)?;
                return Ok((fresh, val));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// Shared keyed single-item execution envelope: partition-key encoding, admission, branch/live
/// routing, and fail-closed stale-table retry (key schema is invariant across retry).
fn exec_keyed_op<T>(
    table_name: &str,
    (schema, key): (Arc<TableSchema>, TableKey),
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admit: impl Fn(&TableSchema) -> Result<(), DynamoError>,
    run_branch: impl Fn(
        &dyn TableBranchPort,
        TableId,
        &TableKey,
        &TableBranchContext,
    ) -> Result<T, DynamoError>,
    run_live: impl Fn(&dyn TablePort, TableId, &TableKey) -> model::Result<T>,
) -> Result<T, DynamoError> {
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let (_, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        admit(s)?;
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        match branch_ctx {
            Some(ctx) => run_branch(ensure_branch_port(executor.branch_port())?, s.id, &key, ctx),
            None => exec_for_key(executor, s.id, &pk_bytes, |port| run_live(port, s.id, &key)),
        }
    })?;
    Ok(resp)
}

pub(super) fn encode_item_page(
    items: &[Item],
    scanned_count: usize,
    last_evaluated_key: Option<Value>,
) -> Result<Value, DynamoError> {
    let encoded: Vec<Value> = items
        .iter()
        .map(|it| encode_item(it).map(Value::Object))
        .collect::<Result<_, _>>()?;
    let mut out = serde_json::json!({
        "Items": encoded,
        "Count": items.len(),
        "ScannedCount": scanned_count,
    });
    if let Some(lek) = last_evaluated_key {
        out["LastEvaluatedKey"] = lek;
    }
    Ok(out)
}

pub(super) fn handle_put_item(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "PutItem")?;
    let item_val = obj
        .get("Item")
        .ok_or_else(|| DynamoError::validation("PutItem requires Item"))?;
    let item = decode_item(item_val)?;
    let table_name = require_table_name(body)?;
    let resolved = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        TableKey::from_item(&item, &s.key_schema)
            .map_err(|e| DynamoError::validation(e.to_string()))
    })?;
    let wcu = write_cost_wcu(estimate_item_bytes(&item));
    let condition = parse_opt_condition(obj)?;
    let return_values = decode_return_values(obj.get("ReturnValues"))?;
    let make_req = |table_id| PutItemReq {
        table_id,
        item: item.clone(),
        condition: condition.clone(),
        return_values,
    };
    let resp = exec_keyed_op(
        table_name,
        resolved,
        branch_ctx,
        executor,
        |s| admission.admit_write(s.id, s.throughput, wcu),
        |port, id, _, ctx| port.put_item_branch(&make_req(id), ctx),
        |port, id, _| port.put_item(&make_req(id)),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_get_item(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "GetItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("GetItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let resolved = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rcu = read_cost_rcu(consistent_read, 4096);
    let projection_expr = opt_str(obj, "ProjectionExpression");
    let expr_attr_names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let make_req = |table_id, k: &TableKey| GetItemReq {
        table_id,
        key: k.clone(),
        consistent_read,
        projection_expr: projection_expr.clone(),
        expr_attr_names: expr_attr_names.clone(),
    };
    let resp = exec_keyed_op(
        table_name,
        resolved,
        branch_ctx,
        executor,
        |s| admission.admit_read(s.id, s.throughput, rcu),
        |port, id, k, ctx| port.get_item_branch(&make_req(id, k), ctx),
        |port, id, k| port.get_item(&make_req(id, k)),
    )?;
    let mut out = Map::new();
    if let Some(item) = resp.item {
        out.insert("Item".into(), Value::Object(encode_item(&item)?));
    }
    Ok(Value::Object(out))
}

pub(super) fn handle_update_item(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "UpdateItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("UpdateItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let resolved = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let update_expr = obj
        .get("UpdateExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("UpdateItem requires UpdateExpression"))?;
    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let condition = obj
        .get("ConditionExpression")
        .and_then(Value::as_str)
        .map(|expr| ConditionExpr {
            expression: expr.to_owned(),
            expr_attr_names: names.clone(),
            expr_attr_values: values.clone(),
        });
    let update = UpdateExpr {
        expression: update_expr.to_owned(),
        expr_attr_names: names,
        expr_attr_values: values,
    };
    let return_values = decode_return_values(obj.get("ReturnValues"))?;
    let make_req = |table_id, k: &TableKey| UpdateItemReq {
        table_id,
        key: k.clone(),
        update: update.clone(),
        condition: condition.clone(),
        return_values,
    };
    let resp = exec_keyed_op(
        table_name,
        resolved,
        branch_ctx,
        executor,
        |s| admission.admit_write(s.id, s.throughput, write_cost_wcu(1024)),
        |port, id, k, ctx| port.update_item_branch(&make_req(id, k), ctx),
        |port, id, k| port.update_item(&make_req(id, k)),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_delete_item(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "DeleteItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("DeleteItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let resolved = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let condition = parse_opt_condition(obj)?;
    let return_values = decode_return_values(obj.get("ReturnValues"))?;
    let make_req = |table_id, k: &TableKey| DeleteItemReq {
        table_id,
        key: k.clone(),
        condition: condition.clone(),
        return_values,
    };
    let resp = exec_keyed_op(
        table_name,
        resolved,
        branch_ctx,
        executor,
        |s| admission.admit_write(s.id, s.throughput, write_cost_wcu(1024)),
        |port, id, k, ctx| port.delete_item_branch(&make_req(id, k), ctx),
        |port, id, k| port.delete_item(&make_req(id, k)),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_query(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "Query")?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let schema = match branch_ctx {
        Some(ctx) => executor.resolve_branch_schema(table_name, ctx)?,
        None => executor.resolve_schema(table_name)?,
    };
    let index_name = opt_str(obj, "IndexName");
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    let rcu = read_cost_rcu(consistent_read, 4096);

    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let key_cond_expr = obj
        .get("KeyConditionExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("Query requires KeyConditionExpression"))?;
    let filter = obj
        .get("FilterExpression")
        .and_then(Value::as_str)
        .map(|expr| FilterExpr {
            expression: expr.to_owned(),
            expr_attr_names: names.clone(),
            expr_attr_values: values.clone(),
        });
    let key_condition = KeyCondition {
        expression: key_cond_expr.to_owned(),
        expr_attr_names: names.clone(),
        expr_attr_values: values,
    };
    let projection_expr = opt_str(obj, "ProjectionExpression");
    let scan_index_forward = obj
        .get("ScanIndexForward")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let (active_schema, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        admission.admit_read(s.id, s.throughput, rcu)?;
        let last_key_schema = query_cursor_schema(s, index_name.as_deref())?;
        let exclusive_start_key = match obj.get("ExclusiveStartKey") {
            Some(v) => {
                crate::table::leading_keys::resolve_query_partition_key(obj, s)
                    .map_err(|e| DynamoError::validation(e.to_string()))?;
                Some(
                    last_key_schema
                        .decode(v)
                        .map_err(DynamoErrorMapper::from_model_error)?,
                )
            }
            None => None,
        };
        let req = QueryReq {
            table_id: s.id,
            index_name: index_name.clone(),
            key_condition: key_condition.clone(),
            filter: filter.clone(),
            projection_expr: projection_expr.clone(),
            expr_attr_names: names.clone(),
            consistent_read,
            scan_index_forward,
            limit,
            exclusive_start_key,
        };
        match branch_ctx {
            Some(ctx) => ensure_branch_port(executor.branch_port())?.query_branch(&req, ctx),
            None => {
                if let Some(pk_bytes) = req.extract_base_partition_key_bytes(s) {
                    exec_for_key(executor, s.id, &pk_bytes, |port| port.query(&req))
                } else if let Some((idx_name, gsi_pk)) = req.extract_gsi_partition_key_bytes(s) {
                    let dir = executor.directory(s.id)?;
                    let range = dir
                        .locate_gsi(idx_name, &gsi_pk)
                        .map_err(DynamoErrorMapper::from_model_error)?;
                    let port = executor.port_for_partition(s.id, range.id)?;
                    port.query(&req)
                        .map_err(DynamoErrorMapper::from_model_error)
                } else {
                    executor
                        .primary_port()?
                        .query(&req)
                        .map_err(DynamoErrorMapper::from_model_error)
                }
            }
        }
    })?;
    let last_key_schema = query_cursor_schema(&active_schema, index_name.as_deref())?;
    let lek = resp
        .last_evaluated_key
        .as_ref()
        .map(|k| last_key_schema.encode(k));
    encode_item_page(&resp.items, resp.scanned_count, lek)
}

fn query_cursor_schema<'a>(
    schema: &'a TableSchema,
    index_name: Option<&str>,
) -> Result<QueryCursor<'a>, DynamoError> {
    let Some(idx) = index_name else {
        return Ok(QueryCursor::Primary(&schema.key_schema));
    };
    if schema.lsis.iter().any(|l| l.name == idx) {
        return Ok(QueryCursor::Secondary(&schema.key_schema.partition_key));
    }
    if let Some(gsi) = schema.gsis.iter().find(|g| g.name == idx) {
        return Ok(QueryCursor::Secondary(&gsi.key_schema.partition_key));
    }
    Err(DynamoError::not_found(format!("index '{idx}' not found")))
}
