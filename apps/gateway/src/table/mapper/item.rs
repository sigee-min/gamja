//! Single-item and Query mappers for DynamoDB JSON 1.0 (`PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Query`).

use super::{
    as_obj, encode_attributes_resp, exec_for_key, opt_str, parse_opt_condition, require_table_name,
    resolve_schema_and_extract,
};
use crate::table::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    branch::{call_branch_op, ensure_branch_port},
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_attr_values, decode_item, decode_key, decode_return_values,
        encode_item, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    BranchTableOp, ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, Item, KeyCondition,
    PutItemReq, QueryReq, TableBranchContext, TableId, TableKey, TablePort, TableSchema,
    UpdateExpr, UpdateItemReq, json_codec::QueryCursor,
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

trait KeyedTableOp: BranchTableOp {
    fn set_table_id(&mut self, id: TableId);
    fn run_live(&self, port: &dyn TablePort) -> model::Result<Self::Resp>;
}

macro_rules! impl_keyed_table_op {
    ($($req:ty => $method:ident),+ $(,)?) => {
        $(
            impl KeyedTableOp for $req {
                fn set_table_id(&mut self, id: TableId) { self.table_id = id; }
                fn run_live(&self, port: &dyn TablePort) -> model::Result<Self::Resp> { port.$method(self) }
            }
        )+
    };
}

impl_keyed_table_op!(
    PutItemReq => put_item,
    GetItemReq => get_item,
    UpdateItemReq => update_item,
    DeleteItemReq => delete_item,
);

/// Shared keyed single-item execution envelope: zero-clone request binding, partition-key
/// encoding, admission, branch/live routing, and fail-closed stale-table retry.
fn exec_keyed_op<Req: KeyedTableOp>(
    table_name: &str,
    schema: Arc<TableSchema>,
    pk_bytes: &[u8],
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    req: &mut Req,
    admit: impl Fn(&TableSchema) -> Result<(), DynamoError>,
) -> Result<Req::Resp, DynamoError> {
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let (_, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        admit(s)?;
        req.set_table_id(s.id);
        match branch_ctx {
            Some(ctx) => call_branch_op(ensure_branch_port(executor.branch_port())?, req, ctx),
            None => exec_for_key(executor, s.id, pk_bytes, |port| req.run_live(port)),
        }
    })?;
    Ok(resp)
}

fn encode_pk(key: &TableKey) -> Result<Vec<u8>, DynamoError> {
    key.encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))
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
    let item = decode_item(
        obj.get("Item")
            .ok_or_else(|| DynamoError::validation("PutItem requires Item"))?,
    )?;
    let table_name = require_table_name(body)?;
    let (schema, key) = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        TableKey::from_item(&item, &s.key_schema)
            .map_err(|e| DynamoError::validation(e.to_string()))
    })?;
    let pk_bytes = encode_pk(&key)?;
    let wcu = write_cost_wcu(estimate_item_bytes(&item));
    let mut req = PutItemReq {
        table_id: schema.id,
        item,
        condition: parse_opt_condition(obj)?,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let resp = exec_keyed_op(
        table_name,
        schema,
        &pk_bytes,
        branch_ctx,
        executor,
        &mut req,
        |s| admission.admit_write(s.id, s.throughput, wcu),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

struct ResolvedKeyReq<'a> {
    obj: &'a Map<String, Value>,
    table_name: &'a str,
    schema: Arc<TableSchema>,
    key: TableKey,
    pk_bytes: Vec<u8>,
}

fn resolve_key_req<'a>(
    body: &'a Value,
    op: &str,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
) -> Result<ResolvedKeyReq<'a>, DynamoError> {
    let obj = as_obj(body, op)?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation(format!("{op} requires Key")))?;
    let table_name = require_table_name(body)?;
    let (schema, key) = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let pk_bytes = encode_pk(&key)?;
    Ok(ResolvedKeyReq {
        obj,
        table_name,
        schema,
        key,
        pk_bytes,
    })
}

pub(super) fn handle_get_item(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let ResolvedKeyReq {
        obj,
        table_name,
        schema,
        key,
        pk_bytes,
    } = resolve_key_req(body, "GetItem", branch_ctx, executor)?;
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rcu = read_cost_rcu(consistent_read, 4096);
    let mut req = GetItemReq {
        table_id: schema.id,
        key,
        consistent_read,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
    };
    let resp = exec_keyed_op(
        table_name,
        schema,
        &pk_bytes,
        branch_ctx,
        executor,
        &mut req,
        |s| admission.admit_read(s.id, s.throughput, rcu),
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
    let ResolvedKeyReq {
        obj,
        table_name,
        schema,
        key,
        pk_bytes,
    } = resolve_key_req(body, "UpdateItem", branch_ctx, executor)?;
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
    let mut req = UpdateItemReq {
        table_id: schema.id,
        key,
        update: UpdateExpr {
            expression: update_expr.to_owned(),
            expr_attr_names: names,
            expr_attr_values: values,
        },
        condition,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let resp = exec_keyed_op(
        table_name,
        schema,
        &pk_bytes,
        branch_ctx,
        executor,
        &mut req,
        |s| admission.admit_write(s.id, s.throughput, write_cost_wcu(1024)),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_delete_item(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let ResolvedKeyReq {
        obj,
        table_name,
        schema,
        key,
        pk_bytes,
    } = resolve_key_req(body, "DeleteItem", branch_ctx, executor)?;
    let mut req = DeleteItemReq {
        table_id: schema.id,
        key,
        condition: parse_opt_condition(obj)?,
        return_values: decode_return_values(obj.get("ReturnValues"))?,
    };
    let resp = exec_keyed_op(
        table_name,
        schema,
        &pk_bytes,
        branch_ctx,
        executor,
        &mut req,
        |s| admission.admit_write(s.id, s.throughput, write_cost_wcu(1024)),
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
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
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
    let mut req = QueryReq {
        table_id: schema.id,
        index_name: opt_str(obj, "IndexName"),
        key_condition: KeyCondition {
            expression: key_cond_expr.to_owned(),
            expr_attr_names: names.clone(),
            expr_attr_values: values,
        },
        filter,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        expr_attr_names: names,
        consistent_read,
        scan_index_forward: obj
            .get("ScanIndexForward")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        limit: obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize,
        exclusive_start_key: None,
    };

    let (active_schema, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        admission.admit_read(s.id, s.throughput, rcu)?;
        let last_key_schema = query_cursor_schema(s, req.index_name.as_deref())?;
        req.table_id = s.id;
        req.exclusive_start_key = match obj.get("ExclusiveStartKey") {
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
        match branch_ctx {
            Some(ctx) => call_branch_op(ensure_branch_port(executor.branch_port())?, &req, ctx),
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
    let last_key_schema = query_cursor_schema(&active_schema, req.index_name.as_deref())?;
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
