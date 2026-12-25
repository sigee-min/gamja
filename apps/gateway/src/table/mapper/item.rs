//! Single-item and Query mappers for DynamoDB JSON 1.0 (`PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Query`).

use super::{
    DispatchContext, as_obj, encode_attributes_resp, exec_for_key, opt_bool, opt_str, opt_uint,
    parse_opt_condition, require_table_name, resolve_schema_and_extract,
};
use crate::table::{
    admission::{read_cost_rcu, write_cost_wcu},
    branch::ensure_branch_port,
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_attr_values, decode_item, decode_key, decode_return_values,
        encode_item, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, Item, KeyCondition, PutItemReq, QueryReq,
    QuerySelection, ReturnValues, TableKey, TablePort, TableSchema, UpdateExpr, UpdateItemReq,
    branch_rpc::BranchTableOp, json_codec::QueryCursor,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Arc};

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

/// Admit each attempt and reuse the encoded key only across an identical key schema.
fn exec_keyed_op<R: BranchTableOp>(
    ctx: &DispatchContext<'_>,
    table_name: &str,
    schema: Arc<TableSchema>,
    mut req: R,
    prepare: impl Fn(&mut R, &TableSchema) -> Result<(), DynamoError>,
    key: impl Fn(&R) -> model::Result<Vec<u8>>,
    live: impl Fn(&dyn TablePort, &R) -> model::Result<R::Response>,
) -> Result<R::Response, DynamoError> {
    let retry_name = ctx.branch_ctx.is_none().then_some(table_name);
    let mut encoded = None;
    let (_, resp) = exec_with_stale_table_retry(ctx.executor, retry_name, schema, |s| {
        prepare(&mut req, s)?;
        let pk = match &encoded {
            Some(bytes) => bytes,
            None => encoded.insert(key(&req).map_err(|e| DynamoError::validation(e.to_string()))?),
        };
        match ctx.branch_ctx {
            Some(branch) => ensure_branch_port(ctx.executor.branch_port())?.execute(&req, branch),
            None => exec_for_key(ctx.executor, s.id, pk, |port| live(port, &req)),
        }
    })?;
    Ok(resp)
}

pub(super) enum Selection {
    Items,
    ExpandLocal,
    Count,
}

impl Selection {
    pub(super) fn decode(
        obj: &Map<String, Value>,
        schema: &TableSchema,
        index: Option<&str>,
        names: &mut BTreeMap<String, String>,
    ) -> Result<(Self, Option<String>), DynamoError> {
        let projection = opt_str(obj, &["ProjectionExpression"])?;
        let attrs = obj.get("AttributesToGet");
        let projected = projection.is_some() || attrs.is_some();
        match opt_str(obj, &["Select"])?.as_deref() {
            Some("COUNT") if !projected => return Ok((Self::Count, None)),
            Some("ALL_ATTRIBUTES") if !projected => {
                if schema.gsis.iter().any(|gsi| {
                    Some(gsi.name.as_str()) == index
                        && gsi.projection != contracts::table::Projection::All
                }) {
                    return Err(DynamoError::validation(
                        "ALL_ATTRIBUTES requires a global index that projects all attributes",
                    ));
                }
                if schema.lsis.iter().any(|lsi| {
                    Some(lsi.name.as_str()) == index
                        && lsi.projection != contracts::table::Projection::All
                }) {
                    return Ok((Self::ExpandLocal, None));
                }
            }
            Some("ALL_PROJECTED_ATTRIBUTES") if !projected && index.is_some() => {}
            Some("SPECIFIC_ATTRIBUTES") if projected => {}
            None => {}
            _ => {
                return Err(DynamoError::validation(
                    "Invalid Select for index or projection",
                ));
            }
        }
        let Some(attrs) = attrs else {
            return Ok((Self::Items, projection));
        };
        if projection.is_some() {
            return Err(DynamoError::validation(
                "Cannot combine AttributesToGet and ProjectionExpression",
            ));
        }
        let invalid = || {
            DynamoError::validation("AttributesToGet requires a nonempty list of attribute names")
        };
        let attrs = attrs
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(invalid)?;
        // Attribute names are literal, including dots and commas.
        let mut aliases = Vec::with_capacity(attrs.len());
        let mut next = 0;
        for attr in attrs {
            let name = attr
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(invalid)?;
            while names.contains_key(&format!("#attr{next}")) {
                next += 1;
            }
            let alias = format!("#attr{next}");
            names.insert(alias.clone(), name.to_owned());
            aliases.push(alias);
            next += 1;
        }
        Ok((Self::Items, Some(aliases.join(","))))
    }

    pub(super) fn encode_page(
        self,
        items: &[Item],
        scanned_count: usize,
        last_evaluated_key: Option<Value>,
    ) -> Result<Value, DynamoError> {
        let mut out = serde_json::json!({
            "Count": items.len(),
            "ScannedCount": scanned_count,
        });
        if !matches!(self, Self::Count) {
            out["Items"] = Value::Array(
                items
                    .iter()
                    .map(|it| encode_item(it).map(Value::Object))
                    .collect::<Result<_, _>>()?,
            );
        }
        if let Some(lek) = last_evaluated_key {
            out["LastEvaluatedKey"] = lek;
        }
        Ok(out)
    }
}

fn put_delete_options(
    obj: &Map<String, Value>,
) -> Result<(Option<ConditionExpr>, ReturnValues), DynamoError> {
    let condition = parse_opt_condition(obj)?;
    match decode_return_values(obj.get("ReturnValues"))? {
        mode @ (ReturnValues::None | ReturnValues::AllOld) => Ok((condition, mode)),
        _ => Err(DynamoError::validation(
            "PutItem and DeleteItem only support NONE or ALL_OLD for ReturnValues",
        )),
    }
}

pub(super) fn handle_put_item(
    ctx: &DispatchContext<'_>,
    body: &Value,
) -> Result<Value, DynamoError> {
    let (executor, branch_ctx, admission) = (ctx.executor, ctx.branch_ctx, ctx.admission);
    let obj = as_obj(body, "PutItem")?;
    let (condition, return_values) = put_delete_options(obj)?;
    let item_val = obj
        .get("Item")
        .ok_or_else(|| DynamoError::validation("PutItem requires Item"))?;
    let item = decode_item(item_val)?;
    let table_name = require_table_name(body)?;
    let (schema, key) = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        TableKey::from_item(&item, &s.key_schema)
            .map_err(|e| DynamoError::validation(e.to_string()))
    })?;
    let wcu = write_cost_wcu(estimate_item_bytes(&item));
    let req = PutItemReq {
        table_id: schema.id,
        item,
        condition,
        return_values,
    };
    let resp = exec_keyed_op(
        ctx,
        table_name,
        schema,
        req,
        |r, s| {
            r.table_id = s.id;
            admission.admit_write(s.id, s.throughput, wcu)
        },
        |_| key.encode_partition_key(),
        |port, req| port.put_item(req),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_get_item(
    ctx: &DispatchContext<'_>,
    body: &Value,
) -> Result<Value, DynamoError> {
    let (executor, branch_ctx, admission) = (ctx.executor, ctx.branch_ctx, ctx.admission);
    let obj = as_obj(body, "GetItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("GetItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let (schema, key) = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let consistent_read = opt_bool(obj, &["ConsistentRead"])?.unwrap_or(false);
    let rcu = read_cost_rcu(consistent_read, 4096);
    let req = GetItemReq {
        table_id: schema.id,
        key,
        consistent_read,
        projection_expr: opt_str(obj, &["ProjectionExpression"])?,
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
    };
    let resp = exec_keyed_op(
        ctx,
        table_name,
        schema,
        req,
        |r, s| {
            r.table_id = s.id;
            admission.admit_read(s.id, s.throughput, rcu)
        },
        |r| r.key.encode_partition_key(),
        |port, req| port.get_item(req),
    )?;
    let mut out = Map::new();
    if let Some(item) = resp.item {
        out.insert("Item".into(), Value::Object(encode_item(&item)?));
    }
    Ok(Value::Object(out))
}

pub(super) fn handle_update_item(
    ctx: &DispatchContext<'_>,
    body: &Value,
) -> Result<Value, DynamoError> {
    let (executor, branch_ctx, admission) = (ctx.executor, ctx.branch_ctx, ctx.admission);
    let obj = as_obj(body, "UpdateItem")?;
    let condition = super::write_condition_expression(obj)?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("UpdateItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let (schema, key) = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let update_expr = obj
        .get("UpdateExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("UpdateItem requires UpdateExpression"))?;
    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let condition = condition.map(|expression| ConditionExpr {
        expression,
        expr_attr_names: names.clone(),
        expr_attr_values: values.clone(),
    });
    let req = UpdateItemReq {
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
        ctx,
        table_name,
        schema,
        req,
        |r, s| {
            r.table_id = s.id;
            admission.admit_write(s.id, s.throughput, write_cost_wcu(1024))
        },
        |r| r.key.encode_partition_key(),
        |port, req| port.update_item(req),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_delete_item(
    ctx: &DispatchContext<'_>,
    body: &Value,
) -> Result<Value, DynamoError> {
    let (executor, branch_ctx, admission) = (ctx.executor, ctx.branch_ctx, ctx.admission);
    let obj = as_obj(body, "DeleteItem")?;
    let (condition, return_values) = put_delete_options(obj)?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("DeleteItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let (schema, key) = resolve_schema_and_extract(executor, table_name, branch_ctx, |s| {
        decode_key(key_val, &s.key_schema)
    })?;
    let req = DeleteItemReq {
        table_id: schema.id,
        key,
        condition,
        return_values,
    };
    let resp = exec_keyed_op(
        ctx,
        table_name,
        schema,
        req,
        |r, s| {
            r.table_id = s.id;
            admission.admit_write(s.id, s.throughput, write_cost_wcu(1024))
        },
        |r| r.key.encode_partition_key(),
        |port, req| port.delete_item(req),
    )?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_query(ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
    let (executor, branch_ctx, admission) = (ctx.executor, ctx.branch_ctx, ctx.admission);
    let obj = as_obj(body, "Query")?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let schema = match branch_ctx {
        Some(ctx) => executor.resolve_branch_schema(table_name, ctx)?,
        None => executor.resolve_schema(table_name)?,
    };
    let index_name = opt_str(obj, &["IndexName"])?;
    let consistent_read = opt_bool(obj, &["ConsistentRead"])?.unwrap_or(false);
    let limit = opt_uint(obj, &["Limit"])?.unwrap_or(100);
    let rcu = read_cost_rcu(consistent_read, 4096);

    let mut names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let key_cond_expr = obj
        .get("KeyConditionExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("Query requires KeyConditionExpression"))?;
    let filter = super::read_filter_expression(obj, "QueryFilter")?.map(|expression| FilterExpr {
        expression,
        expr_attr_names: names.clone(),
        expr_attr_values: values.clone(),
    });
    let key_condition = KeyCondition {
        expression: key_cond_expr.to_owned(),
        expr_attr_names: names.clone(),
        expr_attr_values: values,
    };
    let (selection, projection_expr) =
        Selection::decode(obj, &schema, index_name.as_deref(), &mut names)?;
    let scan_index_forward = opt_bool(obj, &["ScanIndexForward"])?.unwrap_or(true);

    let mut req = QueryReq {
        table_id: schema.id,
        index_name,
        key_condition,
        filter,
        selection: match selection {
            Selection::ExpandLocal => QuerySelection::All,
            Selection::Items | Selection::Count => projection_expr
                .map(QuerySelection::Specific)
                .unwrap_or_default(),
        },
        expr_attr_names: names,
        consistent_read,
        scan_index_forward,
        limit,
        exclusive_start_key: None,
    };

    let (active_schema, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        let last_key_schema = query_cursor_schema(s, req.index_name.as_deref())?;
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
        req.table_id = s.id;
        req.validate()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        admission.admit_read(s.id, s.throughput, rcu)?;
        match branch_ctx {
            Some(ctx) => ensure_branch_port(executor.branch_port())?.execute(&req, ctx),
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
    selection.encode_page(&resp.items, resp.scanned_count, lek)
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
