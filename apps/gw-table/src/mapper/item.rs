//! Single-item and Query mappers for DynamoDB JSON 1.0 (`PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Query`).

use super::{
    as_obj, encode_attributes_resp, exec_for_key, opt_str, parse_opt_condition, require_table_name,
    resolve_schema_and_extract,
};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_attr_values, decode_item, decode_key, decode_return_values,
        encode_item, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    ConditionExpr, DeleteItemReq, FilterExpr, GetItemReq, KeyCondition, KeySchema, PutItemReq,
    QueryReq, TableKey, TableSchema, UpdateExpr, UpdateItemReq, json_codec::QueryCursor,
};
use serde_json::{Map, Value};
use std::{borrow::Cow, sync::Arc};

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

pub(super) fn handle_put_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, true)?;
    let obj = as_obj(body, "PutItem")?;
    let item_val = obj
        .get("Item")
        .ok_or_else(|| DynamoError::validation("PutItem requires Item"))?;
    let item = decode_item(item_val)?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let (schema, initial_key) =
        resolve_schema_and_extract(executor, table_name, branch_ctx.as_ref(), |s| {
            TableKey::from_item(&item, &s.key_schema)
                .map_err(|e| DynamoError::validation(e.to_string()))
        })?;
    let wcu = write_cost_wcu(estimate_item_bytes(&item));
    let condition = parse_opt_condition(obj)?;
    let return_values = decode_return_values(obj.get("ReturnValues"))?;
    let initial_id = schema.id;
    let mut initial_key = Some(initial_key);
    let (_, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        let key = if s.id == initial_id {
            match initial_key.take() {
                Some(k) => k,
                None => TableKey::from_item(&item, &s.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
            }
        } else {
            TableKey::from_item(&item, &s.key_schema)
                .map_err(|e| DynamoError::validation(e.to_string()))?
        };
        admission.admit_write(s.id, s.throughput, wcu)?;
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let req = PutItemReq {
            table_id: s.id,
            item: item.clone(),
            condition: condition.clone(),
            return_values,
        };
        match &branch_ctx {
            Some(ctx) => crate::branch::ensure_branch_port(executor.branch_port())?
                .put_item_branch(&req, ctx),
            None => exec_for_key(executor, s.id, &pk_bytes, |port| port.put_item(&req)),
        }
    })?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_get_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let obj = as_obj(body, "GetItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("GetItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let (schema, initial_key) =
        resolve_schema_and_extract(executor, table_name, branch_ctx.as_ref(), |s| {
            decode_key(key_val, &s.key_schema)
        })?;
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rcu = read_cost_rcu(consistent_read, 4096);
    let projection_expr = opt_str(obj, "ProjectionExpression");
    let expr_attr_names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let initial_id = schema.id;
    let mut initial_key = Some(initial_key);
    let (_, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        let key = if s.id == initial_id {
            match initial_key.take() {
                Some(k) => k,
                None => decode_key(key_val, &s.key_schema)?,
            }
        } else {
            decode_key(key_val, &s.key_schema)?
        };
        admission.admit_read(s.id, s.throughput, rcu)?;
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let req = GetItemReq {
            table_id: s.id,
            key,
            consistent_read,
            projection_expr: projection_expr.clone(),
            expr_attr_names: expr_attr_names.clone(),
        };
        match &branch_ctx {
            Some(ctx) => crate::branch::ensure_branch_port(executor.branch_port())?
                .get_item_branch(&req, ctx),
            None => exec_for_key(executor, s.id, &pk_bytes, |port| port.get_item(&req)),
        }
    })?;
    let mut out = Map::new();
    if let Some(item) = resp.item {
        out.insert("Item".into(), Value::Object(encode_item(&item)?));
    }
    Ok(Value::Object(out))
}

pub(super) fn handle_update_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, true)?;
    let obj = as_obj(body, "UpdateItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("UpdateItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let (schema, initial_key) =
        resolve_schema_and_extract(executor, table_name, branch_ctx.as_ref(), |s| {
            decode_key(key_val, &s.key_schema)
        })?;

    let update_expr = obj
        .get("UpdateExpression")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("UpdateItem requires UpdateExpression"))?;
    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let (update, condition) = match obj.get("ConditionExpression").and_then(Value::as_str) {
        Some(cond_expr) => (
            UpdateExpr {
                expression: update_expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            },
            Some(ConditionExpr {
                expression: cond_expr.to_owned(),
                expr_attr_names: names,
                expr_attr_values: values,
            }),
        ),
        None => (
            UpdateExpr {
                expression: update_expr.to_owned(),
                expr_attr_names: names,
                expr_attr_values: values,
            },
            None,
        ),
    };
    let return_values = decode_return_values(obj.get("ReturnValues"))?;
    let initial_id = schema.id;
    let mut initial_key = Some(initial_key);
    let (_, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        let key = if s.id == initial_id {
            match initial_key.take() {
                Some(k) => k,
                None => decode_key(key_val, &s.key_schema)?,
            }
        } else {
            decode_key(key_val, &s.key_schema)?
        };
        admission.admit_write(s.id, s.throughput, write_cost_wcu(1024))?;
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let req = UpdateItemReq {
            table_id: s.id,
            key,
            update: update.clone(),
            condition: condition.clone(),
            return_values,
        };
        match &branch_ctx {
            Some(ctx) => crate::branch::ensure_branch_port(executor.branch_port())?
                .update_item_branch(&req, ctx),
            None => exec_for_key(executor, s.id, &pk_bytes, |port| port.update_item(&req)),
        }
    })?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_delete_item(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, true)?;
    let obj = as_obj(body, "DeleteItem")?;
    let key_val = obj
        .get("Key")
        .ok_or_else(|| DynamoError::validation("DeleteItem requires Key"))?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let (schema, initial_key) =
        resolve_schema_and_extract(executor, table_name, branch_ctx.as_ref(), |s| {
            decode_key(key_val, &s.key_schema)
        })?;
    let condition = parse_opt_condition(obj)?;
    let return_values = decode_return_values(obj.get("ReturnValues"))?;
    let initial_id = schema.id;
    let mut initial_key = Some(initial_key);
    let (_, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        let key = if s.id == initial_id {
            match initial_key.take() {
                Some(k) => k,
                None => decode_key(key_val, &s.key_schema)?,
            }
        } else {
            decode_key(key_val, &s.key_schema)?
        };
        admission.admit_write(s.id, s.throughput, write_cost_wcu(1024))?;
        let pk_bytes = key
            .encode_partition_key()
            .map_err(|e| DynamoError::validation(e.to_string()))?;
        let req = DeleteItemReq {
            table_id: s.id,
            key,
            condition: condition.clone(),
            return_values,
        };
        match &branch_ctx {
            Some(ctx) => crate::branch::ensure_branch_port(executor.branch_port())?
                .delete_item_branch(&req, ctx),
            None => exec_for_key(executor, s.id, &pk_bytes, |port| port.delete_item(&req)),
        }
    })?;
    encode_attributes_resp(resp.attributes.as_ref())
}

pub(super) fn handle_query(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let branch_ctx = crate::branch::parse_table_branch_context(body, false)?;
    let obj = as_obj(body, "Query")?;
    let table_name = require_table_name(body)?;
    let retry_name = branch_ctx.is_none().then_some(table_name);
    let schema = match &branch_ctx {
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
    let (key_condition, filter) = match obj.get("FilterExpression").and_then(Value::as_str) {
        Some(filter_expr) => (
            KeyCondition {
                expression: key_cond_expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values.clone(),
            },
            Some(FilterExpr {
                expression: filter_expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values,
            }),
        ),
        None => (
            KeyCondition {
                expression: key_cond_expr.to_owned(),
                expr_attr_names: names.clone(),
                expr_attr_values: values,
            },
            None,
        ),
    };
    let projection_expr = opt_str(obj, "ProjectionExpression");
    let scan_index_forward = obj
        .get("ScanIndexForward")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    let (active_schema, resp) = exec_with_stale_table_retry(executor, retry_name, schema, |s| {
        admission.admit_read(s.id, s.throughput, rcu)?;
        let last_key_schema = query_cursor_schema(s, index_name.as_deref(), branch_ctx.is_some())?;
        let exclusive_start_key = match obj.get("ExclusiveStartKey") {
            Some(v) => {
                crate::leading_keys::resolve_query_partition_key(obj, s)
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
        match &branch_ctx {
            Some(ctx) => {
                crate::branch::ensure_branch_port(executor.branch_port())?.query_branch(&req, ctx)
            }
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
    let last_key_schema =
        query_cursor_schema(&active_schema, index_name.as_deref(), branch_ctx.is_some())?;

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
        out["LastEvaluatedKey"] = last_key_schema.encode(lek);
    }
    Ok(out)
}

fn query_cursor_schema<'a>(
    schema: &'a TableSchema,
    index_name: Option<&str>,
    branch: bool,
) -> Result<QueryCursor<'a>, DynamoError> {
    let Some(idx) = index_name else {
        return Ok(QueryCursor::Logical(Cow::Borrowed(&schema.key_schema)));
    };
    if let Some(lsi) = schema.lsis.iter().find(|l| l.name == idx) {
        return Ok(QueryCursor::Logical(Cow::Owned(KeySchema {
            partition_key: schema.key_schema.partition_key.clone(),
            sort_key: Some(lsi.sort_key.clone()),
        })));
    }
    if let Some(gsi) = schema.gsis.iter().find(|g| g.name == idx) {
        return Ok(if branch {
            QueryCursor::Logical(Cow::Borrowed(&gsi.key_schema))
        } else {
            QueryCursor::Gsi(&gsi.key_schema.partition_key)
        });
    }
    Err(DynamoError::not_found(format!("index '{idx}' not found")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        MapCluster, TestTablePort, impl_table_port, make_schema, split_dir, test_adm,
    };
    use contracts::table::{
        AttributeType, AttributeValue, GlobalSecondaryIndex, KeyAttribute, KeyScalar, PartitionId,
        Projection, QueryResp,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    struct Index;
    impl TestTablePort for Index {
        fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
            let ids = if req.scan_index_forward {
                [1, 2, 3]
            } else {
                [3, 2, 1]
            };
            let cursor = |id| TableKey {
                pk: KeyScalar::String("orbit".into()),
                sk: Some(KeyScalar::Binary(vec![id; 1500])),
            };
            let page = match &req.exclusive_start_key {
                None => 0,
                Some(k) => ids.iter().position(|&id| cursor(id) == *k).unwrap() + 1,
            };
            let id = ids[page];
            Ok(QueryResp {
                items: vec![BTreeMap::from([(
                    "pk".into(),
                    AttributeValue::N(id.to_string()),
                )])],
                last_evaluated_key: (page < 2).then(|| cursor(id)),
                scanned_count: 1,
            })
        }
    }
    impl_table_port!(Index);

    #[test]
    fn query_round_trips_physical_gsi_positions_and_keeps_branch_keys_logical() {
        for kind in [
            None,
            Some(AttributeType::String),
            Some(AttributeType::Number),
        ] {
            let mut schema = make_schema(1, "docs", false, 0, 0);
            schema.gsis.push(GlobalSecondaryIndex {
                name: "by-orbit".into(),
                projection: Projection::All,
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "group_id".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: kind.map(|kind| KeyAttribute {
                        name: "rank".into(),
                        kind,
                    }),
                },
            });
            let branch = query_cursor_schema(&schema, Some("by-orbit"), true).unwrap();
            let logical = TableKey {
                pk: KeyScalar::String("orbit".into()),
                sk: kind.map(|k| {
                    if k == AttributeType::String {
                        KeyScalar::String("tie".into())
                    } else {
                        KeyScalar::Number("7".into())
                    }
                }),
            };
            assert_eq!(branch.decode(&branch.encode(&logical)).unwrap(), logical);
            let dir = split_dir(schema.id, 1, &[]);
            let exec = MapCluster::with_ports(
                Some(schema),
                Some(dir),
                BTreeMap::from([(PartitionId(1), Arc::new(Index))]),
            );
            for forward in [true, false] {
                let mut body = json!({"TableName":"docs","IndexName":"by-orbit","Limit":1,
                    "ScanIndexForward":forward,"KeyConditionExpression":"group_id = :v",
                    "ExpressionAttributeValues":{":v":{"S":"orbit"}}});
                let mut seen = Vec::new();
                for page in 0..3 {
                    let resp = handle_query(&body, exec.as_ref(), &test_adm()).unwrap();
                    seen.push(resp["Items"][0]["pk"]["N"].as_str().unwrap().to_owned());
                    if page < 2 {
                        body["ExclusiveStartKey"] = resp["LastEvaluatedKey"].clone();
                    } else {
                        assert!(resp.get("LastEvaluatedKey").is_none());
                    }
                }
                if !forward {
                    seen.reverse();
                }
                assert_eq!(seen, ["1", "2", "3"]);
            }
        }
    }
}
