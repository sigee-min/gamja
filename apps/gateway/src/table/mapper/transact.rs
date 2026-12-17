//! `TransactWriteItems` mapper for DynamoDB JSON 1.0.

use super::{as_obj, opt_str};
use crate::table::{
    admission::{TableAdmissionController, transact_cost_wcu},
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo::{decode_attr_names, decode_attr_values, decode_item, decode_key, estimate_item_bytes},
    error::DynamoError,
};
use contracts::table::{
    ConditionExpr, TableId, TableSchema, TransactWriteAction, TransactWriteReq, UpdateExpr,
};
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};

pub(super) fn handle_transact_write(
    body: &Value,
    executor: &dyn PartitionExecutor,
    coordinator: &TransactCoordinator,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "TransactWriteItems")?;
    let client_request_token = opt_str(obj, "ClientRequestToken");
    let raw_items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation("TransactWriteItems requires TransactItems"))?;

    let mut actions = Vec::with_capacity(raw_items.len());
    let mut per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize, usize)> = BTreeMap::new();

    for entry in raw_items {
        let (schema, bytes, action) = parse_transact_item(entry, executor)?;
        let tid = schema.id;
        if let Some(slot) = per_table_counts.get_mut(&tid) {
            slot.1 += 1;
            slot.2 = slot.2.saturating_add(bytes);
        } else {
            per_table_counts.insert(tid, (schema, 1, bytes));
        }
        actions.push(Arc::new(action));
    }

    admit_transact_tables(admission, per_table_counts)?;
    let req = TransactWriteReq {
        client_request_token,
        items: actions,
    };
    let _ = coordinator.execute_with_executor(executor, &req)?;
    Ok(serde_json::json!({}))
}

fn parse_transact_item(
    entry: &Value,
    executor: &dyn PartitionExecutor,
) -> Result<(Arc<TableSchema>, usize, TransactWriteAction), DynamoError> {
    let e = entry
        .as_object()
        .ok_or_else(|| DynamoError::validation("TransactItem must be an object"))?;
    if e.len() != 1 {
        return Err(DynamoError::validation(
            "TransactItem must contain exactly one operation",
        ));
    }
    let Some((kind, inner)) = e.iter().next() else {
        return Err(DynamoError::validation(
            "TransactItem must contain exactly one operation",
        ));
    };
    let inner_obj = inner
        .as_object()
        .ok_or_else(|| DynamoError::validation("TransactItem operation must be an object"))?;
    let table_name = inner_obj
        .get("TableName")
        .and_then(Value::as_str)
        .ok_or_else(|| DynamoError::validation("TransactItem requires TableName"))?;
    let schema = executor.resolve_schema(table_name)?;

    let names = decode_attr_names(inner_obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(inner_obj.get("ExpressionAttributeValues"))?;
    let cond_expr = inner_obj.get("ConditionExpression").and_then(Value::as_str);

    let (bytes, action) = match kind.as_str() {
        "ConditionCheck" => {
            let key = req_transact_key(inner_obj, &schema, "ConditionCheck requires Key")?;
            let expr = cond_expr.ok_or_else(|| {
                DynamoError::validation("ConditionCheck requires ConditionExpression")
            })?;
            (
                1024,
                TransactWriteAction::ConditionCheck {
                    table_id: schema.id,
                    key,
                    condition: build_condition_expr(expr, names, values),
                },
            )
        }
        "Put" => {
            let item = decode_item(
                inner_obj
                    .get("Item")
                    .ok_or_else(|| DynamoError::validation("Transact Put requires Item"))?,
            )?;
            let b = estimate_item_bytes(&item);
            let condition = cond_expr.map(|expr| build_condition_expr(expr, names, values));
            (
                b,
                TransactWriteAction::Put {
                    table_id: schema.id,
                    item,
                    condition,
                },
            )
        }
        "Update" => {
            let key = req_transact_key(inner_obj, &schema, "Transact Update requires Key")?;
            let update_expr = inner_obj
                .get("UpdateExpression")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    DynamoError::validation("Transact Update requires UpdateExpression")
                })?;
            let (update, condition) = match cond_expr {
                Some(expr) => (
                    UpdateExpr {
                        expression: update_expr.to_owned(),
                        expr_attr_names: names.clone(),
                        expr_attr_values: values.clone(),
                    },
                    Some(build_condition_expr(expr, names, values)),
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
            (
                1024,
                TransactWriteAction::Update {
                    table_id: schema.id,
                    key,
                    update,
                    condition,
                },
            )
        }
        "Delete" => {
            let key = req_transact_key(inner_obj, &schema, "Transact Delete requires Key")?;
            let condition = cond_expr.map(|expr| build_condition_expr(expr, names, values));
            (
                1024,
                TransactWriteAction::Delete {
                    table_id: schema.id,
                    key,
                    condition,
                },
            )
        }
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported TransactItem '{other}'"
            )));
        }
    };
    Ok((schema, bytes, action))
}

fn req_transact_key(
    obj: &serde_json::Map<String, Value>,
    schema: &TableSchema,
    err: &'static str,
) -> Result<contracts::table::TableKey, DynamoError> {
    decode_key(
        obj.get("Key").ok_or_else(|| DynamoError::validation(err))?,
        &schema.key_schema,
    )
}

fn build_condition_expr(
    expr: &str,
    expr_attr_names: BTreeMap<String, String>,
    expr_attr_values: BTreeMap<String, contracts::table::AttributeValue>,
) -> ConditionExpr {
    ConditionExpr {
        expression: expr.to_owned(),
        expr_attr_names,
        expr_attr_values,
    }
}

fn admit_transact_tables(
    admission: &TableAdmissionController,
    per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize, usize)>,
) -> Result<(), DynamoError> {
    for (tid, (schema, count, bytes)) in per_table_counts {
        admission.admit_write(tid, schema.throughput, transact_cost_wcu(count, bytes))?;
    }
    Ok(())
}
