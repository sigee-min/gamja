//! `TransactGetItems` mapper for DynamoDB JSON 1.0 with bounded parallel scatter-gather.

use super::{as_obj, batch::fan_out_map, opt_str};
use crate::table::{
    admission::{TableAdmissionController, transact_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_key, encode_item},
    error::{CancellationCode, DynamoError, DynamoErrorMapper},
};
use contracts::table::{
    GetItemReq, Item, TableConflictReason, TableId, TablePort, TableSchema,
    is_partition_moved_error,
};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Maximum items in a single DynamoDB `TransactGetItems` request.
pub(crate) const MAX_TRANSACT_GET_ITEMS: usize = 100;

struct GetItemTask {
    index: usize,
    table_id: TableId,
    pk_bytes: Vec<u8>,
    req: GetItemReq,
}

pub(super) fn handle_transact_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "TransactGetItems")?;
    let raw_items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation("TransactGetItems requires TransactItems"))?;
    if raw_items.is_empty() {
        return Err(DynamoError::validation(
            "TransactGetItems requires at least 1 item",
        ));
    }
    if raw_items.len() > MAX_TRANSACT_GET_ITEMS {
        return Err(DynamoError::validation(format!(
            "TransactGetItems exceeds maximum of {MAX_TRANSACT_GET_ITEMS} items"
        )));
    }

    let mut schema_cache: BTreeMap<&str, Arc<TableSchema>> = BTreeMap::new();
    let mut per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize)> = BTreeMap::new();
    let mut parsed = Vec::with_capacity(raw_items.len());
    for (index, entry) in raw_items.iter().enumerate() {
        let (schema, item) = parse_single_get_entry(index, entry, executor, &mut schema_cache)?;
        per_table_counts
            .entry(schema.id)
            .and_modify(|(_, count)| *count += 1)
            .or_insert((schema, 1));
        parsed.push(item);
    }

    for (tid, (schema, count)) in per_table_counts {
        admission.admit_read(tid, schema.throughput, transact_cost_rcu(count))?;
    }

    let total_items = parsed.len();
    let items = execute_transact_get(total_items, parsed, executor)?;
    let responses: Vec<Value> = items
        .into_iter()
        .map(|opt| {
            let mut slot = Map::new();
            if let Some(item) = opt {
                slot.insert("Item".into(), Value::Object(encode_item(&item)?));
            }
            Ok(Value::Object(slot))
        })
        .collect::<Result<_, DynamoError>>()?;
    Ok(serde_json::json!({ "Responses": responses }))
}

fn parse_single_get_entry<'a>(
    index: usize,
    entry: &'a Value,
    executor: &dyn PartitionExecutor,
    schema_cache: &mut BTreeMap<&'a str, Arc<TableSchema>>,
) -> Result<(Arc<TableSchema>, GetItemTask), DynamoError> {
    let entry_obj = entry
        .as_object()
        .ok_or_else(|| DynamoError::validation("TransactGetItem must be an object"))?;
    if entry_obj.len() != 1 {
        return Err(DynamoError::validation(
            "TransactGetItem must contain only the Get operation",
        ));
    }
    let get_obj = entry_obj
        .get("Get")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("TransactGetItem requires a Get object"))?;
    let table_name = get_obj
        .get("TableName")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| DynamoError::validation("TransactGet Get requires TableName"))?;

    let schema = match schema_cache.get(table_name) {
        Some(cached) => Arc::clone(cached),
        None => {
            let resolved = executor.resolve_schema(table_name)?;
            schema_cache.insert(table_name, Arc::clone(&resolved));
            resolved
        }
    };

    let key = decode_key(
        get_obj
            .get("Key")
            .ok_or_else(|| DynamoError::validation("TransactGet Get requires Key"))?,
        &schema.key_schema,
    )?;
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    let req = GetItemReq {
        table_id: schema.id,
        key,
        consistent_read: true,
        projection_expr: opt_str(get_obj, &["ProjectionExpression"])?,
        expr_attr_names: decode_attr_names(get_obj.get("ExpressionAttributeNames"))?,
    };
    let table_id = schema.id;
    Ok((
        schema,
        GetItemTask {
            index,
            table_id,
            pk_bytes,
            req,
        },
    ))
}

type RoutedGetTask = (GetItemTask, Arc<dyn TablePort>);

fn route_tasks(
    parsed: Vec<GetItemTask>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<RoutedGetTask>, DynamoError> {
    parsed
        .into_iter()
        .map(|item| {
            let range = executor.route_key(item.table_id, &item.pk_bytes)?;
            let port = executor.port_for_partition(item.table_id, range.id)?;
            Ok((item, port))
        })
        .collect()
}

fn execute_transact_get(
    total_items: usize,
    parsed: Vec<GetItemTask>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<Option<Item>>, DynamoError> {
    let tasks = route_tasks(parsed, executor)?;
    let attempts = fan_out_map(tasks, "transact_get worker panicked", |(item, port)| {
        let outcome = port.get_item(&item.req).map(|r| r.item);
        (item, outcome)
    })?;

    let mut results: Vec<Option<Item>> = vec![None; total_items];
    let mut moved = Vec::new();
    let mut failures = Vec::new();

    for (item, outcome) in attempts {
        match outcome {
            Ok(row) => results[item.index] = row,
            Err(err) if is_partition_moved_error(&err) => moved.push(item),
            Err(err) => failures.push((item.index, err)),
        }
    }

    if !moved.is_empty() {
        let mut refreshed = BTreeSet::new();
        for item in &moved {
            if refreshed.insert(item.table_id) {
                let _ = executor.refresh_directory(item.table_id)?;
            }
        }
        let retry_tasks = route_tasks(moved, executor)?;
        let retried = fan_out_map(
            retry_tasks,
            "transact_get retry worker panicked",
            |(item, port)| (item.index, port.get_item(&item.req).map(|r| r.item)),
        )?;
        for (index, outcome) in retried {
            match outcome {
                Ok(item) => results[index] = item,
                Err(err) => failures.push((index, err)),
            }
        }
    }

    if !failures.is_empty() {
        return Err(classify_transact_get_failures(total_items, failures));
    }
    Ok(results)
}

fn classify_transact_get_failures(
    total_items: usize,
    mut failures: Vec<(usize, model::Error)>,
) -> DynamoError {
    failures.sort_by_key(|(idx, _)| *idx);
    let mut cancel_failures: Vec<(usize, CancellationCode, String)> = Vec::new();
    let mut request_failure: Option<DynamoError> = None;

    for (index, err) in failures {
        match err {
            model::Error::Conflict(msg) => {
                match CancellationCode::for_conflict(TableConflictReason::classify(&msg)) {
                    Some(code) => cancel_failures.push((index, code, msg.into_owned())),
                    None => {
                        request_failure.get_or_insert_with(|| {
                            DynamoErrorMapper::from_model_error(model::Error::Conflict(msg))
                        });
                    }
                }
            }
            other => {
                request_failure.get_or_insert_with(|| DynamoErrorMapper::from_model_error(other));
            }
        }
    }

    if let Some(err) = request_failure {
        return err;
    }
    DynamoError::transaction_canceled_for_reasons(total_items, &cancel_failures)
}
