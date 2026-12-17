//! `TransactGetItems` mapper for DynamoDB JSON 1.0 with bounded parallel scatter-gather.

use super::{as_obj, opt_str};
use crate::table::{
    admission::{TableAdmissionController, transact_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_key, encode_item},
    error::{CancellationCode, DynamoError, DynamoErrorCode, DynamoErrorMapper},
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

struct ParsedGetItem {
    index: usize,
    table_id: TableId,
    pk_bytes: Vec<u8>,
    req: GetItemReq,
}

struct ParsedTransactGet {
    items: Vec<ParsedGetItem>,
    per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize)>,
}

struct TransactGetTask {
    index: usize,
    table_id: TableId,
    pk_bytes: Vec<u8>,
    port: Arc<dyn TablePort>,
    req: GetItemReq,
}

enum GetAttempt {
    Ready { index: usize, item: Option<Item> },
    Moved(ParsedGetItem),
    Failed { index: usize, err: model::Error },
}

pub(super) fn handle_transact_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let parsed = parse_transact_get_items(body, executor)?;
    admit_transact_get_tables(admission, parsed.per_table_counts)?;

    let total_items = parsed.items.len();
    let tasks = route_tasks(parsed.items, executor)?;
    let items = execute_transact_get_tasks(total_items, tasks, executor)?;
    encode_transact_get_response(items)
}

fn parse_transact_get_items(
    body: &Value,
    executor: &dyn PartitionExecutor,
) -> Result<ParsedTransactGet, DynamoError> {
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
        let tid = schema.id;
        per_table_counts
            .entry(tid)
            .and_modify(|(_, count)| *count += 1)
            .or_insert((schema, 1));
        parsed.push(item);
    }

    Ok(ParsedTransactGet {
        items: parsed,
        per_table_counts,
    })
}

fn parse_single_get_entry<'a>(
    index: usize,
    entry: &'a Value,
    executor: &dyn PartitionExecutor,
    schema_cache: &mut BTreeMap<&'a str, Arc<TableSchema>>,
) -> Result<(Arc<TableSchema>, ParsedGetItem), DynamoError> {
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
        projection_expr: opt_str(get_obj, "ProjectionExpression"),
        expr_attr_names: decode_attr_names(get_obj.get("ExpressionAttributeNames"))?,
    };

    Ok((
        Arc::clone(&schema),
        ParsedGetItem {
            index,
            table_id: schema.id,
            pk_bytes,
            req,
        },
    ))
}

fn admit_transact_get_tables(
    admission: &TableAdmissionController,
    per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize)>,
) -> Result<(), DynamoError> {
    for (tid, (schema, count)) in per_table_counts {
        admission.admit_read(tid, schema.throughput, transact_cost_rcu(count))?;
    }
    Ok(())
}

fn route_tasks(
    parsed: Vec<ParsedGetItem>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<TransactGetTask>, DynamoError> {
    let mut tasks = Vec::with_capacity(parsed.len());
    for item in parsed {
        let range = executor.route_key(item.table_id, &item.pk_bytes)?;
        let port = executor.port_for_partition(item.table_id, range.id)?;
        tasks.push(TransactGetTask {
            index: item.index,
            table_id: item.table_id,
            pk_bytes: item.pk_bytes,
            port,
            req: item.req,
        });
    }
    Ok(tasks)
}

fn execute_transact_get_tasks(
    total_items: usize,
    tasks: Vec<TransactGetTask>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<Option<Item>>, DynamoError> {
    let attempts = run_fanout(tasks, "transact_get worker panicked", run_get_once)?;
    let mut results: Vec<Option<Item>> = vec![None; total_items];
    let mut moved: Vec<ParsedGetItem> = Vec::new();
    let mut failures: Vec<(usize, model::Error)> = Vec::new();

    for attempt in attempts {
        match attempt {
            GetAttempt::Ready { index, item } => results[index] = item,
            GetAttempt::Moved(item) => moved.push(item),
            GetAttempt::Failed { index, err } => failures.push((index, err)),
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
        let retried = run_fanout(
            retry_tasks,
            "transact_get retry worker panicked",
            run_get_retry,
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

fn run_get_once(task: TransactGetTask) -> GetAttempt {
    match task.port.get_item(&task.req) {
        Ok(resp) => GetAttempt::Ready {
            index: task.index,
            item: resp.item,
        },
        Err(err) if is_partition_moved_error(&err) => GetAttempt::Moved(ParsedGetItem {
            index: task.index,
            table_id: task.table_id,
            pk_bytes: task.pk_bytes,
            req: task.req,
        }),
        Err(err) => GetAttempt::Failed {
            index: task.index,
            err,
        },
    }
}

fn run_get_retry(task: TransactGetTask) -> (usize, model::Result<Option<Item>>) {
    (task.index, task.port.get_item(&task.req).map(|r| r.item))
}

fn run_fanout<T, R, F>(items: Vec<T>, panic_msg: &'static str, f: F) -> Result<Vec<R>, DynamoError>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
{
    model::exec::global_fanout_pool()
        .map(items, f)
        .map_err(|_| DynamoError::new(DynamoErrorCode::InternalServerError, panic_msg))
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

fn encode_transact_get_response(items: Vec<Option<Item>>) -> Result<Value, DynamoError> {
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
