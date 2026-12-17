//! `BatchGetItem` and `BatchWriteItem` mappers for DynamoDB JSON 1.0.

use super::{as_obj, opt_str};
use crate::table::{
    admission::{TableAdmissionController, read_cost_rcu, write_cost_wcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{
        decode_attr_names, decode_item, decode_key, encode_item, encode_key, estimate_item_bytes,
    },
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::batch_read;
use contracts::table::{
    BatchGetReq, BatchGetTableKeys, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, PartitionId,
    TableId, TableKey, TablePort, TableSchema,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::Arc};

pub(crate) struct ReadRoutes<'a>(pub(crate) &'a dyn PartitionExecutor);

impl batch_read::BatchRoute for ReadRoutes<'_> {
    type Target = (TableId, Option<PartitionId>);
    type Failure = DynamoError;
    fn error(error: model::Error) -> DynamoError {
        DynamoErrorMapper::from_model_error(error)
    }
    fn target(&self, table: TableId, key: &TableKey) -> Result<Self::Target, DynamoError> {
        let dir = self.0.directory(table)?;
        let pid = if dir.partitions.len() <= 1 {
            dir.partitions.first().map(|p| p.id)
        } else {
            Some(
                self.0
                    .route_key(table, &key.encode_partition_key().map_err(Self::error)?)?
                    .id,
            )
        };
        Ok((table, pid))
    }
    fn port(&self, (table, pid): Self::Target) -> Result<Arc<dyn TablePort>, DynamoError> {
        match pid {
            Some(id) => self.0.port_for_partition(table, id),
            None => self.0.primary_port(),
        }
    }
    fn refresh(&self, table: TableId) -> Result<(), DynamoError> {
        self.0.refresh_directory(table).map(drop)
    }
}

struct BatchWriteTask {
    table_id: TableId,
    port: Arc<dyn TablePort>,
    ops: Vec<BatchWriteOp>,
}

pub(super) fn handle_batch_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    batch_get_with_limit(body, executor, admission, 16 * 1024 * 1024)
}

fn batch_get_with_limit(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
    limit: usize,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "BatchGetItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchGetItem requires RequestItems"))?;

    let mut tables = Vec::with_capacity(req_items.len());

    for (table_name, entry_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let entry = entry_val
            .as_object()
            .ok_or_else(|| DynamoError::validation("BatchGet RequestItems entry must be object"))?;
        let keys_arr = entry
            .get("Keys")
            .and_then(Value::as_array)
            .ok_or_else(|| DynamoError::validation("BatchGet entry requires Keys"))?;
        let consistent_read = entry
            .get("ConsistentRead")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        admission.admit_read(
            schema.id,
            schema.throughput,
            read_cost_rcu(consistent_read, 4096 * keys_arr.len().max(1)),
        )?;
        let keys = keys_arr
            .iter()
            .map(|k| decode_key(k, &schema.key_schema))
            .collect::<Result<Vec<_>, _>>()?;
        let table_id = schema.id;

        tables.push(BatchGetTableKeys {
            table_id,
            keys,
            consistent_read,
            projection_expr: opt_str(entry, "ProjectionExpression"),
            expr_attr_names: decode_attr_names(entry.get("ExpressionAttributeNames"))?,
        });
    }

    let req = BatchGetReq {
        page_bytes: None,
        tables,
    };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    encode_batch_get(req_items, &req, executor, limit)
}

fn json_size(value: &Value) -> Result<usize, DynamoError> {
    struct Size(usize);
    impl std::io::Write for Size {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut size = Size(0);
    serde_json::to_writer(&mut size, value)
        .map_err(|e| DynamoError::new(DynamoErrorCode::InternalServerError, e.to_string()))?;
    Ok(size.0)
}

// Charge the exact compact JSON spelling of each continuation, including
// escaped table names and all read options. Keys disappear from the front.
fn continuation_sizes(entries: &Map<String, Value>) -> Result<Vec<usize>, DynamoError> {
    let mut sizes = Vec::new();
    let mut suffix = 0;
    for (name, entry) in entries.iter().rev() {
        let mut options = entry.clone();
        let keys = options["Keys"].take();
        options["Keys"] = Value::Array(Vec::new());
        let mut extra =
            json_size(&serde_json::json!({(name):options}))? - 2 + usize::from(suffix > 0);
        for key in keys
            .as_array()
            .ok_or_else(|| DynamoError::validation("invalid BatchGet keys"))?
            .iter()
            .rev()
        {
            sizes.push(suffix);
            suffix += extra + json_size(key)?;
            extra = 1; // comma between adjacent keys
        }
    }
    sizes.push(suffix);
    Ok(sizes)
}

fn encode_batch_get(
    entries: &Map<String, Value>,
    req: &BatchGetReq,
    executor: &dyn PartitionExecutor,
    limit: usize,
) -> Result<Value, DynamoError> {
    let names: Vec<_> = entries.keys().collect();
    let responses: Map<_, _> = names
        .iter()
        .map(|name| ((*name).clone(), Value::Array(Vec::new())))
        .collect();
    let mut result = serde_json::json!({"Responses":responses,"UnprocessedKeys":{}});
    let mut used = json_size(&result)?;
    let mut suffix = continuation_sizes(entries)?;
    let size_error = || DynamoError::validation("BatchGet response exceeds JSON size limit");
    if used + suffix.pop().unwrap_or_default() > limit {
        return Err(size_error());
    }
    let mut accepted = false;
    let mut count = batch_read::visit(
        req,
        contracts::table::MAX_ITEM_BYTES,
        limit,
        &ReadRoutes(executor),
        |table, item| {
            let deferred = suffix.pop().ok_or_else(size_error)?;
            let Some(item) = item else { return Ok(true) };
            let row = Value::Object(encode_item(&item)?);
            let rows = result["Responses"][names[table]]
                .as_array_mut()
                .ok_or_else(size_error)?;
            let cost = json_size(&row)? + usize::from(!rows.is_empty());
            if used + cost + deferred > limit {
                if !accepted {
                    return Err(size_error());
                }
                return Ok(false);
            }
            used += cost;
            rows.push(row);
            accepted = true;
            Ok(true)
        },
    )?
    .processed;
    for ((name, entry), table) in entries.iter().zip(&req.tables) {
        let processed = count.min(table.keys.len());
        count -= processed;
        if processed < table.keys.len() {
            let mut retry = entry.clone();
            retry["Keys"]
                .as_array_mut()
                .ok_or_else(size_error)?
                .drain(..processed);
            result["UnprocessedKeys"][name] = retry;
        }
    }
    Ok(result)
}

struct DecodedBatchWrite {
    req: BatchWriteReq,
    schemas: BTreeMap<TableId, Arc<TableSchema>>,
    id_to_name: BTreeMap<TableId, String>,
}

pub(super) fn handle_batch_write(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let decoded = decode_batch_write_request(body, executor, admission)?;
    let breakdown = match body.get("ReturnConsumedCapacity") {
        None => None,
        Some(value) => match value.as_str() {
            Some("NONE") => None,
            Some("TOTAL") => Some(false),
            Some("INDEXES") => Some(true),
            _ => return Err(DynamoError::validation("Invalid ReturnConsumedCapacity")),
        },
    };
    let capacity = breakdown.map(|indexes| {
        let units = decoded
            .req
            .tables
            .iter()
            .map(|entry| (entry.table_id, write_units(entry)))
            .collect::<BTreeMap<_, _>>();
        (indexes, units)
    });
    let unprocessed = execute_batch_write(decoded.req, &decoded.schemas, executor)?;
    let mut response =
        encode_unprocessed_writes(&unprocessed, &decoded.id_to_name, &decoded.schemas)?;
    if let Some((indexes, mut units)) = capacity {
        for entry in &unprocessed {
            if let Some(total) = units.get_mut(&entry.table_id) {
                *total -= write_units(entry);
            }
        }
        let mut consumed = Vec::new();
        for (id, cost) in units {
            if cost > 0.0 {
                let mut value = serde_json::json!({
                    "TableName": decoded.id_to_name[&id],
                    "CapacityUnits": cost,
                });
                if indexes {
                    value["Table"] = serde_json::json!({"CapacityUnits": cost});
                }
                consumed.push(value);
            }
        }
        response["ConsumedCapacity"] = Value::Array(consumed);
    }
    Ok(response)
}

// The port reports unapplied operations only. Estimate base-table WCU per
// operation with the gateway cost model, including the minimum for deletes.
fn write_units(entry: &BatchWriteTableOps) -> f64 {
    entry
        .ops
        .iter()
        .map(|op| {
            write_cost_wcu(match op {
                BatchWriteOp::Put(item) => estimate_item_bytes(item),
                BatchWriteOp::Delete(_) => 0,
            })
        })
        .sum()
}

fn decode_batch_write_request(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<DecodedBatchWrite, DynamoError> {
    let obj = as_obj(body, "BatchWriteItem")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("BatchWriteItem requires RequestItems"))?;

    let mut tables = Vec::with_capacity(req_items.len());
    let mut schemas: BTreeMap<TableId, Arc<TableSchema>> = BTreeMap::new();
    let mut id_to_name: BTreeMap<TableId, String> = BTreeMap::new();

    for (table_name, ops_val) in req_items {
        let schema = executor.resolve_schema(table_name)?;
        let (ops, total_bytes) = decode_batch_write_table_ops(ops_val, &schema)?;
        let table_id = schema.id;
        admission.admit_write(table_id, schema.throughput, write_cost_wcu(total_bytes))?;
        id_to_name.insert(table_id, table_name.clone());
        schemas.insert(table_id, schema);
        tables.push(BatchWriteTableOps { table_id, ops });
    }

    let req = BatchWriteReq { tables };
    req.validate()
        .map_err(|e| DynamoError::validation(e.to_string()))?;
    Ok(DecodedBatchWrite {
        req,
        schemas,
        id_to_name,
    })
}

fn decode_batch_write_table_ops(
    ops_val: &Value,
    schema: &TableSchema,
) -> Result<(Vec<BatchWriteOp>, usize), DynamoError> {
    let ops_arr = ops_val
        .as_array()
        .ok_or_else(|| DynamoError::validation("BatchWrite entry must be an array"))?;
    let mut ops = Vec::with_capacity(ops_arr.len());
    let mut total_bytes = 0usize;

    for raw_op in ops_arr {
        let op_obj = raw_op
            .as_object()
            .ok_or_else(|| DynamoError::validation("BatchWrite op must be an object"))?;
        if let Some(put) = op_obj.get("PutRequest").and_then(Value::as_object) {
            let item_val = put
                .get("Item")
                .ok_or_else(|| DynamoError::validation("PutRequest requires Item"))?;
            let item = decode_item(item_val)?;
            let _ = TableKey::from_item(&item, &schema.key_schema)
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            total_bytes = total_bytes.saturating_add(estimate_item_bytes(&item));
            ops.push(BatchWriteOp::Put(item));
        } else if let Some(del) = op_obj.get("DeleteRequest").and_then(Value::as_object) {
            let key_val = del
                .get("Key")
                .ok_or_else(|| DynamoError::validation("DeleteRequest requires Key"))?;
            let key = decode_key(key_val, &schema.key_schema)?;
            total_bytes = total_bytes.saturating_add(1024);
            ops.push(BatchWriteOp::Delete(key));
        } else {
            return Err(DynamoError::validation(
                "BatchWrite op must contain PutRequest or DeleteRequest",
            ));
        }
    }
    Ok((ops, total_bytes))
}

fn execute_batch_write(
    req: BatchWriteReq,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<BatchWriteTableOps>, DynamoError> {
    if req.tables.len() == 1 {
        let tid = req.tables[0].table_id;
        let dir = executor.directory(tid)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.port_for_partition(tid, p.id)?,
                None => executor.primary_port()?,
            };
            let resp = port
                .batch_write(&req)
                .map_err(DynamoErrorMapper::from_model_error)?;
            return Ok(resp.unprocessed);
        }
    }

    let tasks = build_batch_write_tasks(req.tables, schemas, executor)?;
    let outcomes = fan_out_pool(tasks, "batch_write worker panicked", |task| {
        let sub_req = BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: task.table_id,
                ops: task.ops,
            }],
        };
        let result = task.port.batch_write(&sub_req);
        Ok((sub_req, result))
    })?;

    // Only these two errors prove zero commits on a single partition.
    // Defer them until we know whether any sibling made progress.
    let mut committed = false;
    let mut validation = None;
    let mut capacity = None;
    let mut unprocessed = Vec::new();
    for (sent, result) in outcomes {
        match result {
            Ok(resp) => {
                let remaining = resp.unprocessed.iter().map(|t| t.ops.len()).sum::<usize>();
                committed |= remaining < sent.tables[0].ops.len();
                unprocessed.extend(resp.unprocessed);
                continue;
            }
            Err(err @ model::Error::InvalidArgument(_)) => validation = Some(err),
            Err(err @ model::Error::ResourceExhausted(_)) => capacity = Some(err),
            Err(err) => return Err(DynamoErrorMapper::from_model_error(err)),
        }
        unprocessed.extend(sent.tables);
    }
    if !committed && let Some(err) = validation.or(capacity) {
        return Err(DynamoErrorMapper::from_model_error(err));
    }
    Ok(unprocessed)
}

fn build_batch_write_tasks(
    tables: Vec<BatchWriteTableOps>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<BatchWriteTask>, DynamoError> {
    let mut grouped: BTreeMap<(TableId, PartitionId), Vec<BatchWriteOp>> = BTreeMap::new();
    for table_ops in tables {
        let schema = &schemas[&table_ops.table_id];
        for op in table_ops.ops {
            let pk_bytes = match &op {
                BatchWriteOp::Put(item) => TableKey::from_item(item, &schema.key_schema)
                    .map_err(|e| DynamoError::validation(e.to_string()))?
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
                BatchWriteOp::Delete(key) => key
                    .encode_partition_key()
                    .map_err(|e| DynamoError::validation(e.to_string()))?,
            };
            let range = executor.route_key(table_ops.table_id, &pk_bytes)?;
            grouped
                .entry((table_ops.table_id, range.id))
                .or_default()
                .push(op);
        }
    }

    let mut tasks = Vec::with_capacity(grouped.len());
    for ((tid, pid), ops) in grouped {
        let port = executor.port_for_partition(tid, pid)?;
        tasks.push(BatchWriteTask {
            table_id: tid,
            port,
            ops,
        });
    }
    Ok(tasks)
}

fn fan_out_pool<T, R, F>(
    items: Vec<T>,
    panic_msg: &'static str,
    f: F,
) -> Result<Vec<R>, DynamoError>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> Result<R, DynamoError> + Send + Sync + 'static,
{
    let results = model::exec::global_fanout_pool()
        .map(items, f)
        .map_err(|_| DynamoError::new(DynamoErrorCode::InternalServerError, panic_msg))?;
    results.into_iter().collect()
}

fn encode_unprocessed_writes(
    unprocessed: &[BatchWriteTableOps],
    id_to_name: &BTreeMap<TableId, String>,
    schemas: &BTreeMap<TableId, Arc<TableSchema>>,
) -> Result<Value, DynamoError> {
    let mut map = Map::new();
    for entry in unprocessed {
        if entry.ops.is_empty() {
            continue;
        }
        let (Some(name), Some(schema)) = (
            id_to_name.get(&entry.table_id),
            schemas.get(&entry.table_id),
        ) else {
            continue;
        };
        let encoded_ops = entry
            .ops
            .iter()
            .map(|op| {
                Ok(match op {
                    BatchWriteOp::Put(item) => serde_json::json!({
                        "PutRequest": { "Item": Value::Object(encode_item(item)?) }
                    }),
                    BatchWriteOp::Delete(key) => serde_json::json!({
                        "DeleteRequest": { "Key": Value::Object(encode_key(key, &schema.key_schema)) }
                    }),
                })
            })
            .collect::<Result<Vec<_>, DynamoError>>()?;
        match map.get_mut(name) {
            Some(Value::Array(existing)) => existing.extend(encoded_ops),
            _ => {
                map.insert(name.clone(), Value::Array(encoded_ops));
            }
        }
    }
    Ok(serde_json::json!({ "UnprocessedItems": Value::Object(map) }))
}
