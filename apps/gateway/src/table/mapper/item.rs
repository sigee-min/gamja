//! Single-item and Query mappers for DynamoDB JSON 1.0 (`PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `Query`).

use super::{
    as_obj, encode_attributes_resp, exec_for_key, opt_bool, opt_str, opt_uint, parse_opt_condition,
    require_table_name, resolve_schema_and_extract,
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
    QuerySelection, ReturnValues, TableBranchContext, TableId, TableKey, TablePort, TableSchema,
    UpdateExpr, UpdateItemReq, json_codec::QueryCursor,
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

trait KeyedReq {
    fn set_table_id(&mut self, table_id: TableId);
    fn key(&self) -> &TableKey;
}

impl KeyedReq for (PutItemReq, TableKey) {
    fn set_table_id(&mut self, table_id: TableId) {
        self.0.table_id = table_id;
    }
    fn key(&self) -> &TableKey {
        &self.1
    }
}

impl KeyedReq for GetItemReq {
    fn set_table_id(&mut self, table_id: TableId) {
        self.table_id = table_id;
    }
    fn key(&self) -> &TableKey {
        &self.key
    }
}

impl KeyedReq for UpdateItemReq {
    fn set_table_id(&mut self, table_id: TableId) {
        self.table_id = table_id;
    }
    fn key(&self) -> &TableKey {
        &self.key
    }
}

impl KeyedReq for DeleteItemReq {
    fn set_table_id(&mut self, table_id: TableId) {
        self.table_id = table_id;
    }
    fn key(&self) -> &TableKey {
        &self.key
    }
}

struct KeyedEnv<'a> {
    table_name: &'a str,
    schema: Arc<TableSchema>,
    branch_ctx: Option<&'a TableBranchContext>,
    executor: &'a dyn PartitionExecutor,
}

/// Shared keyed single-item execution envelope: partition-key encoding, admission, branch/live
/// routing, and fail-closed stale-table retry (key schema is invariant across retry).
fn exec_keyed_op<R: KeyedReq, T>(
    env: KeyedEnv<'_>,
    mut req: R,
    admit: impl Fn(&TableSchema) -> Result<(), DynamoError>,
    run_branch: impl Fn(&dyn TableBranchPort, &R, &TableBranchContext) -> Result<T, DynamoError>,
    run_live: impl Fn(&dyn TablePort, &R) -> model::Result<T>,
) -> Result<T, DynamoError> {
    let retry_name = env.branch_ctx.is_none().then_some(env.table_name);
    let mut pk_bytes: Option<Vec<u8>> = None;
    let (_, resp) = exec_with_stale_table_retry(env.executor, retry_name, env.schema, |s| {
        admit(s)?;
        req.set_table_id(s.id);
        let pk = match &pk_bytes {
            Some(pk) => pk.as_slice(),
            None => pk_bytes
                .insert(
                    req.key()
                        .encode_partition_key()
                        .map_err(|e| DynamoError::validation(e.to_string()))?,
                )
                .as_slice(),
        };
        match env.branch_ctx {
            Some(ctx) => run_branch(ensure_branch_port(env.executor.branch_port())?, &req, ctx),
            None => exec_for_key(env.executor, s.id, pk, |port| run_live(port, &req)),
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
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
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
        KeyedEnv {
            table_name,
            schema,
            branch_ctx,
            executor,
        },
        (req, key),
        |s| admission.admit_write(s.id, s.throughput, wcu),
        |port, (req, _), ctx| port.put_item_branch(req, ctx),
        |port, (req, _)| port.put_item(req),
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
        KeyedEnv {
            table_name,
            schema,
            branch_ctx,
            executor,
        },
        req,
        |s| admission.admit_read(s.id, s.throughput, rcu),
        |port, req, ctx| port.get_item_branch(req, ctx),
        |port, req| port.get_item(req),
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
        KeyedEnv {
            table_name,
            schema,
            branch_ctx,
            executor,
        },
        req,
        |s| admission.admit_write(s.id, s.throughput, write_cost_wcu(1024)),
        |port, req, ctx| port.update_item_branch(req, ctx),
        |port, req| port.update_item(req),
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
        KeyedEnv {
            table_name,
            schema,
            branch_ctx,
            executor,
        },
        req,
        |s| admission.admit_write(s.id, s.throughput, write_cost_wcu(1024)),
        |port, req, ctx| port.delete_item_branch(req, ctx),
        |port, req| port.delete_item(req),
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{
        AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, ProvisionedThroughput, TableOwnership,
    };
    use contracts_test_support::MemTable;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn schema(id: u64, pk_kind: AttributeType) -> Arc<TableSchema> {
        Arc::new(TableSchema {
            id: TableId(id),
            name: "items".into(),
            ownership: TableOwnership::user("root"),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: pk_kind,
                },
                sort_key: Some(KeyAttribute {
                    name: "sk".into(),
                    kind: AttributeType::String,
                }),
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1_700_000_000_000,
            incarnation: id,
            stream_specification: None,
            schema_version: 0,
        })
    }

    struct StubPort(Arc<MemTable>);

    fn map_cond(err: model::Error, check: contracts::table::ConditionCheck) -> model::Error {
        match err {
            model::Error::Conflict(ref msg) if msg == "conditional check failed" => {
                contracts::table::TableConflict::Condition(check).into()
            }
            other => other,
        }
    }

    impl TablePort for StubPort {
        fn put_item(&self, req: &PutItemReq) -> model::Result<contracts::table::PutItemResp> {
            self.0
                .put_item(req)
                .map_err(|e| map_cond(e, contracts::table::ConditionCheck::Put))
        }
        fn get_item(&self, req: &GetItemReq) -> model::Result<contracts::table::GetItemResp> {
            self.0.get_item(req)
        }
        fn update_item(
            &self,
            req: &UpdateItemReq,
        ) -> model::Result<contracts::table::UpdateItemResp> {
            self.0
                .update_item(req)
                .map_err(|e| map_cond(e, contracts::table::ConditionCheck::Update))
        }
        fn delete_item(
            &self,
            req: &DeleteItemReq,
        ) -> model::Result<contracts::table::DeleteItemResp> {
            self.0
                .delete_item(req)
                .map_err(|e| map_cond(e, contracts::table::ConditionCheck::Delete))
        }
        fn query(&self, req: &QueryReq) -> model::Result<contracts::table::QueryResp> {
            self.0.query(req)
        }
        fn batch_get(
            &self,
            req: &contracts::table::BatchGetReq,
        ) -> model::Result<contracts::table::BatchGetResp> {
            self.0.batch_get(req)
        }
        fn batch_write(
            &self,
            req: &contracts::table::BatchWriteReq,
        ) -> model::Result<contracts::table::BatchWriteResp> {
            self.0.batch_write(req)
        }
        fn transact_write(
            &self,
            req: &contracts::table::TransactWriteReq,
        ) -> model::Result<contracts::table::TransactWriteResp> {
            self.0.transact_write(req)
        }
        fn prepare_transact_item(
            &self,
            req: &contracts::table::PrepareTransactReq,
        ) -> model::Result<contracts::table::PrepareTransactResp> {
            self.0.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &contracts::table::CommitTransactReq) -> model::Result<()> {
            self.0.commit_transact(req)
        }
        fn abort_transact(&self, req: &contracts::table::AbortTransactReq) -> model::Result<()> {
            self.0.abort_transact(req)
        }
        fn table_metrics(
            &self,
            table_id: TableId,
        ) -> model::Result<contracts::table::TableMetricsSnapshot> {
            self.0.table_metrics(table_id)
        }
    }

    struct StubExec {
        initial: Arc<TableSchema>,
        fresh: Option<Arc<TableSchema>>,
        port: Arc<StubPort>,
        routes: AtomicUsize,
        invalidations: AtomicUsize,
        refreshes: AtomicUsize,
    }

    impl PartitionExecutor for StubExec {
        fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
            Ok(self.initial.clone())
        }
        fn resolve_schema_by_id(&self, id: TableId) -> Result<Arc<TableSchema>, DynamoError> {
            if let Some(f) = &self.fresh
                && f.id == id
            {
                return Ok(f.clone());
            }
            Ok(self.initial.clone())
        }
        fn directory(
            &self,
            table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            Ok(Arc::new(PartitionDirectorySnapshot {
                table_id,
                epoch: 1,
                partitions: vec![PartitionRange {
                    id: PartitionId(1),
                    table_id,
                    group_id: contracts::replication::ReplicaGroupId([1; 16]),
                    start_key: vec![],
                    end_key: None,
                    epoch: 1,
                }],
            }))
        }
        fn refresh_directory(
            &self,
            table_id: TableId,
        ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            self.directory(table_id)
        }
        fn route_key(&self, table_id: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
            Ok(PartitionRange {
                id: PartitionId(1),
                table_id,
                group_id: contracts::replication::ReplicaGroupId([1; 16]),
                start_key: vec![],
                end_key: None,
                epoch: 1,
            })
        }
        fn port_for_partition(
            &self,
            _: TableId,
            _: PartitionId,
        ) -> Result<Arc<dyn TablePort>, DynamoError> {
            self.routes.fetch_add(1, Ordering::Relaxed);
            Ok(self.port.clone())
        }
        fn branch_port(&self) -> Option<&dyn TableBranchPort> {
            self.routes.fetch_add(1, Ordering::Relaxed);
            None
        }
        fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
            Ok(self.port.clone())
        }
        fn invalidate_table(&self, _: TableId) {
            self.invalidations.fetch_add(1, Ordering::Relaxed);
        }
        fn try_refresh_schema_on_mismatch(
            &self,
            _: &str,
        ) -> Result<Option<Arc<TableSchema>>, DynamoError> {
            self.refreshes.fetch_add(1, Ordering::Relaxed);
            Ok(self.fresh.clone())
        }
    }

    #[test]
    fn stale_retry_and_condition_failures_preserve_semantics() {
        let s1 = schema(10, AttributeType::String);
        let s2 = schema(20, AttributeType::String);
        let mem = Arc::new(MemTable::new());
        mem.create_table(&s1).unwrap();
        let exec = StubExec {
            initial: s1.clone(),
            fresh: None,
            port: Arc::new(StubPort(mem)),
            routes: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
        };
        let adm =
            TableAdmissionController::new(16 * 1024 * 1024, 1_000_000, 1_000_000, 10).unwrap();

        let put_body = json!({
            "TableName": "items",
            "Item": {"pk": {"S": "p1"}, "sk": {"S": "s1"}, "v": {"S": "abc"}, "n": {"N": "1"}},
            "ConditionExpression": "attribute_not_exists(#k)",
            "ExpressionAttributeNames": {"#k": "pk"},
        });
        assert!(handle_put_item(&put_body, None, &exec, &adm).is_ok());
        assert_eq!(
            handle_put_item(&put_body, None, &exec, &adm)
                .unwrap_err()
                .code,
            DynamoErrorCode::ConditionalCheckFailedException
        );
        let bad_del = json!({
            "TableName": "items",
            "Key": {"pk": {"S": "p1"}, "sk": {"S": "s1"}},
            "ConditionExpression": "#n = :oldn",
            "ExpressionAttributeNames": {"#n": "n"},
            "ExpressionAttributeValues": {":oldn": {"N": "2"}},
        });
        assert_eq!(
            handle_delete_item(&bad_del, None, &exec, &adm)
                .unwrap_err()
                .code,
            DynamoErrorCode::ConditionalCheckFailedException
        );

        let key = &bad_del["Key"];
        let mut del = json!({"TableName": "items", "Key": key});
        let mut put = json!({"TableName": "items", "Item": key});
        let mut upd = json!({
            "TableName": "items", "Key": key, "UpdateExpression": "SET v = :v",
            "ExpressionAttributeValues": {":v": {"S": "changed"}}
        });
        let branch = TableBranchContext {
            branch_name: Some("draft".into()),
            ..Default::default()
        };
        let legacy = [
            json!({"Expected": {"pk": {"Exists": false}}}),
            json!({"ConditionalOperator": "OR"}),
            json!({"Expected": {}, "ConditionExpression": "attribute_exists(pk)"}),
            json!({"ConditionalOperator": "AND", "ConditionExpression": "attribute_exists(pk)"}),
        ];
        let modes = [
            json!({"ReturnValues": "ALL_NEW"}),
            json!({"ReturnValues": "UPDATED_OLD"}),
            json!({"ReturnValues": "UPDATED_NEW"}),
        ];
        let put_item: fn(&_, Option<&_>, &dyn PartitionExecutor, &_) -> _ = handle_put_item;
        for (base, write, extra_modes) in [
            (&put, put_item, &modes[..]),
            (&upd, handle_update_item, &[]),
            (&del, handle_delete_item, &modes[..]),
        ] {
            for extra in legacy.iter().chain(extra_modes) {
                let mut body = base.clone();
                body.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                let before = exec.routes.load(Ordering::Relaxed);
                for ctx in [None, Some(&branch)] {
                    let err = write(&body, ctx, &exec, &adm).unwrap_err();
                    assert_eq!(err.code, DynamoErrorCode::ValidationException, "{body}");
                }
                assert_eq!(exec.routes.load(Ordering::Relaxed), before);
                assert_eq!(
                    handle_get_item(&del, None, &exec, &adm).unwrap()["Item"],
                    put_body["Item"]
                );
            }
        }
        put["ReturnValues"] = json!("ALL_OLD");
        assert_eq!(
            handle_put_item(&put, None, &exec, &adm).unwrap()["Attributes"],
            put_body["Item"]
        );
        upd["ReturnValues"] = json!("ALL_NEW");
        let updated = handle_update_item(&upd, None, &exec, &adm).unwrap();
        assert_eq!(updated["Attributes"]["v"]["S"], "changed");
        del["ReturnValues"] = json!("ALL_OLD");
        assert_eq!(
            handle_delete_item(&del, None, &exec, &adm).unwrap(),
            updated
        );

        let mem_stale = Arc::new(MemTable::new());
        mem_stale.create_table(&s2).unwrap();
        let exec_stale = StubExec {
            initial: s1.clone(),
            fresh: Some(s2),
            port: Arc::new(StubPort(mem_stale)),
            routes: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
        };
        let put_s = json!({"TableName": "items", "Item": {"pk": {"S": "r1"}, "sk": {"S": "s1"}, "v": {"S": "hello"}}});
        let get_s = json!({"TableName": "items", "Key": {"pk": {"S": "r1"}, "sk": {"S": "s1"}}});
        let upd_s = json!({
            "TableName": "items",
            "Key": {"pk": {"S": "r1"}, "sk": {"S": "s1"}},
            "UpdateExpression": "SET v = :v",
            "ExpressionAttributeValues": {":v": {"S": "updated"}},
        });
        let qry_s = json!({
            "TableName": "items",
            "KeyConditionExpression": "pk = :p",
            "ExpressionAttributeValues": {":p": {"S": "r1"}},
        });
        assert!(handle_put_item(&put_s, None, &exec_stale, &adm).is_ok());
        assert_eq!(
            handle_get_item(&get_s, None, &exec_stale, &adm).unwrap()["Item"]["v"]["S"],
            "hello"
        );
        assert!(handle_update_item(&upd_s, None, &exec_stale, &adm).is_ok());
        assert_eq!(
            handle_query(&qry_s, None, &exec_stale, &adm).unwrap()["Items"][0]["v"]["S"],
            "updated"
        );
        assert!(handle_delete_item(&get_s, None, &exec_stale, &adm).is_ok());
        // Each stale op invalidates once in map_table_error and once in exec_with_stale_table_retry.
        assert_eq!(exec_stale.invalidations.load(Ordering::Relaxed), 10);
        assert_eq!(exec_stale.refreshes.load(Ordering::Relaxed), 5);

        // Stale retry must fail closed if refreshed schema changed key_schema.
        let mem_changed = Arc::new(MemTable::new());
        let s3 = schema(30, AttributeType::Number);
        mem_changed.create_table(&s3).unwrap();
        let exec_changed = StubExec {
            initial: s1,
            fresh: Some(s3),
            port: Arc::new(StubPort(mem_changed)),
            routes: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
        };
        assert_eq!(
            handle_get_item(&get_s, None, &exec_changed, &adm)
                .unwrap_err()
                .code,
            DynamoErrorCode::ResourceNotFoundException
        );
    }
}
