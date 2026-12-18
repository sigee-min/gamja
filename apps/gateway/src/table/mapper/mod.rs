//! DynamoDB JSON 1.0 `X-Amz-Target` request mapper and operation dispatcher.

pub(crate) mod batch;
mod item;
mod scan;
mod specs;
mod transact;
mod transact_get;

pub use specs::TABLE_OP_SPECS;

use crate::table::error::DynamoErrorCode;
use crate::table::{
    admission::TableAdmissionController,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo::{
        decode_attr_names, decode_attr_values, decode_create_table, encode_item,
        encode_table_description,
    },
    error::{DynamoError, DynamoErrorMapper},
    streams::StreamDispatchContext,
    vector::VectorGatewayBackend,
};
use contracts::table::{
    ConditionExpr, TableBranchContext, TableId, TablePort, TableSchema, is_partition_moved_error,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::sync::Arc;
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

/// Control-plane table catalog port (delegating to `ControllerClient` in production).
pub trait TableControlPlane: Send + Sync {
    fn region(&self) -> &str;
    fn update_table_schema(
        &self,
        table_name: &str,
        update: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError>;
    fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError>;
    fn describe_table(&self, table_name: &str) -> Result<DescribeTableReply, DynamoError>;
    fn list_tables(&self, req: &ListTablesRequest) -> Result<ListTablesReply, DynamoError>;
    fn delete_table(&self, table_name: &str) -> Result<DeleteTableReply, DynamoError>;
}

/// Table extraction scope for an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableScope {
    /// Account-wide / non-table-scoped operation (`ListTables`).
    None,
    /// Single table via canonical PascalCase `"TableName"`.
    SingleTableName,
    /// Multi-table batch via `"RequestItems"` object keys.
    RequestItems,
    /// Read transaction via `"TransactItems[].Get.TableName"`.
    TransactGetItems,
    /// Write transaction via `"TransactItems[].<Op>.TableName"`.
    TransactWriteItems,
}

/// Read vs write access classification for a DynamoDB / Vector operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessMode {
    Read,
    Write,
}

impl AccessMode {
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write)
    }
}

/// Shared execution dependencies bundled for [`TableOpSpec::dispatch`].
pub struct DispatchContext<'a> {
    pub control: &'a dyn TableControlPlane,
    pub executor: &'a dyn PartitionExecutor,
    pub vector_backend: &'a dyn VectorGatewayBackend,
    pub coordinator: &'a TransactCoordinator,
    pub admission: &'a TableAdmissionController,
    pub streams: Option<&'a StreamDispatchContext<'a>>,
    pub branch_ctx: Option<&'a TableBranchContext>,
    pub caller_namespace: &'a str,
}

/// Canonical operation identifier for DynamoDB JSON 1.0 and GamjaVector targets.
#[repr(usize)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetOp {
    CreateTable = 0,
    DescribeTable = 1,
    ListTables = 2,
    DeleteTable = 3,
    PutItem = 4,
    GetItem = 5,
    UpdateItem = 6,
    DeleteItem = 7,
    Query = 8,
    Scan = 9,
    BatchGetItem = 10,
    BatchWriteItem = 11,
    TransactGetItems = 12,
    TransactWriteItems = 13,
    QueryVectors = 14,
    CompactVectors = 15,
    HybridSearch = 16,
    MultiVectorSearch = 17,
    UpdateTable = 18,
    ListStreams = 19,
    DescribeStream = 20,
    GetShardIterator = 21,
    GetRecords = 22,
}

impl TargetOp {
    pub const COUNT: usize = 23;
}

/// Function pointer type for operation-specific `dynamodb:LeadingKeys` extractors.
///
/// Returns `Ok(true)` when key extraction observed a schema mismatch (missing PK or scalar kind
/// mismatch) against the supplied schema, signaling `extract_for_table` to attempt a coalesced
/// schema refresh before finalizing authorization.
pub type LeadingKeysExtractor =
    fn(&Map<String, Value>, &str, &TableSchema, &mut BTreeSet<String>) -> model::Result<bool>;

/// Canonical operation metadata, validation, key extraction, and dispatch descriptor (`TableOpSpec`).
#[derive(Clone, Copy)]
pub struct TargetSpec {
    pub op: TargetOp,
    pub targets: &'static [&'static str],
    pub iam_action: &'static str,
    pub access_mode: AccessMode,
    pub table_scope: TableScope,
    pub max_item_bytes: Option<usize>,
    pub validate_items: fn(&Value, usize) -> Result<(), DynamoError>,
    pub leading_keys: LeadingKeysExtractor,
    pub dispatch: fn(&DispatchContext<'_>, &Value) -> Result<Value, DynamoError>,
}

/// Canonical alias for the unified `TableOpSpec` descriptor registry entry.
pub type TableOpSpec = TargetSpec;

impl TargetSpec {
    /// Parse a strict PascalCase `X-Amz-Target` header against [`TABLE_OP_SPECS`].
    pub fn parse(target: &str) -> Result<&'static Self, DynamoError> {
        TABLE_OP_SPECS
            .iter()
            .find(|spec| spec.targets.contains(&target))
            .ok_or_else(|| DynamoError::validation(format!("unsupported X-Amz-Target '{target}'")))
    }

    /// Return the canonical [`TableOpSpec`] for a [`TargetOp`] in O(1).
    pub const fn for_op(op: TargetOp) -> &'static Self {
        &TABLE_OP_SPECS[op as usize]
    }

    /// Whether authorization requires at least one concrete target table name.
    pub const fn is_table_scoped(&self) -> bool {
        !matches!(self.table_scope, TableScope::None)
    }

    /// Single canonical authority for extracting target table names across DynamoDB and Vector ops.
    pub fn tables<'a>(&self, body: &'a Value) -> Result<Vec<&'a str>, DynamoError> {
        match self.table_scope {
            TableScope::None => Ok(Vec::new()),
            TableScope::SingleTableName => Ok(vec![require_table_name(body)?]),
            TableScope::RequestItems => extract_request_items_tables(body),
            TableScope::TransactGetItems => extract_transact_get_tables(body),
            TableScope::TransactWriteItems => extract_transact_write_tables(body),
        }
    }

    /// Enforce operation-level item-size bounds declared in [`TABLE_OP_SPECS`].
    pub fn validate_item_sizes(&self, body: &Value) -> Result<(), DynamoError> {
        if let Some(limit) = self.max_item_bytes {
            (self.validate_items)(body, limit)?;
        }
        Ok(())
    }

    /// Extract `dynamodb:LeadingKeys` partition-key values via the descriptor's extractor.
    pub fn extract_leading_keys(
        &self,
        obj: &Map<String, Value>,
        table_name: &str,
        schema: &TableSchema,
        out: &mut BTreeSet<String>,
    ) -> model::Result<bool> {
        (self.leading_keys)(obj, table_name, schema, out)
    }

    /// Validate item sizes and dispatch the operation through its descriptor handler.
    pub fn execute(&self, ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
        self.validate_item_sizes(body)?;
        (self.dispatch)(ctx, body)
    }
}

/// Pre-parsed target metadata for SigV4 & IAM authorization prior to execution.
#[derive(Clone, Debug)]
pub struct TargetAuthMeta<'a> {
    pub op: TargetOp,
    pub iam_action: &'static str,
    pub access_mode: AccessMode,
    pub table_names: Vec<&'a str>,
    pub table_scoped: bool,
    pub branch_ctx: Option<TableBranchContext>,
}

/// Extract IAM action, referenced table names, read/write classification, and single parsed branch
/// selector from `X-Amz-Target` + JSON.
pub fn inspect_target_auth<'a>(
    target: &str,
    body: &'a Value,
) -> Result<TargetAuthMeta<'a>, DynamoError> {
    let spec = TargetSpec::parse(target)?;
    let table_names = spec.tables(body)?;
    if spec.is_table_scoped() && table_names.is_empty() {
        return Err(DynamoError::validation(
            "table-scoped request requires at least one TableName",
        ));
    }
    let branch_ctx =
        crate::table::branch::parse_table_branch_context(body, spec.access_mode.is_write())?;

    Ok(TargetAuthMeta {
        op: spec.op,
        iam_action: spec.iam_action,
        access_mode: spec.access_mode,
        table_names,
        table_scoped: spec.is_table_scoped(),
        branch_ctx,
    })
}

/// Dispatch one parsed DynamoDB JSON 1.0, DynamoDB Streams, or GamjaVector operation.
pub fn dispatch_target_with_context(
    target: &str,
    body: &Value,
    ctx: &DispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let spec = TargetSpec::parse(target)?;
    spec.execute(ctx, body)
}

fn verify_pinned_target_matches(
    pinned: &TableSchema,
    live: &TableSchema,
) -> Result<(), DynamoError> {
    if live.id != pinned.id
        || live.incarnation != pinned.incarnation
        || live.ownership != pinned.ownership
    {
        return Err(DynamoError::access_denied(
            "table target changed after authorization",
        ));
    }
    Ok(())
}

pub(super) fn handle_create_table(
    body: &Value,
    control: &dyn TableControlPlane,
    caller_namespace: &str,
) -> Result<Value, DynamoError> {
    let now_ms = model::time::now_ms();
    let (spec, initial_partitions) = decode_create_table(
        body,
        now_ms,
        contracts::table::TableOwnership::user(caller_namespace),
    )?;
    let req = CreateTableRequest {
        spec,
        initial_partitions,
    };
    let reply = control.create_table(&req)?;
    Ok(serde_json::json!({
        "TableDescription": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE", control.region())
    }))
}

pub(super) fn handle_update_table(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
) -> Result<Value, DynamoError> {
    let (name, update) = decode_update_table(body)?;
    let pinned = executor.resolve_schema(name)?;
    let current = control.describe_table(name)?;
    verify_pinned_target_matches(&pinned, &current.schema)?;
    let reply = control.update_table_schema(name, &update)?;
    Ok(
        serde_json::json!({ "TableDescription": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE", control.region()) }),
    )
}

pub(crate) fn decode_update_table(
    body: &Value,
) -> Result<(&str, contracts::table::TableSchemaUpdate), DynamoError> {
    let name = require_table_name(body)?;
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("UpdateTable must be an object"))?;
    if obj
        .keys()
        .any(|key| !matches!(key.as_str(), "TableName" | "StreamSpecification"))
    {
        return Err(DynamoError::validation(
            "only StreamSpecification updates are supported",
        ));
    }
    if contracts::table::is_platform_table_name(name) {
        return Err(DynamoError::access_denied("platform-managed table"));
    }
    let stream = contracts::table::json_codec::decode_stream_specification(
        obj.get("StreamSpecification")
            .ok_or_else(|| DynamoError::validation("UpdateTable requires StreamSpecification"))?,
        model::time::now_ms(),
    )
    .map_err(DynamoErrorMapper::from_model_error)?;
    Ok((
        name,
        contracts::table::TableSchemaUpdate::SetStreamSpecification(stream),
    ))
}

fn resolve_pinned_user_table(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    check_schema_platform: bool,
) -> Result<(String, DescribeTableReply), DynamoError> {
    let name = require_table_name(body)?;
    if contracts::table::is_platform_table_name(name) {
        return Err(DynamoError::access_denied(format!(
            "access to platform-managed table '{name}' is forbidden"
        )));
    }
    let pinned = executor.resolve_schema(name)?;
    let reply = control.describe_table(name)?;
    if check_schema_platform && reply.schema.is_platform_managed() {
        return Err(DynamoError::access_denied(format!(
            "access to platform-managed table '{name}' is forbidden"
        )));
    }
    verify_pinned_target_matches(&pinned, &reply.schema)?;
    Ok((name.to_owned(), reply))
}

pub(super) fn handle_describe_table(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
) -> Result<Value, DynamoError> {
    let (_, reply) = resolve_pinned_user_table(body, control, executor, true)?;
    Ok(serde_json::json!({
        "GamjaIncarnation":reply.schema.physical_identity(), "GamjaRevision":reply.schema.schema_version,
        "Table": encode_table_description(&reply.schema, reply.directory.partitions.len(), "ACTIVE", control.region())
    }))
}

pub(super) fn handle_list_tables(
    body: &Value,
    control: &dyn TableControlPlane,
) -> Result<Value, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("ListTables body must be an object"))?;
    let req = ListTablesRequest {
        exclusive_start_table_name: obj
            .get("ExclusiveStartTableName")
            .and_then(Value::as_str)
            .map(str::to_owned),
        limit: obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize,
        scope: transport::ListTablesScope::UserOnly,
    };
    let reply = control.list_tables(&req)?;
    let names: Vec<Value> = reply
        .tables
        .into_iter()
        .filter(|s| !s.is_platform_managed())
        .map(|s| Value::String(s.name))
        .collect();
    let mut out = serde_json::json!({ "TableNames": names });
    if let Some(last) = reply.last_evaluated_table_name {
        out["LastEvaluatedTableName"] = Value::String(last);
    }
    Ok(out)
}

pub(super) fn handle_delete_table(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let (name, _) = resolve_pinned_user_table(body, control, executor, false)?;
    let reply = control.delete_table(&name)?;
    admission.invalidate(reply.table_id);
    Ok(serde_json::json!({
        "TableDescription": {
            "TableName": reply.table_name,
            "TableId": reply.table_id.get(),
            "TableStatus": if reply.deleted { "DELETING" } else { "ACTIVE" },
        }
    }))
}

pub(crate) fn map_table_error(
    executor: &dyn PartitionExecutor,
    table_id: TableId,
    err: model::Error,
) -> DynamoError {
    if transport::PooledTableClient::is_schema_stale_error(&err) {
        executor.invalidate_table(table_id);
    }
    DynamoErrorMapper::from_model_error(err)
}

pub(crate) fn resolve_schema_and_extract<T>(
    executor: &dyn PartitionExecutor,
    table_name: &str,
    branch_ctx: Option<&TableBranchContext>,
    extract: impl Fn(&TableSchema) -> Result<T, DynamoError>,
) -> Result<(Arc<TableSchema>, T), DynamoError> {
    if let Some(ctx) = branch_ctx {
        let schema = executor.resolve_branch_schema(table_name, ctx)?;
        let value = extract(&schema)?;
        return Ok((schema, value));
    }
    let schema = executor.resolve_schema(table_name)?;
    match extract(&schema) {
        Ok(val) => Ok((schema, val)),
        Err(err) if err.code == DynamoErrorCode::ValidationException => {
            if let Some(fresh) = executor.try_refresh_schema_on_mismatch(table_name)?
                && fresh.as_ref() != schema.as_ref()
            {
                let val = extract(&fresh)?;
                return Ok((fresh, val));
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

pub(crate) fn exec_for_key<T>(
    executor: &dyn PartitionExecutor,
    table_id: TableId,
    pk_bytes: &[u8],
    op: impl Fn(&dyn TablePort) -> model::Result<T>,
) -> Result<T, DynamoError> {
    let range = executor.route_key(table_id, pk_bytes)?;
    let port = executor.port_for_partition(table_id, range.id)?;
    match op(port.as_ref()) {
        Ok(v) => Ok(v),
        Err(err) if is_partition_moved_error(&err) => {
            let _ = executor.refresh_directory(table_id)?;
            let fresh = executor.route_key(table_id, pk_bytes)?;
            let fresh_port = executor.port_for_partition(table_id, fresh.id)?;
            op(fresh_port.as_ref()).map_err(|e| map_table_error(executor, table_id, e))
        }
        Err(err) => Err(map_table_error(executor, table_id, err)),
    }
}

pub(super) fn parse_opt_condition(
    obj: &Map<String, Value>,
) -> Result<Option<ConditionExpr>, DynamoError> {
    let Some(expr) = obj.get("ConditionExpression").and_then(Value::as_str) else {
        return Ok(None);
    };
    Ok(Some(ConditionExpr {
        expression: expr.to_owned(),
        expr_attr_names: decode_attr_names(obj.get("ExpressionAttributeNames"))?,
        expr_attr_values: decode_attr_values(obj.get("ExpressionAttributeValues"))?,
    }))
}

pub(super) fn encode_attributes_resp(
    attrs: Option<&contracts::table::Item>,
) -> Result<Value, DynamoError> {
    let mut out = Map::new();
    if let Some(item) = attrs {
        out.insert("Attributes".into(), Value::Object(encode_item(item)?));
    }
    Ok(Value::Object(out))
}

pub(crate) fn require_table_name(body: &Value) -> Result<&str, DynamoError> {
    let obj = body
        .as_object()
        .ok_or_else(|| DynamoError::validation("request body must be a JSON object"))?;
    require_non_empty_table_field(obj, "request requires TableName")
}

fn require_non_empty_table_field<'a>(
    obj: &'a Map<String, Value>,
    msg: &str,
) -> Result<&'a str, DynamoError> {
    obj.get("TableName")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| DynamoError::validation(msg))
}

fn extract_request_items_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    let obj = as_obj(body, "Batch")?;
    let req_items = obj
        .get("RequestItems")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("request requires RequestItems"))?;
    if req_items.is_empty() {
        return Err(DynamoError::validation("RequestItems must not be empty"));
    }
    let mut tables = Vec::with_capacity(req_items.len());
    for table in req_items.keys() {
        if table.trim().is_empty() {
            return Err(DynamoError::validation(
                "RequestItems contains empty TableName",
            ));
        }
        tables.push(table.as_str());
    }
    Ok(tables)
}

fn extract_transact_get_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    extract_transact_tables(body, "TransactGetItems", |entry_obj| {
        if entry_obj.len() != 1 {
            return Err(DynamoError::validation(
                "TransactGetItem must contain only the Get operation",
            ));
        }
        let get_obj = entry_obj
            .get("Get")
            .and_then(Value::as_object)
            .ok_or_else(|| DynamoError::validation("TransactGetItem requires a Get object"))?;
        require_non_empty_table_field(get_obj, "TransactGet Get requires TableName")
    })
}

fn extract_transact_write_tables(body: &Value) -> Result<Vec<&str>, DynamoError> {
    extract_transact_tables(body, "TransactWriteItems", |entry_obj| {
        if entry_obj.len() != 1 {
            return Err(DynamoError::validation(
                "TransactItem must contain exactly one operation",
            ));
        }
        let (_, inner) = entry_obj.iter().next().ok_or_else(|| {
            DynamoError::validation("TransactItem must contain exactly one operation")
        })?;
        let inner_obj = inner
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem operation must be an object"))?;
        require_non_empty_table_field(inner_obj, "TransactItem requires TableName")
    })
}

fn extract_transact_tables<'a>(
    body: &'a Value,
    op: &str,
    extract_entry: impl Fn(&'a Map<String, Value>) -> Result<&'a str, DynamoError>,
) -> Result<Vec<&'a str>, DynamoError> {
    let obj = as_obj(body, op)?;
    let items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation(format!("{op} requires TransactItems")))?;
    if items.is_empty() {
        return Err(DynamoError::validation(format!(
            "{op} requires at least 1 item"
        )));
    }
    let mut tables = Vec::new();
    for entry in items {
        let entry_obj = entry
            .as_object()
            .ok_or_else(|| DynamoError::validation("TransactItem must be an object"))?;
        let table = extract_entry(entry_obj)?;
        if !tables.contains(&table) {
            tables.push(table);
        }
    }
    Ok(tables)
}

pub(crate) fn as_obj<'a>(body: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    body.as_object()
        .ok_or_else(|| DynamoError::validation(format!("{op} body must be a JSON object")))
}

pub(crate) fn opt_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(Value::as_str).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{PartitionDirectorySnapshot, ProvisionedThroughput, TtlSpec};
    use parking_lot::Mutex;
    use serde_json::json;

    struct RecordingControlPlane {
        calls: Mutex<Vec<CreateTableRequest>>,
    }

    impl RecordingControlPlane {
        fn new() -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl TableControlPlane for RecordingControlPlane {
        fn region(&self) -> &str {
            "us-east-1"
        }
        fn update_table_schema(
            &self,
            _: &str,
            _: &contracts::table::TableSchemaUpdate,
        ) -> Result<DescribeTableReply, DynamoError> {
            unreachable!()
        }
        fn create_table(&self, req: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
            self.calls.lock().push(req.clone());
            Ok(CreateTableReply {
                schema: req.spec.clone().into_schema(TableId(1)),
                directory: PartitionDirectorySnapshot {
                    table_id: TableId(1),
                    epoch: 1,
                    partitions: Vec::new(),
                },
            })
        }
        fn describe_table(&self, _: &str) -> Result<DescribeTableReply, DynamoError> {
            unreachable!()
        }
        fn list_tables(&self, _: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
            unreachable!()
        }
        fn delete_table(&self, _: &str) -> Result<DeleteTableReply, DynamoError> {
            unreachable!()
        }
    }

    fn valid_create_table() -> Value {
        json!({
            "TableName": "orders",
            "KeySchema": [{ "AttributeName": "pk", "KeyType": "HASH" }],
            "AttributeDefinitions": [{ "AttributeName": "pk", "AttributeType": "S" }]
        })
    }

    #[test]
    fn handle_create_table_rejects_malformed_settings_before_dispatch() {
        let control = RecordingControlPlane::new();

        // String "false" for TTL Enabled and malformed partition/capacity values (including null)
        // must fail validation without invoking the control plane.
        let malformed_cases = [
            (
                "TimeToLiveSpecification.Enabled",
                json!({ "TimeToLiveSpecification": { "AttributeName": "expires", "Enabled": "false" } }),
            ),
            (
                "TimeToLiveSpecification.Enabled",
                json!({ "TimeToLiveSpecification": { "AttributeName": "expires", "Enabled": null } }),
            ),
            ("InitialPartitions", json!({ "InitialPartitions": "8" })),
            ("InitialPartitions", json!({ "InitialPartitions": null })),
            (
                "ReadCapacityUnits",
                json!({ "ProvisionedThroughput": { "ReadCapacityUnits": "5", "WriteCapacityUnits": 1 } }),
            ),
            (
                "ReadCapacityUnits",
                json!({ "ProvisionedThroughput": { "ReadCapacityUnits": null, "WriteCapacityUnits": 1 } }),
            ),
            (
                "WriteCapacityUnits",
                json!({ "ProvisionedThroughput": { "ReadCapacityUnits": 1, "WriteCapacityUnits": "5" } }),
            ),
            (
                "WriteCapacityUnits",
                json!({ "ProvisionedThroughput": { "ReadCapacityUnits": 1, "WriteCapacityUnits": null } }),
            ),
        ];

        for (field, patch) in malformed_cases {
            let mut body = valid_create_table();
            for (k, v) in patch.as_object().unwrap() {
                body[k] = v.clone();
            }
            let err = handle_create_table(&body, &control, "acct")
                .expect_err(&format!("expected rejection for {field}: {body}"));
            assert_eq!(err.code, DynamoErrorCode::ValidationException);
            assert!(err.message.contains(field), "{err:?}");
        }
        assert!(
            control.calls.lock().is_empty(),
            "control plane must receive no create_table calls on malformed input"
        );

        // Valid boolean false, omitted TTL Enabled, and valid numeric settings forward accurately.
        let mut disabled = valid_create_table();
        disabled["TimeToLiveSpecification"] =
            json!({ "AttributeName": "expires", "Enabled": false });
        disabled["InitialPartitions"] = json!(4);
        disabled["ProvisionedThroughput"] =
            json!({ "ReadCapacityUnits": 10, "WriteCapacityUnits": 5 });
        handle_create_table(&disabled, &control, "acct").unwrap();

        let mut omitted_enabled = valid_create_table();
        omitted_enabled["TimeToLiveSpecification"] = json!({ "AttributeName": "expires" });
        handle_create_table(&omitted_enabled, &control, "acct").unwrap();

        let calls = control.calls.lock();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].initial_partitions, 4);
        assert_eq!(
            calls[0].spec.ttl,
            Some(TtlSpec {
                attr_name: "expires".into(),
                enabled: false,
            })
        );
        assert_eq!(
            calls[0].spec.throughput,
            ProvisionedThroughput {
                read_capacity_units: 10,
                write_capacity_units: 5,
            }
        );
        assert_eq!(calls[1].initial_partitions, 1);
        assert_eq!(
            calls[1].spec.ttl,
            Some(TtlSpec {
                attr_name: "expires".into(),
                enabled: true,
            })
        );
    }
}
