//! DynamoDB JSON 1.0 `X-Amz-Target` request mapper and operation dispatcher.

pub(crate) mod batch;
mod item;
mod scan;
mod specs;
mod transact;
mod transact_get;

pub use specs::{TABLE_OP_SPECS, TargetOp};

use crate::table::error::DynamoErrorCode;
use crate::table::{
    admission::TableAdmissionController,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    dynamo::{
        decode_attr_names, decode_attr_values, decode_create_table, encode_item,
        encode_table_description,
    },
    error::{DynamoError, DynamoErrorMapper},
    streams::{StreamDispatchContext, authz::StreamAuthzMode},
    vector::VectorGatewayBackend,
};
use contracts::table::{
    ConditionExpr, TableBranchContext, TableId, TablePort, TableSchema, is_partition_moved_error,
};
use gateway_kit::{plane::PlaneClass, sigv4::VerificationFreshness};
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

/// Table and stream authorization scope for an operation.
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
    /// Stream listing (`ListStreams`), authorized against `"*"`.
    StreamList,
    /// Stream-ARN-scoped read (`DescribeStream`, `GetShardIterator`).
    StreamArn,
    /// Shard-iterator-scoped read (`GetRecords`).
    StreamIterator,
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
    pub(crate) embedding: Option<&'a crate::table::vector::embedding::Sender>,
    pub(crate) cache: &'a crate::table::vector::embedding::EmbeddingCache,
    pub control: &'a dyn TableControlPlane,
    pub executor: &'a dyn PartitionExecutor,
    pub vector_backend: &'a dyn VectorGatewayBackend,
    pub coordinator: &'a TransactCoordinator,
    pub admission: &'a TableAdmissionController,
    pub streams: Option<&'a StreamDispatchContext<'a>>,
    pub branch_ctx: Option<&'a TableBranchContext>,
    pub caller_namespace: &'a str,
}

/// Leading-keys extraction and branch-schema applicability policy for an operation.
#[derive(Clone, Copy)]
pub enum KeyPolicy {
    None,
    Base(LeadingKeysExtractor),
    Branch(LeadingKeysExtractor),
}

/// Function pointer type for operation-level item-size validators.
pub type ItemSizeValidator = fn(&Value, usize) -> Result<(), DynamoError>;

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
    pub plane_class: PlaneClass,
    pub freshness: VerificationFreshness,
    pub table_scope: TableScope,
    pub item_size: Option<(usize, ItemSizeValidator)>,
    pub key_policy: KeyPolicy,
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

    /// Whether authorization requires at least one concrete target table name.
    pub const fn is_table_scoped(&self) -> bool {
        matches!(
            self.table_scope,
            TableScope::SingleTableName
                | TableScope::RequestItems
                | TableScope::TransactGetItems
                | TableScope::TransactWriteItems
        )
    }

    /// Stream authorization mode if this descriptor represents a Streams read operation.
    pub(crate) const fn stream_authz(&self) -> Option<StreamAuthzMode> {
        match self.table_scope {
            TableScope::StreamList => Some(StreamAuthzMode::List),
            TableScope::StreamArn => Some(StreamAuthzMode::StreamArn),
            TableScope::StreamIterator => Some(StreamAuthzMode::ShardIterator),
            TableScope::None
            | TableScope::SingleTableName
            | TableScope::RequestItems
            | TableScope::TransactGetItems
            | TableScope::TransactWriteItems => None,
        }
    }

    /// Whether this operation requires `dynamodb:LeadingKeys` extraction when referenced by policy.
    pub const fn requires_leading_keys(&self) -> bool {
        !matches!(self.key_policy, KeyPolicy::None)
    }

    /// Single canonical authority for extracting target table names across DynamoDB and Vector ops.
    pub fn tables<'a>(&self, body: &'a Value) -> Result<Vec<&'a str>, DynamoError> {
        match self.table_scope {
            TableScope::None
            | TableScope::StreamList
            | TableScope::StreamArn
            | TableScope::StreamIterator => Ok(Vec::new()),
            TableScope::SingleTableName => Ok(vec![require_table_name(body)?]),
            TableScope::RequestItems => {
                let req_items = as_obj(body, "Batch")?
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
            TableScope::TransactGetItems | TableScope::TransactWriteItems => {
                let is_get = self.table_scope == TableScope::TransactGetItems;
                let op = if is_get {
                    "TransactGetItems"
                } else {
                    "TransactWriteItems"
                };
                let items = as_obj(body, op)?
                    .get("TransactItems")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        DynamoError::validation(format!("{op} requires TransactItems"))
                    })?;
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
                    if entry_obj.len() != 1 {
                        return Err(DynamoError::validation(if is_get {
                            "TransactGetItem must contain only the Get operation"
                        } else {
                            "TransactItem must contain exactly one operation"
                        }));
                    }
                    let inner_obj = if is_get {
                        entry_obj
                            .get("Get")
                            .and_then(Value::as_object)
                            .ok_or_else(|| {
                                DynamoError::validation("TransactGetItem requires a Get object")
                            })?
                    } else {
                        entry_obj
                            .values()
                            .next()
                            .and_then(Value::as_object)
                            .ok_or_else(|| {
                                DynamoError::validation("TransactItem operation must be an object")
                            })?
                    };
                    let table = require_non_empty_table_field(
                        inner_obj,
                        if is_get {
                            "TransactGet Get requires TableName"
                        } else {
                            "TransactItem requires TableName"
                        },
                    )?;
                    if !tables.contains(&table) {
                        tables.push(table);
                    }
                }
                Ok(tables)
            }
        }
    }

    /// Enforce operation-level item-size bounds declared in [`TABLE_OP_SPECS`].
    pub fn validate_item_sizes(&self, body: &Value) -> Result<(), DynamoError> {
        if let Some((limit, validate)) = self.item_size {
            validate(body, limit)?;
        }
        Ok(())
    }

    /// Validate item sizes and dispatch the operation through its descriptor handler.
    pub fn execute(&self, ctx: &DispatchContext<'_>, body: &Value) -> Result<Value, DynamoError> {
        self.validate_item_sizes(body)?;
        (self.dispatch)(ctx, body)
    }
}

/// Pre-parsed target metadata carrying the pinned [`TableOpSpec`] through authorization and dispatch.
#[derive(Clone)]
pub struct TargetAuthMeta<'a> {
    pub spec: &'static TableOpSpec,
    pub table_names: Vec<&'a str>,
    pub branch_ctx: Option<TableBranchContext>,
}

/// Extract the pinned descriptor, referenced table names, and single parsed branch selector from
/// `X-Amz-Target` + JSON.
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
        spec,
        table_names,
        branch_ctx,
    })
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
        exclusive_start_table_name: opt_str(obj, &["ExclusiveStartTableName"])?,
        limit: opt_uint(obj, &["Limit"])?.unwrap_or(100),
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
    if contracts::table::is_schema_stale_error(&err) {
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

fn read_filter_expression(
    obj: &Map<String, Value>,
    legacy_filter: &str,
) -> Result<Option<String>, DynamoError> {
    predicate_expression(obj, legacy_filter, "FilterExpression")
}

fn write_condition_expression(obj: &Map<String, Value>) -> Result<Option<String>, DynamoError> {
    predicate_expression(obj, "Expected", "ConditionExpression")
}

fn predicate_expression(
    obj: &Map<String, Value>,
    legacy: &str,
    expression: &str,
) -> Result<Option<String>, DynamoError> {
    for field in [legacy, "ConditionalOperator"] {
        if obj.contains_key(field) {
            return Err(DynamoError::validation(format!(
                "{field} is unsupported, use {expression}"
            )));
        }
    }
    opt_str(obj, &[expression])
}

pub(super) fn parse_opt_condition(
    obj: &Map<String, Value>,
) -> Result<Option<ConditionExpr>, DynamoError> {
    let Some(expression) = write_condition_expression(obj)? else {
        return Ok(None);
    };
    Ok(Some(ConditionExpr {
        expression,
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

pub(crate) fn as_obj<'a>(body: &'a Value, op: &str) -> Result<&'a Map<String, Value>, DynamoError> {
    body.as_object()
        .ok_or_else(|| DynamoError::validation(format!("{op} body must be a JSON object")))
}

fn decode_opt_field<T>(
    obj: &Map<String, Value>,
    keys: &[&str],
    parse: impl Fn(&str, &Value) -> Result<T, DynamoError>,
) -> Result<Option<T>, DynamoError> {
    let mut matched = None;
    for &key in keys {
        if let Some(val) = obj.get(key) {
            let parsed = parse(key, val)?;
            if matched.is_none() {
                matched = Some(parsed);
            }
        }
    }
    Ok(matched)
}

pub(crate) fn opt_str(
    obj: &Map<String, Value>,
    keys: &[&str],
) -> Result<Option<String>, DynamoError> {
    decode_opt_field(obj, keys, |key, val| {
        val.as_str()
            .map(str::to_owned)
            .ok_or_else(|| DynamoError::validation(format!("{key} must be a string")))
    })
}

pub(crate) fn opt_bool(
    obj: &Map<String, Value>,
    keys: &[&str],
) -> Result<Option<bool>, DynamoError> {
    decode_opt_field(obj, keys, |key, val| {
        val.as_bool()
            .ok_or_else(|| DynamoError::validation(format!("{key} must be a boolean")))
    })
}

pub(crate) fn opt_uint<T: TryFrom<u64>>(
    obj: &Map<String, Value>,
    keys: &[&str],
) -> Result<Option<T>, DynamoError> {
    decode_opt_field(obj, keys, |key, val| {
        let raw = val.as_u64().ok_or_else(|| {
            DynamoError::validation(format!("{key} must be a non-negative integer"))
        })?;
        T::try_from(raw).map_err(|_| DynamoError::validation(format!("{key} is out of range")))
    })
}
