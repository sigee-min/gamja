//! Lazy `dynamodb:LeadingKeys` partition-key extraction for DynamoDB JSON 1.0 requests.

use crate::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    mapper::{TableOpSpec, TargetOp},
};
use contracts::table::{
    AttributeType, KeyAttribute, KeyScalar, TableSchema, extract_key_condition_pk_value_token,
    json_codec::decode_attr_value,
};
use serde_json::{Map, Value};
use std::{collections::BTreeSet, fmt};

/// Typed failure from `dynamodb:LeadingKeys` extraction, keeping request-caused
/// rejections separate from infrastructure failures in the schema executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LeadingKeysError {
    /// Request-caused failure (branch selector, body/key shape, missing partition key,
    /// invalid table/branch name, missing table/branch, or forbidden platform table).
    Request(String),
    /// Transient or internal infrastructure failure during schema lookup or refresh.
    Backend(String),
}

impl LeadingKeysError {
    fn request(context: &'static str, detail: impl fmt::Display) -> Self {
        Self::Request(format!("{context}: {detail}"))
    }

    fn request_model(err: model::Error) -> Self {
        Self::Request(err.to_string())
    }

    fn from_executor(context: &'static str, table_name: &str, err: DynamoError) -> Self {
        let detail = format!("{context}: table '{table_name}': {}", err.message);
        match err.code {
            DynamoErrorCode::ValidationException
            | DynamoErrorCode::ResourceNotFoundException
            | DynamoErrorCode::AccessDeniedException => Self::Request(detail),
            DynamoErrorCode::InternalServerError
            | DynamoErrorCode::ProvisionedThroughputExceededException
            | DynamoErrorCode::ThrottlingException
            | DynamoErrorCode::LimitExceededException
            | DynamoErrorCode::ResourceInUseException
            | DynamoErrorCode::ConditionalCheckFailedException
            | DynamoErrorCode::TransactionCanceledException
            | DynamoErrorCode::TransactionConflictException
            | DynamoErrorCode::IdempotentParameterMismatchException
            | DynamoErrorCode::UnrecognizedClientException
            | DynamoErrorCode::InvalidSignatureException
            | DynamoErrorCode::ExpiredIteratorException
            | DynamoErrorCode::TrimmedDataAccessException => Self::Backend(detail),
        }
    }
}

impl fmt::Display for LeadingKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Request(msg) | Self::Backend(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for LeadingKeysError {}

/// Returns `true` when `op` operates on item partition keys and therefore requires
/// `dynamodb:LeadingKeys` extraction whenever an authorization policy references it.
pub(crate) const fn requires_leading_keys(op: TargetOp) -> bool {
    matches!(
        op,
        TargetOp::PutItem
            | TargetOp::GetItem
            | TargetOp::UpdateItem
            | TargetOp::DeleteItem
            | TargetOp::Query
            | TargetOp::BatchGetItem
            | TargetOp::BatchWriteItem
            | TargetOp::TransactGetItems
            | TargetOp::TransactWriteItems
    )
}

/// Extract deduplicated partition key string values for `table_name` under `op`.
#[cfg(test)]
pub(crate) fn extract_for_table(
    op: TargetOp,
    table_name: &str,
    body: &Value,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<String>, LeadingKeysError> {
    let branch_ctx = match op {
        TargetOp::PutItem | TargetOp::UpdateItem | TargetOp::DeleteItem => {
            crate::branch::parse_table_branch_context(body, true)
        }
        TargetOp::GetItem | TargetOp::Query => {
            crate::branch::parse_table_branch_context(body, false)
        }
        _ => Ok(None),
    }
    .map_err(|err| LeadingKeysError::request("leading key branch selector", err.message))?;
    extract_for_table_with_branch(op, table_name, body, branch_ctx.as_ref(), executor)
}

/// Extract deduplicated partition key string values for `table_name` under `op` using the
/// request's single pre-parsed [`contracts::table::TableBranchContext`].
pub(crate) fn extract_for_table_with_branch(
    op: TargetOp,
    table_name: &str,
    body: &Value,
    branch_ctx: Option<&contracts::table::TableBranchContext>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<String>, LeadingKeysError> {
    if !requires_leading_keys(op) {
        return Ok(Vec::new());
    }
    let branch_ctx = match op {
        TargetOp::PutItem
        | TargetOp::UpdateItem
        | TargetOp::DeleteItem
        | TargetOp::GetItem
        | TargetOp::Query => branch_ctx,
        _ => None,
    };
    let resolved = match branch_ctx {
        Some(ctx) => executor.resolve_branch_schema(table_name, ctx),
        None => executor.resolve_schema(table_name),
    };
    let schema = resolved.map_err(|err| {
        LeadingKeysError::from_executor("leading key schema resolution", table_name, err)
    })?;
    let Some(obj) = body.as_object() else {
        executor.lock_authz_schema(table_name, schema);
        return Err(LeadingKeysError::request(
            "leading key extraction",
            "request body must be a JSON object",
        ));
    };
    let spec = TableOpSpec::for_op(op);
    let mut keys = BTreeSet::new();
    if branch_ctx.is_some() {
        let mismatch = spec
            .extract_leading_keys(obj, table_name, &schema, &mut keys)
            .map_err(LeadingKeysError::request_model)?;
        if mismatch {
            return Err(LeadingKeysError::request(
                "leading key extraction",
                format!(
                    "table '{table_name}': partition key missing or mismatched for LeadingKeys authorization"
                ),
            ));
        }
        return Ok(keys.into_iter().collect());
    }
    let initial_request_err = match spec.extract_leading_keys(obj, table_name, &schema, &mut keys) {
        Ok(false) => {
            executor.lock_authz_schema(table_name, schema);
            return Ok(keys.into_iter().collect());
        }
        Ok(true) => LeadingKeysError::request(
            "leading key extraction",
            format!(
                "table '{table_name}': partition key missing or mismatched for LeadingKeys authorization"
            ),
        ),
        Err(err) => LeadingKeysError::request_model(err),
    };
    match executor.try_refresh_schema_on_mismatch(table_name) {
        Ok(Some(fresh)) if fresh.as_ref() != schema.as_ref() => {
            keys.clear();
            let retry = spec.extract_leading_keys(obj, table_name, &fresh, &mut keys);
            executor.lock_authz_schema(table_name, fresh);
            match retry {
                Ok(false) => Ok(keys.into_iter().collect()),
                Ok(true) => Err(LeadingKeysError::request(
                    "leading key extraction",
                    format!(
                        "table '{table_name}': unable to extract partition key under refreshed schema"
                    ),
                )),
                Err(retry_err) => Err(LeadingKeysError::request_model(retry_err)),
            }
        }
        Ok(_) => {
            executor.lock_authz_schema(table_name, schema);
            Err(initial_request_err)
        }
        Err(err) => {
            executor.lock_authz_schema(table_name, schema);
            Err(LeadingKeysError::from_executor(
                "leading key schema refresh",
                table_name,
                err,
            ))
        }
    }
}

pub(crate) fn no_leading_keys(
    _: &Map<String, Value>,
    _: &str,
    _: &TableSchema,
    _: &mut BTreeSet<String>,
) -> model::Result<bool> {
    Ok(false)
}

pub(crate) fn extract_put_keys(
    obj: &Map<String, Value>,
    _: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let mut mismatch = false;
    if let Some(item) = obj.get("Item").and_then(Value::as_object)
        && !collect_pk(item, &schema.key_schema.partition_key, out)
    {
        mismatch = true;
    }
    Ok(mismatch)
}

pub(crate) fn extract_key_attr_pk(
    obj: &Map<String, Value>,
    _: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let mut mismatch = false;
    if let Some(key) = obj.get("Key").and_then(Value::as_object)
        && !collect_pk(key, &schema.key_schema.partition_key, out)
    {
        mismatch = true;
    }
    Ok(mismatch)
}

pub(crate) fn extract_query_op_keys(
    obj: &Map<String, Value>,
    _: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let pk_val = resolve_query_partition_key(obj, schema)?;
    out.insert(pk_val);
    Ok(false)
}

fn expected_attr_tag(kind: AttributeType) -> &'static str {
    match kind {
        AttributeType::String => "S",
        AttributeType::Number => "N",
        AttributeType::Binary => "B",
    }
}

fn collect_pk(
    map: &Map<String, Value>,
    pk_attr: &KeyAttribute,
    out: &mut BTreeSet<String>,
) -> bool {
    let Some(val) = map.get(&pk_attr.name) else {
        return false;
    };
    let Some((tag, scalar)) = attr_json_to_typed_key(val) else {
        return false;
    };
    if tag != expected_attr_tag(pk_attr.kind) {
        return false;
    }
    out.insert(scalar.to_owned());
    true
}

fn attr_json_to_typed_key(val: &Value) -> Option<(&str, &str)> {
    let obj = val.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    let (tag, inner) = obj.iter().next()?;
    if matches!(tag.as_str(), "S" | "N" | "B") {
        return inner.as_str().map(|s| (tag.as_str(), s));
    }
    None
}

fn effective_pk_attr<'a>(
    schema: &'a TableSchema,
    index_name: Option<&str>,
) -> Option<&'a KeyAttribute> {
    match index_name {
        Some(idx) if schema.lsis.iter().any(|l| l.name == idx) => {
            Some(&schema.key_schema.partition_key)
        }
        Some(idx) => schema
            .gsis
            .iter()
            .find(|g| g.name == idx)
            .map(|g| &g.key_schema.partition_key),
        None => Some(&schema.key_schema.partition_key),
    }
}

fn decode_key_scalar(
    val: &Value,
    expected_kind: AttributeType,
    op: &'static str,
) -> model::Result<KeyScalar> {
    let attr = decode_attr_value(val).map_err(|e| model::Error::invalid_input(op, e))?;
    attr.as_key_scalar(expected_kind)
        .map_err(|e| model::Error::invalid_input(op, e))
}

/// Resolve the effective Query partition key from `KeyConditionExpression` alone,
/// and separately validate that any supplied `ExclusiveStartKey` agrees with it.
pub(crate) fn resolve_query_partition_key(
    obj: &Map<String, Value>,
    schema: &TableSchema,
) -> model::Result<String> {
    let index_name = match obj.get("IndexName") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => {
            return Err(model::Error::invalid_input(
                "query leading key extraction",
                "Query IndexName must be a string",
            ));
        }
    };
    let Some(pk_attr) = effective_pk_attr(schema, index_name) else {
        return Err(model::Error::invalid_input(
            "query leading key extraction",
            "unknown Query IndexName",
        ));
    };
    let Some(pk_json_val) = extract_query_expr_pk(obj, &pk_attr.name) else {
        return Err(model::Error::invalid_input(
            "query leading key extraction",
            "unable to resolve Query partition key equality predicate",
        ));
    };
    let pk_scalar = decode_key_scalar(pk_json_val, pk_attr.kind, "query leading key extraction")?;
    let Some((_, pk_auth_key)) = attr_json_to_typed_key(pk_json_val) else {
        return Err(model::Error::invalid_input(
            "query leading key extraction",
            "unable to resolve Query partition key equality predicate",
        ));
    };
    validate_query_cursor_partition(obj, pk_attr, &pk_scalar)?;
    Ok(pk_auth_key.to_owned())
}

fn validate_query_cursor_partition(
    obj: &Map<String, Value>,
    pk_attr: &KeyAttribute,
    expected_pk: &KeyScalar,
) -> model::Result<()> {
    let Some(start_key_val) = obj.get("ExclusiveStartKey") else {
        return Ok(());
    };
    let Some(start_key) = start_key_val.as_object() else {
        return Err(model::Error::invalid_input(
            "query cursor validation",
            "ExclusiveStartKey must be a JSON object",
        ));
    };
    let Some(cursor_json_val) = start_key.get(&pk_attr.name) else {
        return Err(model::Error::invalid_input(
            "query cursor validation",
            format!(
                "ExclusiveStartKey is missing partition key '{}'",
                pk_attr.name
            ),
        ));
    };
    let cursor_scalar =
        decode_key_scalar(cursor_json_val, pk_attr.kind, "query cursor validation")?;
    if !cursor_scalar
        .eq_canonical(expected_pk)
        .map_err(|e| model::Error::invalid_input("query cursor validation", e))?
    {
        return Err(model::Error::invalid_input(
            "query cursor validation",
            "ExclusiveStartKey partition key does not match KeyConditionExpression",
        ));
    }
    Ok(())
}

fn extract_query_expr_pk<'a>(obj: &'a Map<String, Value>, pk_name: &str) -> Option<&'a Value> {
    let expr = obj.get("KeyConditionExpression").and_then(Value::as_str)?;
    let values = obj
        .get("ExpressionAttributeValues")
        .and_then(Value::as_object)?;
    let names = obj
        .get("ExpressionAttributeNames")
        .and_then(Value::as_object);
    let val_token = extract_key_condition_pk_value_token(expr, pk_name, |alias| {
        names.and_then(|m| m.get(alias)).and_then(Value::as_str)
    })?;
    values.get(val_token)
}

pub(crate) fn extract_batch_get_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let Some(keys) = obj
        .get("RequestItems")
        .and_then(|ri| ri.get(table_name))
        .and_then(|entry| entry.get("Keys"))
        .and_then(Value::as_array)
    else {
        return Ok(false);
    };
    let pk_attr = &schema.key_schema.partition_key;
    let mut mismatch = false;
    for key in keys {
        if let Some(map) = key.as_object()
            && !collect_pk(map, pk_attr, out)
        {
            mismatch = true;
        }
    }
    Ok(mismatch)
}

pub(crate) fn extract_batch_write_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let Some(ops) = obj
        .get("RequestItems")
        .and_then(|ri| ri.get(table_name))
        .and_then(Value::as_array)
    else {
        return Ok(false);
    };
    let pk_attr = &schema.key_schema.partition_key;
    let mut mismatch = false;
    for entry in ops {
        if let Some(item) = entry
            .get("PutRequest")
            .and_then(|r| r.get("Item"))
            .and_then(Value::as_object)
            && !collect_pk(item, pk_attr, out)
        {
            mismatch = true;
        }
        if let Some(key) = entry
            .get("DeleteRequest")
            .and_then(|r| r.get("Key"))
            .and_then(Value::as_object)
            && !collect_pk(key, pk_attr, out)
        {
            mismatch = true;
        }
    }
    Ok(mismatch)
}

pub(crate) fn extract_transact_get_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let Some(items) = obj.get("TransactItems").and_then(Value::as_array) else {
        return Ok(false);
    };
    let pk_attr = &schema.key_schema.partition_key;
    let mut mismatch = false;
    for item in items {
        let Some(get) = item.get("Get").and_then(Value::as_object) else {
            continue;
        };
        if get.get("TableName").and_then(Value::as_str) == Some(table_name)
            && let Some(key) = get.get("Key").and_then(Value::as_object)
            && !collect_pk(key, pk_attr, out)
        {
            mismatch = true;
        }
    }
    Ok(mismatch)
}

pub(crate) fn extract_transact_write_keys(
    obj: &Map<String, Value>,
    table_name: &str,
    schema: &TableSchema,
    out: &mut BTreeSet<String>,
) -> model::Result<bool> {
    let Some(items) = obj.get("TransactItems").and_then(Value::as_array) else {
        return Ok(false);
    };
    let pk_attr = &schema.key_schema.partition_key;
    let mut mismatch = false;
    for entry in items {
        let Some(map) = entry.as_object() else {
            continue;
        };
        for (kind, inner) in map {
            let Some(inner_obj) = inner.as_object() else {
                continue;
            };
            if inner_obj.get("TableName").and_then(Value::as_str) != Some(table_name) {
                continue;
            }
            let attr_field = if kind == "Put" { "Item" } else { "Key" };
            if let Some(attrs) = inner_obj.get(attr_field).and_then(Value::as_object)
                && !collect_pk(attrs, pk_attr, out)
            {
                mismatch = true;
            }
        }
    }
    Ok(mismatch)
}
