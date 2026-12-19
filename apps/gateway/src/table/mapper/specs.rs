//! Exhaustive [`TABLE_OP_SPECS`] descriptor table and zero-allocation item-size validation.

use super::{
    AccessMode, TableOpSpec, TableScope, TargetOp, batch, handle_create_table, handle_delete_table,
    handle_describe_table, handle_list_tables, handle_update_table, item, scan, transact,
    transact_get,
};
use crate::table::{
    error::{DynamoError, DynamoErrorCode},
    leading_keys,
    streams::{
        handle_describe_stream, handle_get_records, handle_get_shard_iterator, handle_list_streams,
    },
    vector::{SearchMode, dispatch_search, handle_target_compact_vectors},
};
use contracts::{
    iam_actions::{dynamodb as ddb_act, gamjavector as vec_act},
    table::{MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN, MAX_ITEM_ATTR_NAME_BYTES, MAX_ITEM_BYTES},
};
use serde_json::Value;

macro_rules! op_spec {
    ($op:ident, $targets:expr, $iam:expr, $mode:ident, $scope:ident, $dispatch:expr $(, max: $max:expr, val: $val:expr)? $(, keys: $keys:path)?) => {
        TableOpSpec {
            op: TargetOp::$op,
            targets: $targets,
            iam_action: $iam,
            access_mode: AccessMode::$mode,
            table_scope: TableScope::$scope,
            max_item_bytes: op_spec!(@opt $($max)?),
            validate_items: op_spec!(@val $($val)?),
            leading_keys: op_spec!(@keys $($keys)?),
            dispatch: $dispatch,
        }
    };
    (@opt) => { None };
    (@opt $max:expr) => { Some($max) };
    (@val) => { no_item_size_check };
    (@val $val:expr) => { $val };
    (@keys) => { leading_keys::no_leading_keys };
    (@keys $keys:path) => { $keys };
}

/// Single exhaustive registry of every DynamoDB JSON 1.0 and GamjaVector operation.
///
/// Order MUST match `TargetOp as usize` (enforced at compile time below).
pub const TABLE_OP_SPECS: &[TableOpSpec] = &[
    op_spec!(
        CreateTable,
        &["DynamoDB_20120810.CreateTable"],
        ddb_act::CREATE_TABLE,
        Write,
        SingleTableName,
        |ctx, body| handle_create_table(body, ctx.control, ctx.caller_namespace)
    ),
    op_spec!(
        DescribeTable,
        &["DynamoDB_20120810.DescribeTable"],
        ddb_act::DESCRIBE_TABLE,
        Read,
        SingleTableName,
        |ctx, body| handle_describe_table(body, ctx.control, ctx.executor)
    ),
    op_spec!(
        ListTables,
        &["DynamoDB_20120810.ListTables"],
        ddb_act::LIST_TABLES,
        Read,
        None,
        |ctx, body| handle_list_tables(body, ctx.control)
    ),
    op_spec!(
        DeleteTable,
        &["DynamoDB_20120810.DeleteTable"],
        ddb_act::DELETE_TABLE,
        Write,
        SingleTableName,
        |ctx, body| handle_delete_table(body, ctx.control, ctx.executor, ctx.admission)
    ),
    op_spec!(PutItem, &["DynamoDB_20120810.PutItem"], ddb_act::PUT_ITEM, Write, SingleTableName,
        |ctx, body| item::handle_put_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
        max: MAX_ITEM_BYTES, val: validate_put_item_size, keys: leading_keys::extract_put_keys),
    op_spec!(GetItem, &["DynamoDB_20120810.GetItem"], ddb_act::GET_ITEM, Read, SingleTableName,
        |ctx, body| item::handle_get_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
        keys: leading_keys::extract_key_attr_pk),
    op_spec!(UpdateItem, &["DynamoDB_20120810.UpdateItem"], ddb_act::UPDATE_ITEM, Write, SingleTableName,
        |ctx, body| item::handle_update_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
        max: MAX_ITEM_BYTES, val: validate_expr_values_size, keys: leading_keys::extract_key_attr_pk),
    op_spec!(DeleteItem, &["DynamoDB_20120810.DeleteItem"], ddb_act::DELETE_ITEM, Write, SingleTableName,
        |ctx, body| item::handle_delete_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
        keys: leading_keys::extract_key_attr_pk),
    op_spec!(Query, &["DynamoDB_20120810.Query"], ddb_act::QUERY, Read, SingleTableName,
        |ctx, body| item::handle_query(body, ctx.branch_ctx, ctx.executor, ctx.admission),
        keys: leading_keys::extract_query_op_keys),
    op_spec!(
        Scan,
        &["DynamoDB_20120810.Scan"],
        ddb_act::SCAN,
        Read,
        SingleTableName,
        |ctx, body| scan::handle_scan(body, ctx.branch_ctx, ctx.executor, ctx.admission)
    ),
    op_spec!(BatchGetItem, &["DynamoDB_20120810.BatchGetItem"], ddb_act::BATCH_GET_ITEM, Read, RequestItems,
        |ctx, body| batch::handle_batch_get(body, ctx.executor, ctx.admission),
        keys: leading_keys::extract_batch_get_keys),
    op_spec!(BatchWriteItem, &["DynamoDB_20120810.BatchWriteItem"], ddb_act::BATCH_WRITE_ITEM, Write, RequestItems,
        |ctx, body| batch::handle_batch_write(body, ctx.executor, ctx.admission),
        max: MAX_ITEM_BYTES, val: validate_batch_write_item_sizes, keys: leading_keys::extract_batch_write_keys),
    op_spec!(TransactGetItems, &["DynamoDB_20120810.TransactGetItems"], ddb_act::TRANSACT_GET_ITEMS, Read, TransactGetItems,
        |ctx, body| transact_get::handle_transact_get(body, ctx.executor, ctx.admission),
        keys: leading_keys::extract_transact_get_keys),
    op_spec!(TransactWriteItems, &["DynamoDB_20120810.TransactWriteItems"], ddb_act::TRANSACT_WRITE_ITEMS, Write, TransactWriteItems,
        |ctx, body| transact::handle_transact_write(body, ctx.executor, ctx.coordinator, ctx.admission),
        max: MAX_ITEM_BYTES, val: validate_transact_write_item_sizes, keys: leading_keys::extract_transact_write_keys),
    op_spec!(
        QueryVectors,
        &["GamjaVector_20260101.QueryVectors"],
        vec_act::QUERY_VECTORS,
        Read,
        SingleTableName,
        |ctx, body| dispatch_search(
            SearchMode::Dense,
            body,
            ctx.branch_ctx,
            ctx.executor,
            ctx.vector_backend,
            ctx.admission
        )
    ),
    op_spec!(
        CompactVectors,
        &["GamjaVector_20260101.CompactVectors"],
        vec_act::COMPACT_VECTORS,
        Write,
        SingleTableName,
        |ctx, body| handle_target_compact_vectors(body, ctx.executor, ctx.vector_backend)
    ),
    op_spec!(
        HybridSearch,
        &[
            "GamjaVector_20260101.HybridSearch",
            "GamjaVector_20250101.HybridSearch"
        ],
        vec_act::HYBRID_SEARCH,
        Read,
        SingleTableName,
        |ctx, body| dispatch_search(
            SearchMode::Hybrid,
            body,
            ctx.branch_ctx,
            ctx.executor,
            ctx.vector_backend,
            ctx.admission
        )
    ),
    op_spec!(
        MultiVectorSearch,
        &[
            "GamjaVector_20260101.MultiVectorSearch",
            "GamjaVector_20250101.MultiVectorSearch"
        ],
        vec_act::MULTI_VECTOR_SEARCH,
        Read,
        SingleTableName,
        |ctx, body| dispatch_search(
            SearchMode::MultiVec,
            body,
            ctx.branch_ctx,
            ctx.executor,
            ctx.vector_backend,
            ctx.admission
        )
    ),
    op_spec!(
        UpdateTable,
        &["DynamoDB_20120810.UpdateTable"],
        ddb_act::UPDATE_TABLE,
        Write,
        SingleTableName,
        |ctx, body| handle_update_table(body, ctx.control, ctx.executor)
    ),
    op_spec!(
        ListStreams,
        &["DynamoDBStreams_20120810.ListStreams"],
        ddb_act::LIST_STREAMS,
        Read,
        None,
        |ctx, body| dispatch_stream(ctx, body, handle_list_streams)
    ),
    op_spec!(
        DescribeStream,
        &["DynamoDBStreams_20120810.DescribeStream"],
        ddb_act::DESCRIBE_STREAM,
        Read,
        None,
        |ctx, body| dispatch_stream(ctx, body, handle_describe_stream)
    ),
    op_spec!(
        GetShardIterator,
        &["DynamoDBStreams_20120810.GetShardIterator"],
        ddb_act::GET_SHARD_ITERATOR,
        Read,
        None,
        |ctx, body| dispatch_stream(ctx, body, handle_get_shard_iterator)
    ),
    op_spec!(
        GetRecords,
        &["DynamoDBStreams_20120810.GetRecords"],
        ddb_act::GET_RECORDS,
        Read,
        None,
        |ctx, body| dispatch_stream(ctx, body, handle_get_records)
    ),
];

type StreamHandler = fn(
    &Value,
    &dyn super::TableControlPlane,
    &dyn crate::table::coordinator_2pc::PartitionExecutor,
    &crate::table::streams::StreamDispatchContext<'_>,
) -> Result<Value, DynamoError>;

fn dispatch_stream(
    ctx: &super::DispatchContext<'_>,
    body: &Value,
    handler: StreamHandler,
) -> Result<Value, DynamoError> {
    let sctx = ctx.streams.ok_or_else(|| {
        DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "streams dispatch context unavailable",
        )
    })?;
    handler(body, ctx.control, ctx.executor, sctx)
}

const _: () = {
    assert!(TABLE_OP_SPECS.len() == TargetOp::COUNT);
    let mut i = 0;
    while i < TABLE_OP_SPECS.len() {
        assert!(TABLE_OP_SPECS[i].op as usize == i);
        assert!(!TABLE_OP_SPECS[i].targets.is_empty());
        assert!(!TABLE_OP_SPECS[i].iam_action.is_empty());
        i += 1;
    }
};

fn no_item_size_check(_: &Value, _: usize) -> Result<(), DynamoError> {
    Ok(())
}

fn validate_put_item_size(body: &Value, max_bytes: usize) -> Result<(), DynamoError> {
    if let Some(item) = body.get("Item") {
        validate_json_item_bound(item, max_bytes)?;
    }
    Ok(())
}

fn validate_expr_values_size(body: &Value, max_bytes: usize) -> Result<(), DynamoError> {
    if let Some(vals) = body.get("ExpressionAttributeValues") {
        validate_json_item_bound(vals, max_bytes)?;
    }
    Ok(())
}

fn validate_batch_write_item_sizes(body: &Value, max_bytes: usize) -> Result<(), DynamoError> {
    let Some(req_items) = body.get("RequestItems").and_then(Value::as_object) else {
        return Ok(());
    };
    for ops in req_items.values() {
        let Some(arr) = ops.as_array() else {
            continue;
        };
        for entry in arr {
            if let Some(item) = entry.get("PutRequest").and_then(|p| p.get("Item")) {
                validate_json_item_bound(item, max_bytes)?;
            }
        }
    }
    Ok(())
}

fn validate_transact_write_item_sizes(body: &Value, max_bytes: usize) -> Result<(), DynamoError> {
    let Some(items) = body.get("TransactItems").and_then(Value::as_array) else {
        return Ok(());
    };
    for entry in items {
        if let Some(item) = entry.get("Put").and_then(|p| p.get("Item")) {
            validate_json_item_bound(item, max_bytes)?;
        }
        if let Some(vals) = entry
            .get("Update")
            .and_then(|u| u.get("ExpressionAttributeValues"))
        {
            validate_json_item_bound(vals, max_bytes)?;
        }
    }
    Ok(())
}

fn validate_json_item_bound(val: &Value, max_bytes: usize) -> Result<(), DynamoError> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    if obj.len() > MAX_COLLECTION_LEN {
        return Err(DynamoError::validation(
            "item attribute count exceeds 16384",
        ));
    }
    let mut total_bytes = 0usize;
    for (name, attr_val) in obj {
        if name.is_empty() || name.len() > MAX_ITEM_ATTR_NAME_BYTES {
            return Err(DynamoError::validation(
                "item attribute name must be 1..=4096 UTF-8 bytes",
            ));
        }
        charge_bytes(&mut total_bytes, name.len(), max_bytes)?;
        charge_json_attr(attr_val, 0, &mut total_bytes, max_bytes)?;
    }
    Ok(())
}

fn charge_bytes(total: &mut usize, delta: usize, max_bytes: usize) -> Result<(), DynamoError> {
    *total = total
        .checked_add(delta)
        .filter(|&sum| sum <= max_bytes)
        .ok_or_else(|| DynamoError::validation("item exceeds 400 KiB size bound"))?;
    Ok(())
}

fn b64_decoded_len(s: &str) -> usize {
    let pad = s.bytes().rev().take(2).filter(|&b| b == b'=').count();
    (s.len() / 4).saturating_mul(3).saturating_sub(pad)
}

fn charge_json_attr(
    val: &Value,
    depth: usize,
    total: &mut usize,
    max_bytes: usize,
) -> Result<(), DynamoError> {
    if depth >= MAX_ATTRIBUTE_DEPTH {
        return Err(DynamoError::validation(
            "AttributeValue exceeds maximum nesting depth of 32",
        ));
    }
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let Some((tag, inner)) = obj.iter().next() else {
        return Ok(());
    };
    match tag.as_str() {
        "S" | "N" => {
            if let Some(s) = inner.as_str() {
                charge_bytes(total, s.len(), max_bytes)?;
            }
        }
        "B" => {
            if let Some(s) = inner.as_str() {
                charge_bytes(total, b64_decoded_len(s), max_bytes)?;
            }
        }
        "BOOL" | "NULL" => charge_bytes(total, 1, max_bytes)?,
        "L" => {
            if let Some(arr) = inner.as_array() {
                for elem in arr {
                    charge_json_attr(elem, depth + 1, total, max_bytes)?;
                }
            }
        }
        "M" => {
            if let Some(map) = inner.as_object() {
                for (k, v) in map {
                    charge_bytes(total, k.len(), max_bytes)?;
                    charge_json_attr(v, depth + 1, total, max_bytes)?;
                }
            }
        }
        "SS" | "NS" => {
            if let Some(arr) = inner.as_array() {
                for elem in arr {
                    if let Some(s) = elem.as_str() {
                        charge_bytes(total, s.len(), max_bytes)?;
                    }
                }
            }
        }
        "BS" => {
            if let Some(arr) = inner.as_array() {
                for elem in arr {
                    if let Some(s) = elem.as_str() {
                        charge_bytes(total, b64_decoded_len(s), max_bytes)?;
                    }
                }
            }
        }
        "V" => {
            if let Some(arr) = inner.as_array() {
                charge_bytes(total, arr.len().saturating_mul(4), max_bytes)?;
            }
        }
        "SV" => {
            let count = inner
                .as_array()
                .map(Vec::len)
                .or_else(|| inner.as_object().map(serde_json::Map::len))
                .unwrap_or(0);
            charge_bytes(
                total,
                4usize.saturating_add(count.saturating_mul(8)),
                max_bytes,
            )?;
        }
        "MV" => {
            if let Some(rows) = inner.as_array() {
                let elems: usize = rows
                    .iter()
                    .filter_map(Value::as_array)
                    .map(|r| r.len().saturating_mul(4))
                    .sum();
                charge_bytes(total, 4usize.saturating_add(elems), max_bytes)?;
            }
        }
        _ => {}
    }
    Ok(())
}
