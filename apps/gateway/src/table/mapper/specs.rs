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
    vector::{
        handle_target_compact_vectors, handle_target_hybrid_search_with_branch,
        handle_target_multivec_search_with_branch, handle_target_query_vectors_with_branch,
    },
};
use contracts::{
    iam_actions::{dynamodb as ddb_act, gamjavector as vec_act},
    table::{MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN, MAX_ITEM_ATTR_NAME_BYTES, MAX_ITEM_BYTES},
};
use serde_json::Value;

/// Single exhaustive registry of every DynamoDB JSON 1.0 and GamjaVector operation.
///
/// Order MUST match `TargetOp as usize` (enforced at compile time below).
pub const TABLE_OP_SPECS: &[TableOpSpec] = &[
    TableOpSpec {
        op: TargetOp::CreateTable,
        targets: &["DynamoDB_20120810.CreateTable"],
        iam_action: ddb_act::CREATE_TABLE,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| handle_create_table(body, ctx.control, ctx.caller_namespace),
    },
    TableOpSpec {
        op: TargetOp::DescribeTable,
        targets: &["DynamoDB_20120810.DescribeTable"],
        iam_action: ddb_act::DESCRIBE_TABLE,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| handle_describe_table(body, ctx.control, ctx.executor),
    },
    TableOpSpec {
        op: TargetOp::ListTables,
        targets: &["DynamoDB_20120810.ListTables"],
        iam_action: ddb_act::LIST_TABLES,
        access_mode: AccessMode::Read,
        table_scope: TableScope::None,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| handle_list_tables(body, ctx.control),
    },
    TableOpSpec {
        op: TargetOp::DeleteTable,
        targets: &["DynamoDB_20120810.DeleteTable"],
        iam_action: ddb_act::DELETE_TABLE,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| handle_delete_table(body, ctx.control, ctx.executor, ctx.admission),
    },
    TableOpSpec {
        op: TargetOp::PutItem,
        targets: &["DynamoDB_20120810.PutItem"],
        iam_action: ddb_act::PUT_ITEM,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: Some(MAX_ITEM_BYTES),
        validate_items: validate_put_item_size,
        leading_keys: leading_keys::extract_put_keys,
        dispatch: |ctx, body| {
            item::handle_put_item(body, ctx.branch_ctx, ctx.executor, ctx.admission)
        },
    },
    TableOpSpec {
        op: TargetOp::GetItem,
        targets: &["DynamoDB_20120810.GetItem"],
        iam_action: ddb_act::GET_ITEM,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::extract_key_attr_pk,
        dispatch: |ctx, body| {
            item::handle_get_item(body, ctx.branch_ctx, ctx.executor, ctx.admission)
        },
    },
    TableOpSpec {
        op: TargetOp::UpdateItem,
        targets: &["DynamoDB_20120810.UpdateItem"],
        iam_action: ddb_act::UPDATE_ITEM,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: Some(MAX_ITEM_BYTES),
        validate_items: validate_expr_values_size,
        leading_keys: leading_keys::extract_key_attr_pk,
        dispatch: |ctx, body| {
            item::handle_update_item(body, ctx.branch_ctx, ctx.executor, ctx.admission)
        },
    },
    TableOpSpec {
        op: TargetOp::DeleteItem,
        targets: &["DynamoDB_20120810.DeleteItem"],
        iam_action: ddb_act::DELETE_ITEM,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::extract_key_attr_pk,
        dispatch: |ctx, body| {
            item::handle_delete_item(body, ctx.branch_ctx, ctx.executor, ctx.admission)
        },
    },
    TableOpSpec {
        op: TargetOp::Query,
        targets: &["DynamoDB_20120810.Query"],
        iam_action: ddb_act::QUERY,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::extract_query_op_keys,
        dispatch: |ctx, body| item::handle_query(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    TableOpSpec {
        op: TargetOp::Scan,
        targets: &["DynamoDB_20120810.Scan"],
        iam_action: ddb_act::SCAN,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| scan::handle_scan(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    TableOpSpec {
        op: TargetOp::BatchGetItem,
        targets: &["DynamoDB_20120810.BatchGetItem"],
        iam_action: ddb_act::BATCH_GET_ITEM,
        access_mode: AccessMode::Read,
        table_scope: TableScope::RequestItems,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::extract_batch_get_keys,
        dispatch: |ctx, body| batch::handle_batch_get(body, ctx.executor, ctx.admission),
    },
    TableOpSpec {
        op: TargetOp::BatchWriteItem,
        targets: &["DynamoDB_20120810.BatchWriteItem"],
        iam_action: ddb_act::BATCH_WRITE_ITEM,
        access_mode: AccessMode::Write,
        table_scope: TableScope::RequestItems,
        max_item_bytes: Some(MAX_ITEM_BYTES),
        validate_items: validate_batch_write_item_sizes,
        leading_keys: leading_keys::extract_batch_write_keys,
        dispatch: |ctx, body| batch::handle_batch_write(body, ctx.executor, ctx.admission),
    },
    TableOpSpec {
        op: TargetOp::TransactGetItems,
        targets: &["DynamoDB_20120810.TransactGetItems"],
        iam_action: ddb_act::TRANSACT_GET_ITEMS,
        access_mode: AccessMode::Read,
        table_scope: TableScope::TransactGetItems,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::extract_transact_get_keys,
        dispatch: |ctx, body| transact_get::handle_transact_get(body, ctx.executor, ctx.admission),
    },
    TableOpSpec {
        op: TargetOp::TransactWriteItems,
        targets: &["DynamoDB_20120810.TransactWriteItems"],
        iam_action: ddb_act::TRANSACT_WRITE_ITEMS,
        access_mode: AccessMode::Write,
        table_scope: TableScope::TransactWriteItems,
        max_item_bytes: Some(MAX_ITEM_BYTES),
        validate_items: validate_transact_write_item_sizes,
        leading_keys: leading_keys::extract_transact_write_keys,
        dispatch: |ctx, body| {
            transact::handle_transact_write(body, ctx.executor, ctx.coordinator, ctx.admission)
        },
    },
    TableOpSpec {
        op: TargetOp::QueryVectors,
        targets: &["GamjaVector_20260101.QueryVectors"],
        iam_action: vec_act::QUERY_VECTORS,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            handle_target_query_vectors_with_branch(
                body,
                ctx.branch_ctx,
                ctx.executor,
                ctx.vector_backend,
                ctx.admission,
            )
        },
    },
    TableOpSpec {
        op: TargetOp::CompactVectors,
        targets: &["GamjaVector_20260101.CompactVectors"],
        iam_action: vec_act::COMPACT_VECTORS,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| handle_target_compact_vectors(body, ctx.executor, ctx.vector_backend),
    },
    TableOpSpec {
        op: TargetOp::HybridSearch,
        targets: &[
            "GamjaVector_20260101.HybridSearch",
            "GamjaVector_20250101.HybridSearch",
        ],
        iam_action: vec_act::HYBRID_SEARCH,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            handle_target_hybrid_search_with_branch(
                body,
                ctx.branch_ctx,
                ctx.executor,
                ctx.vector_backend,
                ctx.admission,
            )
        },
    },
    TableOpSpec {
        op: TargetOp::MultiVectorSearch,
        targets: &[
            "GamjaVector_20260101.MultiVectorSearch",
            "GamjaVector_20250101.MultiVectorSearch",
        ],
        iam_action: vec_act::MULTI_VECTOR_SEARCH,
        access_mode: AccessMode::Read,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            handle_target_multivec_search_with_branch(
                body,
                ctx.branch_ctx,
                ctx.executor,
                ctx.vector_backend,
                ctx.admission,
            )
        },
    },
    TableOpSpec {
        op: TargetOp::UpdateTable,
        targets: &["DynamoDB_20120810.UpdateTable"],
        iam_action: ddb_act::UPDATE_TABLE,
        access_mode: AccessMode::Write,
        table_scope: TableScope::SingleTableName,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| handle_update_table(body, ctx.control, ctx.executor),
    },
    TableOpSpec {
        op: TargetOp::ListStreams,
        targets: &["DynamoDBStreams_20120810.ListStreams"],
        iam_action: ddb_act::LIST_STREAMS,
        access_mode: AccessMode::Read,
        table_scope: TableScope::None,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            let sctx = ctx.streams.ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "streams dispatch context unavailable",
                )
            })?;
            handle_list_streams(body, ctx.control, ctx.executor, sctx)
        },
    },
    TableOpSpec {
        op: TargetOp::DescribeStream,
        targets: &["DynamoDBStreams_20120810.DescribeStream"],
        iam_action: ddb_act::DESCRIBE_STREAM,
        access_mode: AccessMode::Read,
        table_scope: TableScope::None,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            let sctx = ctx.streams.ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "streams dispatch context unavailable",
                )
            })?;
            handle_describe_stream(body, ctx.control, ctx.executor, sctx)
        },
    },
    TableOpSpec {
        op: TargetOp::GetShardIterator,
        targets: &["DynamoDBStreams_20120810.GetShardIterator"],
        iam_action: ddb_act::GET_SHARD_ITERATOR,
        access_mode: AccessMode::Read,
        table_scope: TableScope::None,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            let sctx = ctx.streams.ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "streams dispatch context unavailable",
                )
            })?;
            handle_get_shard_iterator(body, ctx.control, ctx.executor, sctx)
        },
    },
    TableOpSpec {
        op: TargetOp::GetRecords,
        targets: &["DynamoDBStreams_20120810.GetRecords"],
        iam_action: ddb_act::GET_RECORDS,
        access_mode: AccessMode::Read,
        table_scope: TableScope::None,
        max_item_bytes: None,
        validate_items: no_item_size_check,
        leading_keys: leading_keys::no_leading_keys,
        dispatch: |ctx, body| {
            let sctx = ctx.streams.ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::InternalServerError,
                    "streams dispatch context unavailable",
                )
            })?;
            handle_get_records(body, ctx.control, ctx.executor, sctx)
        },
    },
];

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
