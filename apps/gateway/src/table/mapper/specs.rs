//! Exhaustive [`TABLE_OP_SPECS`] descriptor table and zero-allocation item-size validation.

use super::{
    AccessMode, KeyPolicy, TableOpSpec, TableScope::*, batch, handle_create_table,
    handle_delete_table, handle_describe_table, handle_list_tables, handle_update_table, item,
    scan, transact, transact_get,
};
use crate::table::{
    error::{DynamoError, DynamoErrorCode},
    leading_keys,
    streams::{
        authz::StreamAuthzMode::*, handle_describe_stream, handle_get_records,
        handle_get_shard_iterator, handle_list_streams,
    },
    vector::{SearchMode, handle_target_compact_vectors, pipeline},
};
use contracts::{
    iam_actions::{dynamodb as ddb_act, gamjavector as vec_act},
    stack_rpc::mutation::{Action, Effect, MutationContext},
    table::{MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN, MAX_ITEM_ATTR_NAME_BYTES, MAX_ITEM_BYTES},
};
use gateway_kit::{plane::PlaneClass, sigv4::VerificationFreshness};
use serde_json::Value;

pub(super) type StackEffect = fn(&Value, &MutationContext, u64) -> Result<Effect, DynamoError>;

macro_rules! define_table_ops {
    (
        $(
            $op:ident = $disc:literal, $targets:expr, $iam:expr,
            $mode:ident, $plane:ident, $freshness:ident, $scope:expr
            $(, stack: $stack:expr)?
            $(, keys: $key_kind:ident($keys:path))?
            $(, val: $val:expr)?
            , dispatch: $dispatch:expr
        );+ $(;)?
    ) => {
        /// Canonical operation identifier for DynamoDB JSON 1.0 and GamjaVector targets.
        #[repr(usize)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TargetOp {
            $($op = $disc,)+
        }

        /// Single exhaustive registry of every DynamoDB JSON 1.0 and GamjaVector operation.
        pub const TABLE_OP_SPECS: &[TableOpSpec] = &[
            $(
                TableOpSpec {
                    op: TargetOp::$op,
                    targets: $targets,
                    iam_action: $iam,
                    access_mode: AccessMode::$mode,
                    plane_class: PlaneClass::$plane,
                    freshness: VerificationFreshness::$freshness,
                    table_scope: $scope,
                    stack_effect: define_table_ops!(@stack $($stack)?),
                    item_size: define_table_ops!(@val $($val)?),
                    key_policy: define_table_ops!(@keys $($key_kind($keys))?),
                    dispatch: $dispatch,
                },
            )+
        ];
    };
    (@stack) => { None };
    (@stack $stack:expr) => { Some($stack) };
    (@val) => { None };
    (@val $val:expr) => { Some((MAX_ITEM_BYTES, $val)) };
    (@keys) => { KeyPolicy::None };
    (@keys Base($keys:path)) => { KeyPolicy::Base($keys) };
    (@keys Branch($keys:path)) => { KeyPolicy::Branch($keys) };
}

define_table_ops! {
    CreateTable = 0, &["DynamoDB_20120810.CreateTable"], ddb_act::CREATE_TABLE,
        Write, Control, LiveControlPlane, SingleTableName,
        stack: |body, mutation, now| {
            if mutation.action != Action::Create {
                return Err(DynamoError::access_denied("invalid signed table request"));
            }
            let owner = contracts::table::TableOwnership::user(&mutation.target.account);
            let (spec, partitions) = super::decode_create_table(body, now, owner)?;
            Ok(Effect::CreateTable { spec: Box::new(spec), partitions })
        },
        dispatch: |c, b| handle_create_table(b, c.control, c.caller_namespace);
    DescribeTable = 1, &["DynamoDB_20120810.DescribeTable"], ddb_act::DESCRIBE_TABLE,
        Read, Control, CachedDataPlane, SingleTableName,
        stack: |_, _, _| Ok(Effect::Recover),
        dispatch: |c, b| handle_describe_table(b, c.control, c.executor);
    ListTables = 2, &["DynamoDB_20120810.ListTables"], ddb_act::LIST_TABLES,
        Read, Control, CachedDataPlane, Account,
        dispatch: |c, b| handle_list_tables(b, c.control);
    DeleteTable = 3, &["DynamoDB_20120810.DeleteTable"], ddb_act::DELETE_TABLE,
        Write, Control, LiveControlPlane, SingleTableName,
        stack: |_, _, _| Ok(Effect::Delete),
        dispatch: |c, b| handle_delete_table(b, c.control, c.executor, c.admission);
    PutItem = 4, &["DynamoDB_20120810.PutItem"], ddb_act::PUT_ITEM,
        Write, Data, CachedDataPlane, SingleTableName,
        keys: Branch(leading_keys::extract_put_keys), val: validate_put_item_size,
        dispatch: item::handle_put_item;
    GetItem = 5, &["DynamoDB_20120810.GetItem"], ddb_act::GET_ITEM,
        Read, Data, CachedDataPlane, SingleTableName,
        keys: Branch(leading_keys::extract_key_attr_pk),
        dispatch: item::handle_get_item;
    UpdateItem = 6, &["DynamoDB_20120810.UpdateItem"], ddb_act::UPDATE_ITEM,
        Write, Data, CachedDataPlane, SingleTableName,
        keys: Branch(leading_keys::extract_key_attr_pk), val: validate_expr_values_size,
        dispatch: item::handle_update_item;
    DeleteItem = 7, &["DynamoDB_20120810.DeleteItem"], ddb_act::DELETE_ITEM,
        Write, Data, CachedDataPlane, SingleTableName,
        keys: Branch(leading_keys::extract_key_attr_pk),
        dispatch: item::handle_delete_item;
    Query = 8, &["DynamoDB_20120810.Query"], ddb_act::QUERY,
        Read, Data, CachedDataPlane, SingleTableName,
        keys: Branch(leading_keys::extract_query_op_keys),
        dispatch: item::handle_query;
    Scan = 9, &["DynamoDB_20120810.Scan"], ddb_act::SCAN,
        Read, Data, CachedDataPlane, SingleTableName,
        dispatch: |c, b| scan::handle_scan(b, c.branch_ctx, c.executor, c.admission);
    BatchGetItem = 10, &["DynamoDB_20120810.BatchGetItem"], ddb_act::BATCH_GET_ITEM,
        Read, Data, CachedDataPlane, RequestItems,
        keys: Base(leading_keys::extract_batch_get_keys),
        dispatch: |c, b| batch::handle_batch_get(b, c.executor, c.admission);
    BatchWriteItem = 11, &["DynamoDB_20120810.BatchWriteItem"], ddb_act::BATCH_WRITE_ITEM,
        Write, Data, CachedDataPlane, RequestItems,
        keys: Base(leading_keys::extract_batch_write_keys), val: validate_batch_write_item_sizes,
        dispatch: |c, b| batch::handle_batch_write(b, c.executor, c.admission);
    TransactGetItems = 12, &["DynamoDB_20120810.TransactGetItems"], ddb_act::TRANSACT_GET_ITEMS,
        Read, Data, CachedDataPlane, TransactGetItems,
        keys: Base(leading_keys::extract_transact_get_keys),
        dispatch: |c, b| transact_get::handle_transact_get(b, c.executor, c.admission);
    TransactWriteItems = 13, &["DynamoDB_20120810.TransactWriteItems"], ddb_act::TRANSACT_WRITE_ITEMS,
        Write, Data, CachedDataPlane, TransactWriteItems,
        keys: Base(leading_keys::extract_transact_write_keys), val: validate_transact_write_item_sizes,
        dispatch: |c, b| transact::handle_transact_write(b, c.executor, c.coordinator, c.admission);
    QueryVectors = 14, &["GamjaVector_20260101.QueryVectors"], vec_act::QUERY_VECTORS,
        Read, Data, CachedDataPlane, Search(SearchMode::Dense),
        dispatch: pipeline::dense;
    CompactVectors = 15, &["GamjaVector_20260101.CompactVectors"], vec_act::COMPACT_VECTORS,
        Write, Control, LiveControlPlane, SingleTableName,
        dispatch: |c, b| handle_target_compact_vectors(b, c.executor, c.vector_backend);
    HybridSearch = 16, &["GamjaVector_20260101.HybridSearch", "GamjaVector_20250101.HybridSearch"], vec_act::HYBRID_SEARCH,
        Read, Data, CachedDataPlane, Search(SearchMode::Hybrid),
        dispatch: pipeline::hybrid;
    MultiVectorSearch = 17, &["GamjaVector_20260101.MultiVectorSearch", "GamjaVector_20250101.MultiVectorSearch"], vec_act::MULTI_VECTOR_SEARCH,
        Read, Data, CachedDataPlane, Search(SearchMode::MultiVec),
        dispatch: pipeline::multivec;
    UpdateTable = 18, &["DynamoDB_20120810.UpdateTable"], ddb_act::UPDATE_TABLE,
        Write, Control, LiveControlPlane, SingleTableName,
        stack: |body, _, _| Ok(Effect::Stream(super::decode_update_table(body)?.1)),
        dispatch: |c, b| handle_update_table(b, c.control, c.executor);
    ListStreams = 19, &["DynamoDBStreams_20120810.ListStreams"], ddb_act::LIST_STREAMS,
        Read, Data, CachedDataPlane, Stream(List),
        dispatch: |c, b| dispatch_stream(c, b, handle_list_streams);
    DescribeStream = 20, &["DynamoDBStreams_20120810.DescribeStream"], ddb_act::DESCRIBE_STREAM,
        Read, Data, CachedDataPlane, Stream(StreamArn),
        dispatch: |c, b| dispatch_stream(c, b, handle_describe_stream);
    GetShardIterator = 21, &["DynamoDBStreams_20120810.GetShardIterator"], ddb_act::GET_SHARD_ITERATOR,
        Read, Data, CachedDataPlane, Stream(StreamArn),
        dispatch: |c, b| dispatch_stream(c, b, handle_get_shard_iterator);
    GetRecords = 22, &["DynamoDBStreams_20120810.GetRecords"], ddb_act::GET_RECORDS,
        Read, Data, CachedDataPlane, Stream(ShardIterator),
        dispatch: |c, b| dispatch_stream(c, b, handle_get_records);
}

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
    let mut i = 0;
    while i < TABLE_OP_SPECS.len() {
        assert!(!TABLE_OP_SPECS[i].targets.is_empty());
        assert!(!TABLE_OP_SPECS[i].iam_action.is_empty());
        i += 1;
    }
};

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
