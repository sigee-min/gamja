//! Single keyed gateway operation registry deriving [`TargetOp`], [`TABLE_OP_SPECS`],
//! exhaustive O(1) target/op lookup, plane/freshness/stream/key classification, and
//! zero-allocation item-size validation.

use super::{
    AccessMode, TableOpSpec, TableScope, batch, handle_create_table, handle_delete_table,
    handle_describe_table, handle_list_tables, handle_update_table, item, scan, transact,
    transact_get,
};
use crate::table::{
    error::{DynamoError, DynamoErrorCode},
    leading_keys,
    streams::{
        handle_describe_stream, handle_get_records, handle_get_shard_iterator, handle_list_streams,
    },
    vector::{dispatch_search, handle_target_compact_vectors},
};
use contracts::{
    iam_actions::{dynamodb as ddb_act, gamjavector as vec_act},
    table::{
        HybridQueryReq, MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN, MAX_ITEM_ATTR_NAME_BYTES,
        MAX_ITEM_BYTES, MultiVectorQueryReq, VectorQueryReq,
    },
};
use gateway_kit::plane::PlaneClass;
use serde_json::Value;

macro_rules! opt_val {
    ($v:expr) => {
        Some($v)
    };
    () => {
        None
    };
}

macro_rules! opt_bool {
    ($v:expr) => {
        $v
    };
    () => {
        false
    };
}

macro_rules! define_table_ops {
    ($(
        $variant:ident {
            targets: [$($target:literal),+ $(,)?],
            iam: $iam:expr,
            mode: $mode:ident,
            plane: $plane:ident,
            scope: $scope:ident,
            $( max_bytes: $max_bytes:expr, )?
            $( validate_items: $val_items:expr, )?
            $( leading_keys: $lead_keys:expr, )?
            $( branch_keys: $branch_keys:expr, )?
            $( stream: $is_stream:expr, )?
            dispatch: |$ctx:ident, $body:ident| $handler:expr,
        }
    ),+ $(,)?) => {
        /// Canonical operation identifier derived from the single keyed gateway op table.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum TargetOp {
            $( $variant, )+
        }

        #[allow(non_upper_case_globals)]
        mod op_consts {
            use super::*;
            $(
                pub(super) const $variant: TableOpSpec = TableOpSpec {
                    op: TargetOp::$variant,
                    targets: &[$($target),+],
                    iam_action: $iam,
                    access_mode: AccessMode::$mode,
                    plane: PlaneClass::$plane,
                    table_scope: TableScope::$scope,
                    is_stream: opt_bool!($($is_stream)?),
                    branch_leading_keys: opt_bool!($($branch_keys)?),
                    max_item_bytes: opt_val!($($max_bytes)?),
                    validate_items: opt_val!($($val_items)?),
                    leading_keys: opt_val!($($lead_keys)?),
                    dispatch: |$ctx, $body| $handler,
                };
            )+
        }

        /// Exhaustive registry of every DynamoDB JSON 1.0, Streams, and GamjaVector operation.
        pub const TABLE_OP_SPECS: &[TableOpSpec] = &[$( op_consts::$variant ),+];

        impl TableOpSpec {
            /// Parse a strict PascalCase `X-Amz-Target` header in O(1) with compile-time uniqueness.
            pub fn parse(target: &str) -> Result<&'static Self, DynamoError> {
                match target {
                    $( $($target)|+ => Ok(&op_consts::$variant), )+
                    _ => Err(DynamoError::validation(format!(
                        "unsupported X-Amz-Target '{target}'"
                    ))),
                }
            }

            /// Return the canonical [`TableOpSpec`] for a [`TargetOp`] via exhaustive match.
            pub const fn for_op(op: TargetOp) -> &'static Self {
                match op {
                    $( TargetOp::$variant => &op_consts::$variant, )+
                }
            }
        }
    };
}

define_table_ops! {
    CreateTable {
        targets: ["DynamoDB_20120810.CreateTable"],
        iam: ddb_act::CREATE_TABLE, mode: Write, plane: Control, scope: SingleTableName,
        dispatch: |ctx, body| handle_create_table(body, ctx.control, ctx.caller_namespace),
    },
    DescribeTable {
        targets: ["DynamoDB_20120810.DescribeTable"],
        iam: ddb_act::DESCRIBE_TABLE, mode: Read, plane: Control, scope: SingleTableName,
        dispatch: |ctx, body| handle_describe_table(body, ctx.control, ctx.executor),
    },
    ListTables {
        targets: ["DynamoDB_20120810.ListTables"],
        iam: ddb_act::LIST_TABLES, mode: Read, plane: Control, scope: None,
        dispatch: |ctx, body| handle_list_tables(body, ctx.control),
    },
    DeleteTable {
        targets: ["DynamoDB_20120810.DeleteTable"],
        iam: ddb_act::DELETE_TABLE, mode: Write, plane: Control, scope: SingleTableName,
        dispatch: |ctx, body| handle_delete_table(body, ctx.control, ctx.executor, ctx.admission),
    },
    PutItem {
        targets: ["DynamoDB_20120810.PutItem"],
        iam: ddb_act::PUT_ITEM, mode: Write, plane: Data, scope: SingleTableName,
        max_bytes: MAX_ITEM_BYTES, validate_items: validate_put_item_size,
        leading_keys: leading_keys::extract_put_keys, branch_keys: true,
        dispatch: |ctx, body| item::handle_put_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    GetItem {
        targets: ["DynamoDB_20120810.GetItem"],
        iam: ddb_act::GET_ITEM, mode: Read, plane: Data, scope: SingleTableName,
        leading_keys: leading_keys::extract_key_attr_pk, branch_keys: true,
        dispatch: |ctx, body| item::handle_get_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    UpdateItem {
        targets: ["DynamoDB_20120810.UpdateItem"],
        iam: ddb_act::UPDATE_ITEM, mode: Write, plane: Data, scope: SingleTableName,
        max_bytes: MAX_ITEM_BYTES, validate_items: validate_expr_values_size,
        leading_keys: leading_keys::extract_key_attr_pk, branch_keys: true,
        dispatch: |ctx, body| item::handle_update_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    DeleteItem {
        targets: ["DynamoDB_20120810.DeleteItem"],
        iam: ddb_act::DELETE_ITEM, mode: Write, plane: Data, scope: SingleTableName,
        leading_keys: leading_keys::extract_key_attr_pk, branch_keys: true,
        dispatch: |ctx, body| item::handle_delete_item(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    Query {
        targets: ["DynamoDB_20120810.Query"],
        iam: ddb_act::QUERY, mode: Read, plane: Data, scope: SingleTableName,
        leading_keys: leading_keys::extract_query_op_keys, branch_keys: true,
        dispatch: |ctx, body| item::handle_query(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    Scan {
        targets: ["DynamoDB_20120810.Scan"],
        iam: ddb_act::SCAN, mode: Read, plane: Data, scope: SingleTableName,
        dispatch: |ctx, body| scan::handle_scan(body, ctx.branch_ctx, ctx.executor, ctx.admission),
    },
    BatchGetItem {
        targets: ["DynamoDB_20120810.BatchGetItem"],
        iam: ddb_act::BATCH_GET_ITEM, mode: Read, plane: Data, scope: RequestItems,
        leading_keys: leading_keys::extract_batch_get_keys,
        dispatch: |ctx, body| batch::handle_batch_get(body, ctx.executor, ctx.admission),
    },
    BatchWriteItem {
        targets: ["DynamoDB_20120810.BatchWriteItem"],
        iam: ddb_act::BATCH_WRITE_ITEM, mode: Write, plane: Data, scope: RequestItems,
        max_bytes: MAX_ITEM_BYTES, validate_items: validate_batch_write_item_sizes,
        leading_keys: leading_keys::extract_batch_write_keys,
        dispatch: |ctx, body| batch::handle_batch_write(body, ctx.executor, ctx.admission),
    },
    TransactGetItems {
        targets: ["DynamoDB_20120810.TransactGetItems"],
        iam: ddb_act::TRANSACT_GET_ITEMS, mode: Read, plane: Data, scope: TransactGetItems,
        leading_keys: leading_keys::extract_transact_get_keys,
        dispatch: |ctx, body| transact_get::handle_transact_get(body, ctx.executor, ctx.admission),
    },
    TransactWriteItems {
        targets: ["DynamoDB_20120810.TransactWriteItems"],
        iam: ddb_act::TRANSACT_WRITE_ITEMS, mode: Write, plane: Data, scope: TransactWriteItems,
        max_bytes: MAX_ITEM_BYTES, validate_items: validate_transact_write_item_sizes,
        leading_keys: leading_keys::extract_transact_write_keys,
        dispatch: |ctx, body| transact::handle_transact_write(body, ctx.executor, ctx.coordinator, ctx.admission),
    },
    QueryVectors {
        targets: ["GamjaVector_20260101.QueryVectors"],
        iam: vec_act::QUERY_VECTORS, mode: Read, plane: Data, scope: SingleTableName,
        dispatch: |ctx, body| dispatch_search::<VectorQueryReq>(body, ctx.branch_ctx, ctx.executor, ctx.vector_backend, ctx.admission),
    },
    CompactVectors {
        targets: ["GamjaVector_20260101.CompactVectors"],
        iam: vec_act::COMPACT_VECTORS, mode: Write, plane: Control, scope: SingleTableName,
        dispatch: |ctx, body| handle_target_compact_vectors(body, ctx.executor, ctx.vector_backend),
    },
    HybridSearch {
        targets: ["GamjaVector_20260101.HybridSearch", "GamjaVector_20250101.HybridSearch"],
        iam: vec_act::HYBRID_SEARCH, mode: Read, plane: Data, scope: SingleTableName,
        dispatch: |ctx, body| dispatch_search::<HybridQueryReq>(body, ctx.branch_ctx, ctx.executor, ctx.vector_backend, ctx.admission),
    },
    MultiVectorSearch {
        targets: ["GamjaVector_20260101.MultiVectorSearch", "GamjaVector_20250101.MultiVectorSearch"],
        iam: vec_act::MULTI_VECTOR_SEARCH, mode: Read, plane: Data, scope: SingleTableName,
        dispatch: |ctx, body| dispatch_search::<MultiVectorQueryReq>(body, ctx.branch_ctx, ctx.executor, ctx.vector_backend, ctx.admission),
    },
    UpdateTable {
        targets: ["DynamoDB_20120810.UpdateTable"],
        iam: ddb_act::UPDATE_TABLE, mode: Write, plane: Control, scope: SingleTableName,
        dispatch: |ctx, body| handle_update_table(body, ctx.control, ctx.executor),
    },
    ListStreams {
        targets: ["DynamoDBStreams_20120810.ListStreams"],
        iam: ddb_act::LIST_STREAMS, mode: Read, plane: Data, scope: None, stream: true,
        dispatch: |ctx, body| dispatch_stream(ctx, body, handle_list_streams),
    },
    DescribeStream {
        targets: ["DynamoDBStreams_20120810.DescribeStream"],
        iam: ddb_act::DESCRIBE_STREAM, mode: Read, plane: Data, scope: None, stream: true,
        dispatch: |ctx, body| dispatch_stream(ctx, body, handle_describe_stream),
    },
    GetShardIterator {
        targets: ["DynamoDBStreams_20120810.GetShardIterator"],
        iam: ddb_act::GET_SHARD_ITERATOR, mode: Read, plane: Data, scope: None, stream: true,
        dispatch: |ctx, body| dispatch_stream(ctx, body, handle_get_shard_iterator),
    },
    GetRecords {
        targets: ["DynamoDBStreams_20120810.GetRecords"],
        iam: ddb_act::GET_RECORDS, mode: Read, plane: Data, scope: None, stream: true,
        dispatch: |ctx, body| dispatch_stream(ctx, body, handle_get_records),
    },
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
        assert!(
            TABLE_OP_SPECS[i].max_item_bytes.is_some()
                == TABLE_OP_SPECS[i].validate_items.is_some()
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::mapper::{AccessMode, inspect_target_auth};
    use gateway_kit::sigv4::VerificationFreshness;
    use std::collections::BTreeSet;

    #[test]
    fn table_op_registry_is_complete_unique_and_rejects_unsupported_combinations() {
        assert_eq!(TABLE_OP_SPECS.len(), 23);
        let mut seen_targets = BTreeSet::new();
        let mut seen_actions = BTreeSet::new();
        for spec in TABLE_OP_SPECS {
            assert!(
                seen_actions.insert(spec.iam_action),
                "duplicate IAM action {}",
                spec.iam_action
            );
            assert_eq!(TableOpSpec::for_op(spec.op).op, spec.op);
            for &target in spec.targets {
                assert!(
                    seen_targets.insert(target),
                    "duplicate X-Amz-Target {target}"
                );
                assert_eq!(TableOpSpec::parse(target).unwrap().op, spec.op);
            }
            let expected_freshness = match (spec.plane, spec.access_mode) {
                (PlaneClass::Control, AccessMode::Write) => VerificationFreshness::LiveControlPlane,
                _ => VerificationFreshness::CachedDataPlane,
            };
            assert_eq!(spec.verification_freshness(), expected_freshness);
        }
        // Explicit many-to-one aliases map to the same operation.
        assert_eq!(
            TableOpSpec::parse("GamjaVector_20260101.HybridSearch")
                .unwrap()
                .op,
            TargetOp::HybridSearch
        );
        assert_eq!(
            TableOpSpec::parse("GamjaVector_20250101.HybridSearch")
                .unwrap()
                .op,
            TargetOp::HybridSearch
        );
        // Independent read/write & plane classification checks.
        assert_eq!(
            TableOpSpec::for_op(TargetOp::PutItem).access_mode,
            AccessMode::Write
        );
        assert_eq!(
            TableOpSpec::for_op(TargetOp::Query).access_mode,
            AccessMode::Read
        );
        assert_eq!(
            TableOpSpec::for_op(TargetOp::CreateTable).plane,
            PlaneClass::Control
        );
        assert_eq!(
            TableOpSpec::for_op(TargetOp::PutItem).plane,
            PlaneClass::Data
        );
        assert!(TableOpSpec::for_op(TargetOp::GetRecords).is_stream);
        assert!(!TableOpSpec::for_op(TargetOp::PutItem).is_stream);

        // Unsupported target and unsupported write+AsOfMs combination are rejected.
        assert!(TableOpSpec::parse("DynamoDB_20120810.NotARealOp").is_err());
        let write_as_of = serde_json::json!({ "TableName": "orders", "AsOfMs": 12345 });
        let err = inspect_target_auth("DynamoDB_20120810.PutItem", &write_as_of).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::ValidationException);
    }
}
