//! Shared contracts for Gamja's DynamoDB-compatible distributed Table + Vector engine.
//!
//! Pure POD domain schemas, canonical key ordering, bounded expressions/DTOs, hexagonal
//! ports, and compact `GJTB01` binary wire codecs. Zero `volume`, `pool`, or HTTP runtime
//! dependencies cross this boundary.

mod rag_binding;
pub use rag_binding::{RagBinding, RagGeneration};
pub mod batch_read;
#[cfg(feature = "object")]
pub mod branch_rpc;
pub mod codec;
pub mod conflict;
pub mod ddl_publication;
pub mod decision;
pub mod denial;
mod dto;
mod dto_gsi;
mod dto_hybrid;
pub mod expr;
mod id_authority;
mod id_catalog;
pub mod item;
pub mod json_codec;
mod key_cond;
pub mod kv_branch;
pub mod kv_retirement;
pub mod merge;
mod number;
pub mod order_key;
mod partition;
pub mod platform_client;
pub mod platform_specs;
pub mod ports;
pub mod schema;
pub mod telemetry {
    pub use crate::ops::table_telemetry::TableTelemetrySummary;
}
pub mod tkv1;

/// 4-byte binary framing magic for Tier 1 Approval Journal `TKV1` table KV batches.
pub const TKV1_MAGIC: &[u8; 4] = &model::binary::Magic::TableKvMutation.as_4();

pub use crate::storage::TABLE_KEY_PREFIX;

pub const ROW_TAG: &[u8] = b"/row/";
pub const TABLE_META_TAG: &[u8] = b"/meta/";
pub const TABLE_NAMES_META_TAG: &[u8] = b"table_names/";
pub const TABLE_SCHEMA_META_TAG: &[u8] = b"schema";

#[inline]
pub(crate) fn invalid(msg: &'static str) -> model::Error {
    model::Error::InvalidArgument(msg.into())
}

#[inline]
pub(crate) fn ensure(ok: bool, msg: &'static str) -> model::Result<()> {
    if ok { Ok(()) } else { Err(invalid(msg)) }
}

pub fn is_stored_row(key: &[u8]) -> bool {
    key.strip_prefix(TABLE_KEY_PREFIX)
        .and_then(|k| k.get(size_of::<u64>()..))
        .is_some_and(|k| k.starts_with(ROW_TAG))
}

/// Canonical `\x82tbl/<table_id_be>/meta/schema` storage key.
pub fn table_schema_meta_key(table_id: TableId) -> model::Result<Vec<u8>> {
    table_id.validate()?;
    let mut out = Vec::with_capacity(
        TABLE_KEY_PREFIX.len()
            + size_of::<u64>()
            + TABLE_META_TAG.len()
            + TABLE_SCHEMA_META_TAG.len(),
    );
    out.extend_from_slice(TABLE_KEY_PREFIX);
    out.extend_from_slice(&table_id.get().to_be_bytes());
    out.extend_from_slice(TABLE_META_TAG);
    out.extend_from_slice(TABLE_SCHEMA_META_TAG);
    Ok(out)
}

/// Canonical `\x82tbl/<0u64_be>/meta/table_names/<name>` storage key.
pub fn global_table_name_meta_key(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        TABLE_KEY_PREFIX.len()
            + size_of::<u64>()
            + TABLE_META_TAG.len()
            + TABLE_NAMES_META_TAG.len()
            + name.len(),
    );
    out.extend_from_slice(TABLE_KEY_PREFIX);
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(TABLE_META_TAG);
    out.extend_from_slice(TABLE_NAMES_META_TAG);
    out.extend_from_slice(name.as_bytes());
    out
}

#[cfg(feature = "object")]
pub use branch_rpc::{
    BranchGsiData, BranchGsiOp, BranchGsiPin, BranchGsiReply, BranchGsiRequest, BranchRpcError,
    BranchTableRpcReq, BranchTableRpcReqRef, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL,
    decode_branch_table_rpc_req, decode_branch_table_rpc_resp, encode_branch_table_rpc_req,
    encode_branch_table_rpc_resp,
};
pub use codec::{
    MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES, TABLE_WIRE_MAGIC, TableRpcRequest,
    TableRpcResponse, decode_attribute_value, decode_attribute_value_with_limit,
    decode_ensure_platform_tables_reply, decode_ensure_platform_tables_request,
    decode_partition_directory, decode_partition_range, decode_platform_rpc_request,
    decode_platform_rpc_response, decode_rpc_request, decode_rpc_response, decode_table_schema,
    decode_transact_action, decode_transact_action_with_limit, encode_attribute_value,
    encode_ensure_platform_tables_reply, encode_ensure_platform_tables_request, encode_item_into,
    encode_item_into_with_limit, encode_partition_directory, encode_partition_range,
    encode_platform_rpc_request, encode_platform_rpc_response, encode_rpc_request,
    encode_rpc_response, encode_table_schema, encode_transact_action_into,
    encode_transact_action_into_with_limit, encoded_cdc_record_wire_bytes, hash_transact_write_req,
    hash_transact_write_req_with_limit,
};
pub use conflict::{
    ConditionCheck, PARTITION_OUT_OF_SPLIT_RANGE, TABLE_ID_CONFLICT, TableConflict,
    TableConflictReason, branch_not_active, directory_epoch_mismatch_message,
    is_partition_moved_error, is_table_id_conflict, partition_out_of_split_range,
    split_fence_token_mismatch_error, table_id_conflict, table_id_exists_message,
    table_name_exists_message,
};
pub use dto::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchGetTableKeys,
    BatchWriteOp, BatchWriteReq, BatchWriteResp, BatchWriteTableOps, CdcEventKind,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, MAX_BATCH_GET_ITEMS,
    MAX_BATCH_WRITE_ITEMS, MAX_CDC_POLL_LIMIT, MAX_REQ_TOKEN_BYTES, MAX_TRANSACT_WRITE_ITEMS,
    MAX_VECTOR_NPROBE, MAX_VECTOR_OVERSAMPLE, MAX_VECTOR_TOP_K, PollCdcReq, PollCdcResp,
    PrepareTransactReq, PrepareTransactResp, TableBranchContext, TableMetricsSnapshot,
    TableStreamRecord, TransactId, TransactWriteAction, TransactWriteReq, TransactWriteResp,
    VectorQueryReq, VectorQueryResp, VectorSearchHit,
};
pub use dto_gsi::{
    ApplyGsiBatchReq, GsiMutation, MAX_GSI_MUTATIONS_PER_BATCH, SPLIT_GSI_PAGE, SplitGsiAction,
    SplitGsiReply, SplitGsiRequest, SplitPosting,
};
pub use dto_hybrid::{
    ExecutionPath, FusionStrategy, HybridQueryReq, HybridQueryResp, HybridScoredItem,
    MAX_HYBRID_EF_SEARCH, MAX_PAYLOAD_LIST_LEN, MAX_PAYLOAD_PREDICATE_DEPTH, MAX_PAYLOAD_STR_BYTES,
    MAX_RRF_K, MAX_TEXT_QUERY_BYTES, MultiVectorQueryReq, MultiVectorQueryResp, PayloadPredicate,
    PayloadValue, QueryPlanInfo, ScoredTableItem,
};
pub use expr::{
    ConditionExpr, DeleteItemReq, DeleteItemResp, FilterExpr, GetItemReq, GetItemResp,
    KeyCondition, MAX_EXPR_ATTR_NAMES, MAX_EXPR_ATTR_VALUES, MAX_EXPR_BYTES, MAX_EXPR_DEPTH,
    MAX_QUERY_LIMIT, MAX_SCAN_SEGMENTS, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues,
    ScanReq, ScanResp, UpdateExpr, UpdateItemReq, UpdateItemResp,
};
pub use id_authority::{
    EmbeddedTableIdCatalog, LocalTableIds, TableIdAuthorityPort, UnreachableTableIdAuthority,
};
pub use id_catalog::{
    MAX_PLATFORM_TABLE_IDS, PlatformTableIdRecord, PlatformTableIdRecordV1, TableIdCatalog,
    TableIdReservation, USER_TABLE_ID_BASE,
};
pub use item::{
    AttributeValue, Item, KeyScalar, MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN,
    MAX_ITEM_ATTR_NAME_BYTES, MAX_ITEM_BYTES, MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS,
    MAX_NUMBER_EXPONENT, MAX_NUMBER_STR_BYTES, MAX_PARTITION_KEY_BYTES, MAX_PLATFORM_ITEM_BYTES,
    MAX_SORT_KEY_BYTES, MAX_SPARSE_TERMS, TableKey, cmp_number_str, encode_canonical_number,
    validate_item, validate_item_with_limit, validated_item_bytes,
};
pub use key_cond::extract_key_condition_pk_value_token;
pub use order_key::{encode_escaped_bytes, ordered_f64, ordered_i64};
pub use partition::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, ReplicaGroupId, SplitPurgePage,
    SplitPurgeReq, SplitSealReq, SplitSealRole, gsi_partition_index,
};
pub use platform_client::PlatformTableClient;
pub use ports::{
    PartitionDirectoryPort, PlatformTableEnsurePort, StreamConsumerPort, TableDdlPort, TablePort,
    TableScanPort, TableSchemaAuthority, VectorSearchPort,
};
pub use schema::{
    AttributeType, DistanceMetric, EnsurePlatformTableSpec, EnsurePlatformTablesReply,
    EnsurePlatformTablesRequest, EnsuredPlatformTable, GlobalSecondaryIndex, KeyAttribute,
    KeySchema, LocalSecondaryIndex, MAX_BOUNDARY_BYTES, MAX_ENSURE_PLATFORM_TABLES,
    MAX_GENERATION_FINGERPRINT_BYTES, MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE,
    MAX_MULTI_VECTOR_DIMENSION, MAX_MULTIVEC_IDX, MAX_PARTITIONS_PER_TABLE, MAX_PAYLOAD_IDX,
    MAX_PROJECTION_ATTRS, MAX_SCHEMA_ATTR_NAME_BYTES, MAX_SPARSE_IDX, MAX_STREAM_GENERATIONS,
    MAX_TABLE_NAME_BYTES, MAX_VECTOR_DIMENSION, MAX_VECTOR_IDX, MAX_VECTOR_NLIST,
    MultiVectorIndexSpec, PLATFORM_TABLE_PREFIX, PayloadFieldType, PayloadIndexSpec,
    PlatformService, Projection, ProvisionedThroughput, QuantizationKind, SparseIndexSpec,
    SparseMetric, SparseTokenizerMode, StreamGeneration, StreamSpecification, StreamViewType,
    TABLE_GENERATION_MAGIC, TableGeneration, TableHistoryClass, TableId, TableName, TableOwnership,
    TableSchema, TableSchemaUpdate, TableSpec, TtlSpec, VectorCompression, VectorIndexSpec,
    allocate_table_incarnation, format_stream_label, is_platform_table_name, platform_table_arn,
    require_branchable_table_target, validate_platform_table_name, validate_table_selector,
    validate_table_selector_str,
};
pub use telemetry::TableTelemetrySummary;
pub use tkv1::{
    OwnedTableKvOp, TKV1_OP_DELETE, TKV1_OP_PUT, TableKvOp, Tkv1Limits, decode_tkv1_ops,
    decode_tkv1_owned, decode_tkv1_with, encode_tkv1_ops, encode_tkv1_owned, is_auto_rag_kv_key,
};

macro_rules! table_schema_drifts {
    ( $( $var:ident => $ctor:ident => $msg:literal; )* ) => {
        /// Canonical table schema-drift reason shared by producers and consumers.
        ///
        /// Every sentinel is byte-identical to its existing wire text so peers on the
        /// current protocol stay recognized without changing wire encoding.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TableSchemaDrift {
            /// Table or directory entry was not found (`Error::NotFound`).
            TableNotFound,
            $( $var, )*
            /// Schema incarnation fence disagrees with the active table incarnation.
            IncarnationMismatch,
        }

        impl TableSchemaDrift {
            $( pub fn $ctor() -> model::Error { invalid($msg) } )*

            /// Classify `err` using typed variants first, then exact wire-text recognition.
            pub fn classify(err: &model::Error) -> Option<Self> {
                match err {
                    model::Error::NotFound => Some(Self::TableNotFound),
                    model::Error::InvalidArgument(msg) => match msg.as_ref() {
                        $( $msg => Some(Self::$var), )*
                        _ => None,
                    },
                    model::Error::Conflict(msg) => {
                        is_incarnation_mismatch_message(msg).then_some(Self::IncarnationMismatch)
                    }
                    _ => None,
                }
            }
        }
    };
}

table_schema_drifts! {
    ItemMissingPartitionKey => item_missing_partition_key => "item missing partition key";
    ItemMissingSortKey => item_missing_sort_key => "item missing sort key";
    PartitionKeyTypeMismatch => partition_key_type_mismatch => "partition key scalar type does not match table schema";
    UnexpectedSortKey => unexpected_sort_key => "sort key provided for table without sort key";
    MissingSortKey => missing_sort_key => "missing sort key for table with sort key schema";
    SortKeyTypeMismatch => sort_key_type_mismatch => "sort key scalar type does not match table schema";
    VectorIndexNotFound => vector_index_not_found => "vector index not found in table";
    SparseIndexNotFound => sparse_index_not_found => "sparse index not found in table";
    MultiVectorIndexNotFound => multi_vector_index_not_found => "multi-vector index not found in table";
}

impl TableSchemaDrift {
    /// Canonical `Error::Conflict` for a schema incarnation fence mismatch.
    pub fn incarnation_mismatch(
        table_name: &str,
        table_id: TableId,
        expected: u64,
        actual: u64,
    ) -> model::Error {
        model::Error::Conflict(
            format!(
                "table '{table_name}' ({}) schema mismatch: expected incarnation {expected:#018x}, got {actual:#018x}",
                table_id.0
            )
            .into(),
        )
    }
}

/// Returns `true` when `err` indicates the caller's cached table schema or directory is stale.
pub fn is_schema_stale_error(err: &model::Error) -> bool {
    TableSchemaDrift::classify(err).is_some()
}

fn is_incarnation_mismatch_message(msg: &str) -> bool {
    let Some(rest) = msg.strip_prefix("table '") else {
        return false;
    };
    let Some((name, rest)) = rest.rsplit_once("' (") else {
        return false;
    };
    let Some((id, rest)) = rest.split_once(") schema mismatch: expected incarnation ") else {
        return false;
    };
    let Some((expected, actual)) = rest.split_once(", got ") else {
        return false;
    };
    let is_hex16 = |s: &str| {
        s.strip_prefix("0x").is_some_and(|h| {
            h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    !name.is_empty()
        && !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_digit())
        && is_hex16(expected)
        && is_hex16(actual)
}

#[cfg(test)]
mod schema_drift_tests {
    use super::*;
    use model::Error;

    #[test]
    fn classifies_every_drift_variant_and_preserves_wire_text() {
        let cases = [
            (TableSchemaDrift::TableNotFound, Error::NotFound, None),
            (
                TableSchemaDrift::ItemMissingPartitionKey,
                TableSchemaDrift::item_missing_partition_key(),
                Some("item missing partition key"),
            ),
            (
                TableSchemaDrift::ItemMissingSortKey,
                TableSchemaDrift::item_missing_sort_key(),
                Some("item missing sort key"),
            ),
            (
                TableSchemaDrift::PartitionKeyTypeMismatch,
                TableSchemaDrift::partition_key_type_mismatch(),
                Some("partition key scalar type does not match table schema"),
            ),
            (
                TableSchemaDrift::UnexpectedSortKey,
                TableSchemaDrift::unexpected_sort_key(),
                Some("sort key provided for table without sort key"),
            ),
            (
                TableSchemaDrift::MissingSortKey,
                TableSchemaDrift::missing_sort_key(),
                Some("missing sort key for table with sort key schema"),
            ),
            (
                TableSchemaDrift::SortKeyTypeMismatch,
                TableSchemaDrift::sort_key_type_mismatch(),
                Some("sort key scalar type does not match table schema"),
            ),
            (
                TableSchemaDrift::VectorIndexNotFound,
                TableSchemaDrift::vector_index_not_found(),
                Some("vector index not found in table"),
            ),
            (
                TableSchemaDrift::SparseIndexNotFound,
                TableSchemaDrift::sparse_index_not_found(),
                Some("sparse index not found in table"),
            ),
            (
                TableSchemaDrift::MultiVectorIndexNotFound,
                TableSchemaDrift::multi_vector_index_not_found(),
                Some("multi-vector index not found in table"),
            ),
            (
                TableSchemaDrift::IncarnationMismatch,
                TableSchemaDrift::incarnation_mismatch("orders", TableId(7), 0, u64::MAX),
                None,
            ),
            (
                TableSchemaDrift::IncarnationMismatch,
                TableSchemaDrift::incarnation_mismatch("a' (b", TableId(42), 0x1234, 0xabcd),
                None,
            ),
        ];

        for (expected_drift, err, expected_msg) in cases {
            assert_eq!(TableSchemaDrift::classify(&err), Some(expected_drift));
            assert!(is_schema_stale_error(&err));
            if let Some(msg) = expected_msg {
                assert!(matches!(err, Error::InvalidArgument(ref s) if s.as_ref() == msg));
            }
        }
        assert_eq!(
            TableSchemaDrift::incarnation_mismatch("orders", TableId(7), 1, 2).to_string(),
            Error::Conflict(
                "table 'orders' (7) schema mismatch: expected incarnation 0x0000000000000001, got 0x0000000000000002"
                    .into()
            )
            .to_string()
        );
    }

    #[test]
    fn rejects_lookalike_and_non_drift_errors() {
        let non_drift = [
            Error::InvalidArgument("invalid authz manifest schema: version mismatch".into()),
            Error::InvalidArgument("payload value type mismatch against field schema".into()),
            Error::InvalidArgument(
                "tuple value count does not match table schema column count".into(),
            ),
            Error::InvalidArgument("wrapped: item missing partition key".into()),
            Error::InvalidArgument("item missing partition key (extra)".into()),
            Error::Conflict("control-plane schema epoch mismatch".into()),
            Error::Conflict(
                "table 'orders' (7) schema mismatch: expected incarnation 0x1, got 0x2".into(),
            ),
            Error::Conflict(
                "table '' (7) schema mismatch: expected incarnation 0x0000000000000001, got 0x0000000000000002"
                    .into(),
            ),
            Error::Conflict(
                "table 'orders' (abc) schema mismatch: expected incarnation 0x0000000000000001, got 0x0000000000000002"
                    .into(),
            ),
            Error::Conflict(
                "table 'orders' (7) schema mismatch: expected incarnation 0x000000000000000A, got 0x0000000000000002"
                    .into(),
            ),
            Error::Conflict(
                "table 'orders' (7) schema mismatch: expected incarnation 0x0000000000000001, got 0x0000000000000002 extra"
                    .into(),
            ),
            Error::Conflict(
                "table 'orders' (7) is not in the authorized schema fence set".into(),
            ),
            Error::Conflict("table schema changed after preparation".into()),
            Error::Conflict("table schema changed before write".into()),
            Error::OutcomeUnknown("timeout".into()),
            Error::Corruption("corrupt".into()),
        ];

        for err in non_drift {
            assert_eq!(TableSchemaDrift::classify(&err), None, "err={err:?}");
            assert!(!is_schema_stale_error(&err), "err={err:?}");
        }
    }
}
