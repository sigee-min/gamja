//! Shared `gamja-rdb` distributed MVCC SQL contracts, SQLSTATE errors, wire DTOs,
//! `RdbPort` trait, and `GJRDB1` BLAKE3-sealed binary RPC codec.

pub mod bytea_text;
pub mod codec;
pub mod copy;
pub mod data_api;
pub mod decimal_text;
pub mod error;
pub mod jsonb_text;
pub mod numeric_text;
pub mod ports;
pub mod scram;
pub mod sql_token;
pub mod types;
pub mod vector_text;

pub use crate::sql_value::parse_uuid;
pub use bytea_text::parse_bytea_text;
pub use codec::{
    MAX_RDB_WIRE_FRAME_BYTES, RDB_WIRE_MAGIC, apply_rdb_result_cap, decode_rdb_request,
    decode_rdb_response, encode_rdb_request_ref, encode_rdb_response,
    rdb_query_result_envelope_bytes, rdb_query_result_frame_bytes,
    rdb_query_result_prefix_frame_bytes, rdb_row_encoded_bytes, rdb_row_values_iter_encoded_bytes,
};
pub use data_api::{
    AMZN_ERROR_TYPE, AwsArrayValue, AwsField, BatchExecuteStatementRequest,
    BatchExecuteStatementResponse, BeginTransactionRequest, BeginTransactionResponse,
    ColumnMetadata, CommitTransactionRequest, CommitTransactionResponse, DataApiErrorKind,
    ExecuteStatementRequest, ExecuteStatementResponse, RollbackTransactionRequest,
    RollbackTransactionResponse, SqlParameter, UpdateResult, parse_sqlstate_prefix,
};
pub use decimal_text::{invalid_numeric, parse_decimal, parse_numeric_text};
pub use error::{RdbError, RdbErrorCode, RdbResult};
pub use jsonb_text::{parse_jsonb_binary, validate_jsonb};
pub use numeric_text::{
    check_float_range, parse_float4_text, parse_float8_text, parse_int2_text, parse_int4_text,
    parse_int8_text,
};
pub use ports::{RdbFuture, RdbPort};
pub use scram::{
    SCRAM_ITERATIONS, ScramServerFirst, ScramVerifier, hash_scram_sha256,
    hash_scram_sha256_with_salt,
};
pub use types::{
    MAX_RDB_RESULT_CAP_BYTES, MAX_RDB_RESULT_CAP_ROWS, RdbBatchExecuteResp, RdbBeginTxResp,
    RdbColumnMeta, RdbColumnType, RdbCommandTag, RdbCopyOutResp, RdbDescribeResp,
    RdbIsolationLevel, RdbOutboxMessage, RdbQueryResult, RdbRequest, RdbRequestRef, RdbResponse,
    RdbResultCap, RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
    parse_timestamp_text,
};
pub use vector_text::parse_vector_text;

pub const PATH_RDB_EXECUTE: &str = "/v1/rdb/execute";
pub const PATH_RDB_DESCRIBE: &str = "/v1/rdb/describe";
pub const PATH_RDB_BATCH: &str = "/v1/rdb/batch";
pub const PATH_RDB_BEGIN: &str = "/v1/rdb/begin";
pub const PATH_RDB_COMMIT: &str = "/v1/rdb/commit";
pub const PATH_RDB_ROLLBACK: &str = "/v1/rdb/rollback";
pub const PATH_RDB_COPY_IN: &str = "/v1/rdb/copy_in";
pub const PATH_RDB_COPY_OUT: &str = "/v1/rdb/copy_out";
pub const PATH_RDB_ROLE_INFO: &str = "/v1/rdb/role_info";
