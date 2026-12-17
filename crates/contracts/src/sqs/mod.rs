//! Shared SQS contracts: DTOs, error taxonomy, validation, platform table schemas,
//! `SqsPort`, and `GJSQ01` binary wire codecs.

mod budget_de;
pub mod codec;
pub mod error;
pub mod ports;
mod redrive;
pub mod types;
pub mod validation;

pub use codec::{
    MAX_SQS_DECODED_BYTES, MAX_SQS_WIRE_FRAME_BYTES, ReceiveResponseBudget,
    SQS_WIRE_FRAME_OVERHEAD_BYTES, SQS_WIRE_MAGIC, SqsRpcRequest, SqsRpcResponse,
    decode_rpc_request, decode_rpc_response, decode_rpc_response_with_limit, encode_rpc_request,
    encode_rpc_response, estimate_receive_response_decoded_bytes,
    estimate_sqs_message_decoded_bytes,
};
pub use error::{SqsError, SqsErrorCode, SqsResult};
pub use ports::{SqsFuture, SqsOperation, SqsPort, dispatch_sqs_port};
pub use redrive::{RedriveAllowPolicy, RedrivePolicy};
pub use types::*;
pub use validation::{
    DEFAULT_MAX_MESSAGE_SIZE, DEFAULT_MESSAGE_RETENTION_SECS, DEFAULT_VISIBILITY_TIMEOUT_SECS,
    DURABLE_SEND_DEDUP_LIFETIME_MS, EXTENDED_MAX_MESSAGE_SIZE, FUNCTION_ASYNC_QUEUE_NAME,
    FUNCTION_DLQ_QUEUE_NAME, FUNCTION_SYSTEM_QUEUE_PREFIX, MAX_BATCH_ENTRIES, MAX_DELAY_SECS,
    MAX_RECEIVE_COUNT, MAX_VISIBILITY_TIMEOUT_SECS, MAX_WAIT_TIME_SECS, MIN_MESSAGE_SIZE,
    MIN_RETENTION_SECS, SYSTEM_QUEUE_NAMESPACE, SYSTEM_QUEUE_PREFIX, canonical_queue_arn,
    function_account_dlq_queue_name, is_function_system_queue, is_function_system_queue_name,
    is_system_queue, is_system_queue_name, parse_queue_arn, parse_queue_url_parts,
    platform_table_specs, queue_aws_arn, queue_gamja_arn, redrive_transfer_dedup_id,
    validate_queue_name, wire_queue_arn,
};
