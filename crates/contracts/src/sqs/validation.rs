//! SQS queue name, ARN, URL, attribute validation, and `_gamja.sqs.*` table schemas.

use super::error::{SqsError, SqsErrorCode, SqsResult};
use crate::{
    authz::{Arn, arn::normalize_account_to_namespace},
    table::{EnsurePlatformTablesRequest, platform_specs::sqs_platform_table_specs},
};

/// Reserved SQS namespace for internal Gamja system queues.
pub const SYSTEM_QUEUE_NAMESPACE: &str = "_gamja";
/// Prefix reserved for internal Gamja system queues (never accessible to external SQS tenants).
pub const SYSTEM_QUEUE_PREFIX: &str = "_gamja.";
/// Prefix reserved for Function gateway internal queues over `:7000` SQS RPC.
pub const FUNCTION_SYSTEM_QUEUE_PREFIX: &str = "_gamja.function.";
/// Internal SQS queue backing Function asynchronous (`InvocationType=Event`) invocations.
pub const FUNCTION_ASYNC_QUEUE_NAME: &str = "_gamja.function.async";
/// Internal SQS dead-letter queue prefix/name for Function failed events.
pub const FUNCTION_DLQ_QUEUE_NAME: &str = "_gamja.function.dlq";

/// Canonical per-account internal Function DLQ name (`_gamja.function.dlq.<namespace>`),
/// guaranteed to stay within [`MAX_QUEUE_NAME_LEN`] and pass [`validate_queue_name`].
pub fn function_account_dlq_queue_name(namespace: &str) -> String {
    let trimmed = namespace.trim();
    let norm = if trimmed.is_empty() {
        "root"
    } else {
        normalize_account_to_namespace(trimmed)
    };
    let valid_seg = !norm.is_empty()
        && norm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if valid_seg && FUNCTION_DLQ_QUEUE_NAME.len() + 1 + norm.len() <= MAX_QUEUE_NAME_LEN {
        format!("{FUNCTION_DLQ_QUEUE_NAME}.{norm}")
    } else {
        let digest = model::hex::encode(&model::crypto::sha256(norm.as_bytes())[..8]);
        format!("{FUNCTION_DLQ_QUEUE_NAME}.h_{digest}")
    }
}

/// Deterministic durable transfer deduplication ID for redriving `message_id` from a source queue
/// (`source_url_or_pk`, normalized via [`parse_queue_url_parts`] when possible), ensuring retries
/// after lost destination acknowledgments or failed source deletes commit at most one destination
/// message across filtered redrives and `StartMessageMoveTask`.
pub fn redrive_transfer_dedup_id(source_url_or_pk: &str, message_id: &str) -> String {
    let source_key = parse_queue_url_parts(source_url_or_pk, "root")
        .map(|(ns, name)| format!("{ns}/{name}"))
        .unwrap_or_else(|_| source_url_or_pk.to_owned());
    format!("redrive:{source_key}:{message_id}")
}

pub fn is_system_queue_name(name: &str) -> bool {
    name.starts_with(SYSTEM_QUEUE_PREFIX)
}

pub fn is_function_system_queue_name(name: &str) -> bool {
    name.starts_with(FUNCTION_SYSTEM_QUEUE_PREFIX)
}

/// Returns `true` when `(namespace, queue_name)` belongs to the reserved internal system scope.
pub fn is_system_queue(namespace: &str, queue_name: &str) -> bool {
    namespace == SYSTEM_QUEUE_NAMESPACE || is_system_queue_name(queue_name)
}

/// Returns `true` when `(namespace, queue_name)` is a Function internal system queue (`_gamja/_gamja.function.*`).
pub fn is_function_system_queue(namespace: &str, queue_name: &str) -> bool {
    namespace == SYSTEM_QUEUE_NAMESPACE && is_function_system_queue_name(queue_name)
}

pub const MAX_QUEUE_NAME_LEN: usize = 80;
pub const MAX_DELAY_SECS: u32 = 900;
pub const MAX_VISIBILITY_TIMEOUT_SECS: u32 = 43_200;
pub const DEFAULT_VISIBILITY_TIMEOUT_SECS: u32 = 30;
pub const MIN_MESSAGE_SIZE: usize = 1024;
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 262_144;
pub const EXTENDED_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
pub const MIN_RETENTION_SECS: u32 = 60;
pub const MAX_RETENTION_SECS: u32 = 1_209_600;
/// Durable send IDs remain valid for the maximum lifetime of a source message.
pub const DURABLE_SEND_DEDUP_LIFETIME_MS: u64 = MAX_RETENTION_SECS as u64 * 1000;
pub const DEFAULT_MESSAGE_RETENTION_SECS: u32 = 345_600;
pub const MAX_WAIT_TIME_SECS: u32 = 20;
pub const MAX_BATCH_ENTRIES: usize = 10;
pub const MAX_RECEIVE_COUNT: u32 = 1000;
pub const MAX_TAGS_PER_QUEUE: usize = 50;
pub const MAX_MESSAGE_ATTRIBUTES: usize = 10;
pub const MAX_BATCH_ENTRY_ID_LEN: usize = 80;

/// Validate AWS SQS queue name (`1..=80` `[A-Za-z0-9_-]`, plus `.fifo` suffix if FIFO),
/// or internal Gamja system queue name (`_gamja.<segment>[.<segment>]+`, non-FIFO).
pub fn validate_queue_name(name: &str, is_fifo: bool) -> SqsResult<()> {
    if name.is_empty() || name.len() > MAX_QUEUE_NAME_LEN {
        return Err(SqsError::invalid_param(
            "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length",
        ));
    }
    if is_system_queue_name(name) {
        if is_fifo || name.ends_with(".fifo") {
            return Err(SqsError::invalid_param(
                "Internal system queues cannot be FIFO queues",
            ));
        }
        let valid_segments = name.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !valid_segments {
            return Err(SqsError::invalid_param(
                "Internal system queue name contains invalid segments",
            ));
        }
        return Ok(());
    }
    let stem = if let Some(s) = name.strip_suffix(".fifo") {
        if !is_fifo {
            return Err(SqsError::invalid_param(
                "Queue name cannot end in .fifo unless FifoQueue=true",
            ));
        }
        if s.is_empty() {
            return Err(SqsError::invalid_param(
                "FIFO queue name prefix cannot be empty",
            ));
        }
        s
    } else {
        if is_fifo {
            return Err(SqsError::invalid_param(
                "The name of a FIFO queue can only include alphanumeric characters, hyphens, or underscores, must end with .fifo suffix and be 1 to 80 in length.",
            ));
        }
        name
    };
    if !stem
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SqsError::invalid_param(
            "Can only include alphanumeric characters, hyphens, or underscores. 1 to 80 in length",
        ));
    }
    Ok(())
}

/// Validate a batch entry ID (`1..=80` `[A-Za-z0-9_-]`).
pub fn validate_batch_entry_id(id: &str) -> SqsResult<()> {
    if id.is_empty()
        || id.len() > MAX_BATCH_ENTRY_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(SqsError::new(
            SqsErrorCode::InvalidBatchEntryId,
            "A batch entry id can only contain alphanumeric characters, hyphens and underscores. It can be at most 80 letters long.",
        ));
    }
    Ok(())
}

/// Canonical internal SQS queue ARN (`arn:gamja:sqs:<region>:<ns>:<queue_name>`).
///
/// The single form used for queue records, `by_arn`/`by_dlq_target` index keys, move-task keys,
/// and `Authorizer` resources.
pub fn queue_gamja_arn(region: &str, namespace: &str, queue_name: &str) -> String {
    Arn::sqs_queue(region, namespace, queue_name).to_gamja_arn()
}

/// External AWS SQS wire queue ARN (`arn:aws:sqs:<region>:<account>:<queue_name>`, `root` -> `000000000000`).
///
/// Use only when rendering AWS SDK responses (`QueueArn`, `DeadLetterSourceArn`, move-task ARNs).
pub fn queue_aws_arn(region: &str, namespace: &str, queue_name: &str) -> String {
    Arn::sqs_queue(region, namespace, queue_name).to_aws_arn()
}

/// Canonicalize an accepted `arn:{aws,gamja}:sqs:...` queue ARN into [`queue_gamja_arn`] form.
pub fn canonical_queue_arn(arn: &str) -> SqsResult<String> {
    let (region, namespace, queue_name) = parse_queue_arn(arn)?;
    Ok(queue_gamja_arn(&region, &namespace, &queue_name))
}

/// Render an accepted (typically canonical, stored) queue ARN in [`queue_aws_arn`] wire form.
pub fn wire_queue_arn(arn: &str) -> SqsResult<String> {
    let (region, namespace, queue_name) = parse_queue_arn(arn)?;
    Ok(queue_aws_arn(&region, &namespace, &queue_name))
}

/// Parse an SQS queue ARN (`arn:{aws,gamja}:sqs:<region>:<ns>:<queue_name>`) into `(region, namespace, queue_name)`.
pub fn parse_queue_arn(arn: &str) -> SqsResult<(String, String, String)> {
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(part), Some("sqs"), Some(region), Some(account), Some(queue)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(SqsError::invalid_param("Invalid SQS queue ARN"));
    };
    if !matches!(part, "aws" | "gamja")
        || region.is_empty()
        || account.is_empty()
        || queue.is_empty()
    {
        return Err(SqsError::invalid_param("Invalid SQS queue ARN"));
    }
    let ns = normalize_account_to_namespace(account).to_owned();
    let is_fifo = queue.ends_with(".fifo");
    validate_queue_name(queue, is_fifo)?;
    Ok((region.to_owned(), ns, queue.to_owned()))
}

/// Parse a `QueueUrl` (`http(s)://host/<account_or_ns>/<queue>`, `/<ns>/<queue>`, `<ns>/<queue>`, or `<queue>`)
/// into `(namespace, queue_name)`.
pub fn parse_queue_url_parts(queue_url: &str, default_ns: &str) -> SqsResult<(String, String)> {
    let trimmed = queue_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SqsError::missing_param("QueueUrl is required"));
    }
    let path = if let Some(after_scheme) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        after_scheme
            .split_once('/')
            .map(|(_, p)| p)
            .ok_or_else(SqsError::non_existent_queue)?
    } else {
        trimmed.trim_start_matches('/')
    };
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (ns_raw, queue_name) = match segments.as_slice() {
        [q] => (default_ns, *q),
        [ns, q] => (*ns, *q),
        [.., ns, q] => (*ns, *q),
        [] => return Err(SqsError::non_existent_queue()),
    };
    let ns = normalize_account_to_namespace(ns_raw).to_owned();
    let is_fifo = queue_name.ends_with(".fifo");
    validate_queue_name(queue_name, is_fifo)?;
    Ok((ns, queue_name.to_owned()))
}

/// Canonical `EnsurePlatformTablesRequest` for `_gamja.sqs.queues` and `_gamja.sqs.move_tasks`.
pub fn platform_table_specs() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: sqs_platform_table_specs(),
    }
}

