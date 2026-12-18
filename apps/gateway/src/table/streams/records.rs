//! `GetShardIterator` and `GetRecords` handlers for `DynamoDBStreams_20120810`.

use super::{
    MAX_GET_RECORDS_BYTES, StreamDispatchContext, StreamIteratorToken, effective_generation_hwm,
    encode_iterator_token, parse_optional_limit, parse_shard_id, projection::project_stream_record,
    require_str_field, resolve_generation, resolve_iterator_token, resolve_stream_arn,
};
use crate::table::{
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode, DynamoErrorMapper},
    mapper::TableControlPlane,
};
use contracts::table::{
    MAX_ITEM_BYTES, MAX_PARTITION_KEY_BYTES, MAX_SCHEMA_ATTR_NAME_BYTES, MAX_SORT_KEY_BYTES,
    PartitionId, PollCdcReq, StreamConsumerPort,
};
use serde_json::{Map, Value, json};

const MAX_GET_RECORDS_LIMIT: usize = 1000;
const MAX_STREAM_KEY_BYTES: usize =
    MAX_PARTITION_KEY_BYTES + MAX_SORT_KEY_BYTES + 2 * MAX_SCHEMA_ATTR_NAME_BYTES;
const _: () = assert!(2 * MAX_ITEM_BYTES + MAX_STREAM_KEY_BYTES < MAX_GET_RECORDS_BYTES);

/// Maximum CDC records requested per backend `poll_cdc` RPC.
///
/// Even for maximal 400 KiB `MODIFY` records (~820 KiB on wire), 8 records remain strictly
/// below the 8 MiB `MAX_WIRE_FRAME_BYTES` Table RPC frame ceiling (`8 * 820 KiB < 6.6 MiB`).
const MAX_CDC_POLL_CHUNK: usize = 8;

/// Handle `DynamoDBStreams_20120810.GetShardIterator`.
pub fn handle_get_shard_iterator(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let stream_arn_raw = require_str_field(body, "StreamArn")?;
    let parsed = resolve_stream_arn(stream_arn_raw, control.region())?;
    if parsed.namespace != streams_ctx.caller_namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    let shard_id_raw = require_str_field(body, "ShardId")?;
    let partition_id = parse_shard_id(shard_id_raw, &parsed.label)?;
    let iter_type = require_str_field(body, "ShardIteratorType")?;
    let seq_num_opt = match body.get("SequenceNumber") {
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| DynamoError::validation("SequenceNumber must be a string"))?,
        ),
        None => None,
    };

    let reply = control.describe_table(&parsed.table_name)?;
    let schema = &reply.schema;
    if schema.user_namespace() != Some(parsed.namespace.as_str()) {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }

    let partition_exists = if reply.directory.partitions.is_empty() {
        partition_id == PartitionId(1)
    } else {
        reply
            .directory
            .partitions
            .iter()
            .any(|p| p.id == partition_id)
    };
    if !partition_exists {
        return Err(DynamoError::not_found(format!(
            "shard '{shard_id_raw}' not found"
        )));
    }

    let port = executor.stream_port_for_partition(schema.id, partition_id)?;
    let meta = port
        .poll_cdc(&PollCdcReq {
            table_id: schema.id,
            partition_id,
            after_sequence: u64::MAX,
            limit: 1,
        })
        .map_err(DynamoErrorMapper::from_model_error)?;
    let generation = resolve_generation(schema, &parsed.label, &meta.stream_generations)?;
    let effective_hwm = effective_generation_hwm(&generation, meta.high_watermark);
    let oldest_in_gen = if effective_hwm >= generation.activation_seq {
        let first = port
            .poll_cdc(&PollCdcReq {
                table_id: schema.id,
                partition_id,
                after_sequence: generation.activation_seq.saturating_sub(1),
                limit: 1,
            })
            .map_err(DynamoErrorMapper::from_model_error)?;
        first
            .records
            .first()
            .map(|r| r.sequence)
            .filter(|&seq| seq >= generation.activation_seq && seq <= effective_hwm)
    } else {
        None
    };

    let next_seq = match iter_type {
        "TRIM_HORIZON" => {
            if seq_num_opt.is_some() {
                return Err(DynamoError::validation(
                    "SequenceNumber must not be specified for TRIM_HORIZON",
                ));
            }
            oldest_in_gen.unwrap_or_else(|| {
                effective_hwm
                    .max(generation.activation_seq.saturating_sub(1))
                    .saturating_add(1)
            })
        }
        "LATEST" => {
            if seq_num_opt.is_some() {
                return Err(DynamoError::validation(
                    "SequenceNumber must not be specified for LATEST",
                ));
            }
            effective_hwm
                .max(generation.activation_seq.saturating_sub(1))
                .saturating_add(1)
        }
        "AT_SEQUENCE_NUMBER" => {
            let seq = parse_sequence_number(seq_num_opt)?;
            check_in_generation_bounds(seq, &generation, iter_type == "AT_SEQUENCE_NUMBER")?;
            if seq <= effective_hwm {
                check_not_trimmed(seq, oldest_in_gen, effective_hwm)?;
                verify_sequence_retained(port.as_ref(), schema.id, partition_id, seq)?;
            }
            seq
        }
        "AFTER_SEQUENCE_NUMBER" => {
            let seq = parse_sequence_number(seq_num_opt)?;
            check_in_generation_bounds(seq, &generation, iter_type == "AT_SEQUENCE_NUMBER")?;
            let next = seq
                .checked_add(1)
                .ok_or_else(|| DynamoError::validation("SequenceNumber overflow"))?;
            if next <= effective_hwm {
                check_not_trimmed(next, oldest_in_gen, effective_hwm)?;
                verify_sequence_retained(port.as_ref(), schema.id, partition_id, next)?;
            }
            next
        }
        other => {
            return Err(DynamoError::validation(format!(
                "unsupported ShardIteratorType '{other}'"
            )));
        }
    };

    let token = StreamIteratorToken {
        table_id: schema.id,
        partition: partition_id,
        label: parsed.label,
        next_seq,
        issued_ms: streams_ctx.now_ms,
        table_name: schema.name.clone(),
        namespace: parsed.namespace,
        region: parsed.region,
    };
    let encoded = encode_iterator_token(streams_ctx.token_key, &token)?;
    Ok(
        json!({ "ShardIterator": encoded, "SequenceNumber": super::format_sequence_number(next_seq) }),
    )
}

/// Handle `DynamoDBStreams_20120810.GetRecords`.
///
/// Caps each page at 1 MiB of logical bytes across projected keys and images.
/// The JSON response has no wire-byte cap. Escaping can expand strings and names up to
/// sixfold (for example, NUL becomes `\u0000`), and Base64 takes four bytes per three
/// binary bytes, rounded up to a full four-byte group. JSON framing adds further bytes.
pub fn handle_get_records(
    body: &Value,
    control: &dyn TableControlPlane,
    executor: &dyn PartitionExecutor,
    streams_ctx: &StreamDispatchContext<'_>,
) -> Result<Value, DynamoError> {
    let raw_iter = require_str_field(body, "ShardIterator")?;
    let limit = parse_optional_limit(
        body,
        MAX_GET_RECORDS_LIMIT,
        DynamoErrorCode::LimitExceededException,
    )?;
    let region = control.region();
    let token = resolve_iterator_token(streams_ctx.token_key, raw_iter, region)?;
    if token.namespace != streams_ctx.caller_namespace {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }
    token.check_expiry(streams_ctx.now_ms)?;

    let schema = executor.resolve_schema_by_id(token.table_id)?;
    if schema.is_platform_managed() || schema.name != token.table_name {
        return Err(DynamoError::not_found("stream table no longer exists"));
    }
    if schema.user_namespace() != Some(token.namespace.as_str()) {
        return Err(DynamoError::access_denied(
            "cross-namespace stream access is forbidden",
        ));
    }

    let port = executor.stream_port_for_partition(token.table_id, token.partition)?;
    let poll = |cursor: u64, limit| {
        port.poll_cdc(&PollCdcReq {
            table_id: token.table_id,
            partition_id: token.partition,
            after_sequence: cursor.saturating_sub(1),
            limit,
        })
        .map_err(DynamoErrorMapper::from_model_error)
    };
    let mut polled = poll(token.next_seq, limit.min(MAX_CDC_POLL_CHUNK))?;
    let mut generation = resolve_generation(&schema, &token.label, &polled.stream_generations)?;
    if token.next_seq < generation.activation_seq {
        return Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {} precedes stream generation start {}",
                token.next_seq, generation.activation_seq
            ),
        ));
    }
    if generation
        .closure_seq
        .is_some_and(|closure| token.next_seq > closure)
    {
        return Ok(json!({ "Records": [] }));
    }

    let mut records_json = Vec::new();
    let mut page_bytes = 0;
    let mut cursor_seq = token.next_seq;
    let emit_next_iter = 'poll: loop {
        let effective_hwm = effective_generation_hwm(&generation, polled.high_watermark);
        let in_generation = polled
            .records
            .iter()
            .take_while(|record| record.sequence <= effective_hwm);
        if records_json.is_empty() && cursor_seq <= effective_hwm {
            // An issued position can become stale. Once the scan has started, gaps in the
            // retained ranges can be crossed and the next iterator points to a known record.
            verify_retained_position(cursor_seq, in_generation.clone().next())?;
        }

        let prev_cursor = cursor_seq;
        for record in in_generation {
            cursor_seq = record.sequence;
            if records_json.len() == limit {
                break 'poll true;
            }
            let (projected, record_bytes) =
                project_stream_record(record, &schema, generation.view_type, region)?;
            if page_bytes + record_bytes > MAX_GET_RECORDS_BYTES {
                break 'poll true;
            }
            page_bytes += record_bytes;
            records_json.push(projected);
            cursor_seq = record.sequence.saturating_add(1);
            if record.sequence == u64::MAX {
                break 'poll false;
            }
        }
        if cursor_seq > effective_hwm || cursor_seq == prev_cursor {
            cursor_seq = cursor_seq.max(effective_hwm.saturating_add(1));
            break generation.enabled || generation.closure_seq.is_some_and(|c| cursor_seq <= c);
        }

        let chunk_limit = (limit - records_json.len()).clamp(1, MAX_CDC_POLL_CHUNK);
        polled = poll(cursor_seq, chunk_limit)?;
        generation = match resolve_generation(&schema, &token.label, &polled.stream_generations) {
            Ok(generation) => generation,
            Err(err) if err.code == DynamoErrorCode::ResourceNotFoundException => break false,
            Err(err) => return Err(err),
        };
    };

    let mut resp = Map::new();
    resp.insert("Records".to_owned(), Value::Array(records_json));
    if emit_next_iter {
        let next_token = StreamIteratorToken {
            table_id: token.table_id,
            partition: token.partition,
            label: token.label,
            next_seq: cursor_seq,
            issued_ms: streams_ctx.now_ms,
            table_name: token.table_name,
            namespace: token.namespace,
            region: token.region,
        };
        let encoded = encode_iterator_token(streams_ctx.token_key, &next_token)?;
        resp.insert("NextShardIterator".to_owned(), Value::String(encoded));
    }
    Ok(Value::Object(resp))
}

fn check_in_generation_bounds(
    seq: u64,
    generation: &contracts::table::StreamGeneration,
    inclusive: bool,
) -> Result<(), DynamoError> {
    if seq < generation.activation_seq {
        return Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {seq} precedes stream generation start {}",
                generation.activation_seq
            ),
        ));
    }
    if let Some(closure) = generation.closure_seq
        && seq > closure.saturating_add(u64::from(inclusive))
    {
        return Err(DynamoError::validation(format!(
            "SequenceNumber {seq} exceeds closed shard ending sequence {closure}"
        )));
    }
    Ok(())
}

fn verify_sequence_retained(
    port: &dyn StreamConsumerPort,
    table_id: contracts::table::TableId,
    partition_id: PartitionId,
    expected_seq: u64,
) -> Result<(), DynamoError> {
    let probe = port
        .poll_cdc(&PollCdcReq {
            table_id,
            partition_id,
            after_sequence: expected_seq.saturating_sub(1),
            limit: 1,
        })
        .map_err(DynamoErrorMapper::from_model_error)?;
    verify_retained_position(expected_seq, probe.records.first())
}

fn verify_retained_position(
    expected_seq: u64,
    first: Option<&contracts::table::TableStreamRecord>,
) -> Result<(), DynamoError> {
    match first {
        Some(rec) if rec.sequence == expected_seq => Ok(()),
        Some(rec) => Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {expected_seq} has been trimmed (next retained: {})",
                rec.sequence
            ),
        )),
        None => Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!("requested sequence {expected_seq} has been trimmed"),
        )),
    }
}

fn parse_sequence_number(raw: Option<&str>) -> Result<u64, DynamoError> {
    let s = raw.ok_or_else(|| {
        DynamoError::validation("SequenceNumber is required for this ShardIteratorType")
    })?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DynamoError::validation(format!(
            "invalid SequenceNumber '{s}'"
        )));
    }
    let seq: u64 = s
        .parse()
        .map_err(|_| DynamoError::validation(format!("invalid SequenceNumber '{s}'")))?;
    if seq == 0 {
        return Err(DynamoError::validation(
            "SequenceNumber must be a positive integer",
        ));
    }
    Ok(seq)
}

fn check_not_trimmed(
    requested_next_seq: u64,
    oldest_retained: Option<u64>,
    high_watermark: u64,
) -> Result<(), DynamoError> {
    match oldest_retained {
        Some(min_seq) if requested_next_seq < min_seq => Err(DynamoError::new(
            DynamoErrorCode::TrimmedDataAccessException,
            format!(
                "requested sequence {requested_next_seq} is older than retained horizon {min_seq}"
            ),
        )),
        None if high_watermark > 0 && requested_next_seq <= high_watermark => {
            Err(DynamoError::new(
                DynamoErrorCode::TrimmedDataAccessException,
                format!(
                    "requested sequence {requested_next_seq} has been trimmed (high watermark: {high_watermark})"
                ),
            ))
        }
        _ => Ok(()),
    }
}
