//! AWS Lambda Event Source Mapping (ESM) REST-JSON DTOs and validation.

use super::error::{FunctionError, FunctionResult};
use crate::esm::record::{
    EventSource, EventSourceMappingRecord, FunctionResponseType, MAX_ESM_BATCH_SIZE,
    MAX_ESM_BATCHING_WINDOW_SECS, MAX_ESM_MAX_CONCURRENCY, MIN_ESM_BATCH_SIZE,
    MIN_ESM_MAX_CONCURRENCY, scoped_source_arn,
};
use crate::esm::record::{StartingPosition, TableStream};
use crate::record::{DestinationConfig, DestinationTarget};
use contracts::authz::Arn;
use serde::{Deserialize, Serialize};

/// Scaling configuration for an Event Source Mapping.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ScalingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_concurrency: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct CreateEventSourceMappingRequest {
    pub event_source_arn: String,
    pub function_name: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub batch_size: Option<u32>,
    #[serde(default)]
    pub maximum_batching_window_in_seconds: Option<u32>,
    #[serde(default)]
    pub function_response_types: Option<Vec<FunctionResponseType>>,
    #[serde(default)]
    pub scaling_config: Option<ScalingConfig>,
    pub starting_position: Option<StartingPosition>,
    pub maximum_retry_attempts: Option<i32>,
    pub bisect_batch_on_function_error: Option<bool>,
    pub destination_config: Option<DestinationConfig>,

    pub schedule_expression: Option<String>,
    pub schedule_expression_timezone: Option<String>,
    #[serde(default, deserialize_with = "present_json")]
    pub input: Option<serde_json::Value>,
    pub flexible_time_window_minutes: Option<u32>,
}

fn present_json<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct UpdateEventSourceMappingRequest {
    #[serde(default)]
    pub function_name: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub batch_size: Option<u32>,
    #[serde(default)]
    pub maximum_batching_window_in_seconds: Option<u32>,
    #[serde(default)]
    pub function_response_types: Option<Vec<FunctionResponseType>>,
    #[serde(default)]
    pub scaling_config: Option<ScalingConfig>,
    pub starting_position: Option<StartingPosition>,
    pub maximum_retry_attempts: Option<i32>,
    pub bisect_batch_on_function_error: Option<bool>,
    pub destination_config: Option<DestinationConfig>,

    #[serde(default, deserialize_with = "present_json")]
    pub input: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct EventSourceMappingConfiguration {
    #[serde(rename = "UUID")]
    pub uuid: String,
    pub event_source_arn: String,
    pub function_arn: String,
    pub batch_size: u32,
    pub maximum_batching_window_in_seconds: u32,
    pub state: String,
    pub state_transition_reason: String,
    pub last_processing_result: String,
    pub last_modified: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_response_types: Vec<FunctionResponseType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scaling_config: Option<ScalingConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub starting_position: Option<StartingPosition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_retry_attempts: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bisect_batch_on_function_error: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_config: Option<DestinationConfig>,

    pub event_source_mapping_arn: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_expression: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_expression_timezone: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_json"
    )]
    pub input: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flexible_time_window_minutes: Option<u32>,
}

impl EventSourceMappingConfiguration {
    /// Render a stored ESM record on the AWS Lambda wire.
    ///
    /// Stored ARNs are canonical `arn:gamja:` (records written before #634 carry `arn:aws:`);
    /// both are parsed and checked against the record and serving region before rendering.
    pub fn from_record(region: &str, record: EventSourceMappingRecord) -> FunctionResult<Self> {
        let arn = Arn::function_event_source_mapping(region, &record.namespace, &record.uuid)
            .to_aws_arn();
        let (source, target) = record.parsed_arns()?;
        if target.region != region {
            return Err(FunctionError::Service("corrupt stored FunctionArn".into()));
        }
        let stream = match &record.source {
            EventSource::TableStream(s) => Some(s.clone()),
            _ => None,
        };
        let state = if record.enabled
            && stream.as_ref().is_some_and(|s| !s.positions_initialized)
            && record.state == crate::esm::EventSourceMappingState::Enabled
        {
            "Creating"
        } else {
            record.state.as_str()
        };
        let (event_source_arn, expression, timezone, input, window) = match record.source {
            EventSource::Sqs | EventSource::TableStream(_) => {
                (source.to_aws_arn(), None, None, None, None)
            }
            EventSource::Schedule(schedule) => (
                source.to_gamja_arn(),
                Some(schedule.expression),
                Some(schedule.timezone),
                Some(schedule.input),
                Some(schedule.flexible_time_window_minutes),
            ),
        };
        Ok(Self {
            uuid: record.uuid,
            event_source_arn,
            schedule_expression: expression,
            schedule_expression_timezone: timezone,
            input,
            flexible_time_window_minutes: window,
            function_arn: target.to_aws_arn(),
            batch_size: record.batch_size,
            maximum_batching_window_in_seconds: record.maximum_batching_window_in_seconds,
            state: state.to_owned(),
            starting_position: stream.as_ref().map(|s| s.starting_position),
            maximum_retry_attempts: stream.as_ref().map(|s| s.maximum_retry_attempts),
            bisect_batch_on_function_error: stream
                .as_ref()
                .map(|s| s.bisect_batch_on_function_error),
            destination_config: stream.and_then(|s| s.destination).map(|destination| {
                DestinationConfig {
                    on_failure: Some(DestinationTarget { destination }),
                    on_success: None,
                }
            }),
            state_transition_reason: record.state_transition_reason,
            last_processing_result: record.last_processing_result,
            last_modified: record.last_modified_ms as f64 / 1000.0,
            function_response_types: record.function_response_types,
            scaling_config: record.maximum_concurrency.map(|n| ScalingConfig {
                maximum_concurrency: Some(n),
            }),
            event_source_mapping_arn: arn,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ListEventSourceMappingsResponse {
    pub event_source_mappings: Vec<EventSourceMappingConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_marker: Option<String>,
}

/// Validate an ESM UUID path/marker identifier.
pub fn validate_esm_uuid(uuid: &str) -> FunctionResult<()> {
    if uuid.is_empty()
        || uuid.len() > 128
        || !uuid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(FunctionError::invalid(
            "Value at 'UUID' failed to satisfy constraint: must be a valid event source mapping UUID",
        ));
    }
    Ok(())
}

/// Validate and canonicalize a schedule or SQS source in the caller's scope.
pub fn validate_event_source_arn(
    raw: &str,
    region: &str,
    namespace: &str,
) -> FunctionResult<String> {
    Ok(scoped_source_arn(raw, region, namespace)?.to_gamja_arn())
}

/// Validate `BatchSize`, `MaximumBatchingWindowInSeconds`, and `ScalingConfig.MaximumConcurrency`.
pub fn validate_esm_bounds(
    batch_size: u32,
    batching_window_secs: u32,
    maximum_concurrency: Option<u32>,
    stream: bool,
) -> FunctionResult<()> {
    let max_batch = if stream { 1000 } else { MAX_ESM_BATCH_SIZE };
    if !(MIN_ESM_BATCH_SIZE..=max_batch).contains(&batch_size) {
        return Err(FunctionError::invalid(format!(
            "BatchSize must be between {MIN_ESM_BATCH_SIZE} and {max_batch}"
        )));
    }
    if batching_window_secs > MAX_ESM_BATCHING_WINDOW_SECS {
        return Err(FunctionError::invalid(format!(
            "MaximumBatchingWindowInSeconds must be between 0 and {MAX_ESM_BATCHING_WINDOW_SECS}"
        )));
    }
    if let Some(max_conc) = maximum_concurrency
        && !(MIN_ESM_MAX_CONCURRENCY..=MAX_ESM_MAX_CONCURRENCY).contains(&max_conc)
    {
        return Err(FunctionError::invalid(format!(
            "ScalingConfig.MaximumConcurrency must be between {MIN_ESM_MAX_CONCURRENCY} and {MAX_ESM_MAX_CONCURRENCY}"
        )));
    }
    Ok(())
}

/// Deduplicate `FunctionResponseTypes` while preserving order.
pub fn normalize_response_types(
    types: Option<Vec<FunctionResponseType>>,
) -> Vec<FunctionResponseType> {
    let mut out = Vec::new();
    for item in types.unwrap_or_default() {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

pub(crate) fn stream_options(
    current: Option<&TableStream>,
    start: Option<StartingPosition>,
    retries: Option<i32>,
    bisect: Option<bool>,
    destination: Option<&DestinationConfig>,
    scaling: bool,
    scope: Option<(&str, &str)>,
) -> FunctionResult<Option<TableStream>> {
    let Some((region, ns)) = scope else {
        if start.is_some() || retries.is_some() || bisect.is_some() || destination.is_some() {
            return Err(FunctionError::invalid(
                "Stream options require a DynamoDB stream",
            ));
        }
        return Ok(None);
    };
    let starting_position = start
        .or_else(|| current.map(|s| s.starting_position))
        .ok_or_else(|| FunctionError::invalid("StartingPosition is required"))?;
    if scaling || current.is_some_and(|s| s.starting_position != starting_position) {
        return Err(FunctionError::invalid(
            "ScalingConfig and changes to StartingPosition are unsupported for streams",
        ));
    }
    let maximum_retry_attempts = retries
        .or_else(|| current.map(|s| s.maximum_retry_attempts))
        .unwrap_or(-1);
    if !(-1..=10000).contains(&maximum_retry_attempts) {
        return Err(FunctionError::invalid(
            "MaximumRetryAttempts must be -1 through 10000",
        ));
    }
    let dest = if let Some(config) = destination {
        if config.on_success.is_some() {
            return Err(FunctionError::invalid(
                "Only OnFailure is supported for streams",
            ));
        }
        super::validation::validate_destination_config(config, region, ns)?
            .on_failure
            .map(|target| target.destination)
    } else {
        current.and_then(|s| s.destination.clone())
    };
    Ok(Some(TableStream {
        starting_position,
        positions_initialized: current
            .map_or(starting_position == StartingPosition::TrimHorizon, |s| {
                s.positions_initialized
            }),
        maximum_retry_attempts,
        bisect_batch_on_function_error: bisect
            .or_else(|| current.map(|s| s.bisect_batch_on_function_error))
            .unwrap_or(false),
        destination: dest,
        drained_shards: current
            .map(|s| s.drained_shards.clone())
            .unwrap_or_default(),
    }))
}
