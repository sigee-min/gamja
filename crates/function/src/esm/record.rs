//! Persisted Event Source Mapping (ESM) records and lease types.

use crate::aws::error::{FunctionError, FunctionResult};
use contracts::{
    authz::{Arn, Partition, parse_arn},
    sqs::{is_system_queue, parse_queue_arn},
};
use serde::{Deserialize, Serialize};

pub const DEFAULT_ESM_BATCH_SIZE: u32 = 10;
pub const MIN_ESM_BATCH_SIZE: u32 = 1;
pub const MAX_ESM_BATCH_SIZE: u32 = 10;
pub const MAX_ESM_BATCHING_WINDOW_SECS: u32 = 300;
pub const MIN_ESM_MAX_CONCURRENCY: u32 = 2;
pub const MAX_ESM_MAX_CONCURRENCY: u32 = 1000;

pub const ESM_STATE_REASON_USER: &str = "USER_INITIATED";
pub const ESM_STATE_REASON_FUNCTION_DELETED: &str = "Function deleted";
pub const ESM_RESULT_NO_RECORDS: &str = "No records processed";
pub const ESM_RESULT_OK: &str = "OK";
pub const ESM_RESULT_FUNCTION_NOT_FOUND: &str = "PROBLEM: Function not found";

/// Lifecycle state of an Event Source Mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventSourceMappingState {
    Creating,
    Enabled,
    Disabled,
    Deleting,
}

impl EventSourceMappingState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "Creating",
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Deleting => "Deleting",
        }
    }
}

/// Supported `FunctionResponseTypes` values for ESM invocations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum FunctionResponseType {
    ReportBatchItemFailures,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum EventSource {
    #[default]
    Sqs,
    Schedule(Schedule),
    TableStream(TableStream),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    pub expression: String,
    pub timezone: String,
    pub input: serde_json::Value,
    pub flexible_time_window_minutes: u32,
    pub start_ms: u64,
    pub last_fired_ms: u64,
}

/// Persisted Event Source Mapping record keyed by `(namespace, uuid)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSourceMappingRecord {
    pub uuid: String,
    pub namespace: String,
    /// Canonical internal event source ARN.
    pub event_source_arn: String,
    pub source: EventSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_config: Option<crate::record::DestinationConfig>,
    /// Unqualified target function name.
    pub function_name: String,
    /// Optional qualifier (`"$LATEST"`, published version number, or alias name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<String>,
    /// Canonical internal target function ARN
    /// (`arn:gamja:function:{region}:{ns}:function:{name}[:{qualifier}]`); rendered as
    /// `arn:aws:lambda:...` only at the API response edge.
    pub function_arn: String,
    pub enabled: bool,
    pub batch_size: u32,
    pub maximum_batching_window_in_seconds: u32,
    pub function_response_types: Vec<FunctionResponseType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_concurrency: Option<u32>,
    pub state: EventSourceMappingState,
    pub state_transition_reason: String,
    pub last_processing_result: String,
    pub last_modified_ms: u64,
    pub revision_id: String,
}

impl EventSourceMappingRecord {
    /// Parse both stored identities and verify they agree with the record, irrespective of
    /// the ARN partition/service spelling used by the writer.
    pub(crate) fn parsed_arns(&self) -> FunctionResult<(Arn, Arn)> {
        let target = parse_arn(&self.function_arn)
            .map_err(|_| FunctionError::Service("corrupt stored FunctionArn".into()))?;
        let expected = Arn::function(
            &target.region,
            &self.namespace,
            &self.function_name,
            self.qualifier.as_deref(),
        );
        if target.region.is_empty() || target.to_gamja_arn() != expected.to_gamja_arn() {
            return Err(FunctionError::Service("corrupt stored FunctionArn".into()));
        }
        let source = scoped_source_arn(&self.event_source_arn, &target.region, &self.namespace)
            .map_err(|_| FunctionError::Service("corrupt stored EventSourceArn".into()))?;
        if (source.canonical_service() == "table")
            != matches!(self.source, EventSource::TableStream(_))
            || (source.service == "scheduler") != matches!(self.source, EventSource::Schedule(_))
        {
            return Err(FunctionError::Service(
                "corrupt stored event source type".into(),
            ));
        }
        Ok((source, target))
    }

    pub fn check_revision(&self, expected: &str) -> FunctionResult<()> {
        if self.revision_id == expected {
            Ok(())
        } else {
            Err(FunctionError::PreconditionFailed(
                "The Revision Id provided does not match the latest Revision Id. Call the GetEventSourceMapping API to retrieve the latest Revision Id".into(),
            ))
        }
    }

    pub fn reports_batch_item_failures(&self) -> bool {
        self.function_response_types
            .contains(&FunctionResponseType::ReportBatchItemFailures)
    }

    pub fn is_fifo_sqs(&self) -> bool {
        matches!(self.source, EventSource::Sqs) && self.event_source_arn.ends_with(".fifo")
    }
}

/// An ESM source must belong to the target's region and namespace.
pub(crate) fn scoped_source_arn(raw: &str, region: &str, namespace: &str) -> FunctionResult<Arn> {
    let arn = parse_arn(raw).map_err(|_| FunctionError::invalid("Invalid EventSourceArn"))?;
    if arn.region != region || arn.namespace != namespace {
        return Err(FunctionError::invalid(
            "EventSourceArn must belong to the caller's region and namespace",
        ));
    }
    if arn.service == "scheduler" && arn.partition == Partition::Gamja {
        return Ok(arn);
    }

    if arn.canonical_service() == "table" {
        let mut parts = arn.resource.split('/');
        if let (Some("table"), Some(name), Some("stream"), Some(label), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) && !label.is_empty()
            && contracts::table::TableName::validate_str(name).is_ok()
        {
            return Ok(arn);
        }
        return Err(FunctionError::invalid("Expected a DynamoDB stream ARN"));
    }
    let (arn_region, arn_ns, queue_name) = parse_queue_arn(raw).map_err(|_| {
        FunctionError::invalid(
            "Invalid EventSourceArn: expected a schedule, DynamoDB stream or SQS queue ARN",
        )
    })?;
    if is_system_queue(&arn_ns, &queue_name) {
        return Err(FunctionError::invalid(
            "EventSourceArn cannot reference an internal Gamja system queue",
        ));
    }
    Ok(Arn::sqs_queue(&arn_region, &arn_ns, &queue_name))
}

/// Multi-replica coordination lease stored alongside an ESM row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EsmLease {
    pub owner: Option<String>,
    pub expires_at_ms: u64,
}

impl EsmLease {
    pub fn is_available_for(&self, owner: &str, now_ms: u64) -> bool {
        match self.owner.as_deref() {
            None | Some("") => true,
            Some(current) => current == owner || self.expires_at_ms <= now_ms,
        }
    }
}

/// ESM record paired with its current multi-replica lease state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeasedEventSourceMapping {
    pub record: EventSourceMappingRecord,
    pub lease: EsmLease,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StartingPosition {
    TrimHorizon,
    Latest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableStream {
    pub starting_position: StartingPosition,
    pub positions_initialized: bool,
    pub maximum_retry_attempts: i32,
    pub bisect_batch_on_function_error: bool,
    pub drained_shards: std::collections::BTreeSet<String>,
}
