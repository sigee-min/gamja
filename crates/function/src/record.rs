//! Persisted Function records and their pure state transitions.
//!
//! Every [`crate::ports::FunctionMetadataStore`] applies these transitions inside its own atomic
//! commit, so record semantics live here once rather than in each adapter.

use crate::aws::{
    error::{FunctionError, FunctionResult},
    types::{Architecture, SupportedRuntime},
    validation::validate_tag_count,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt, str::FromStr};

/// Wire name of the mutable, unpublished version.
pub const LATEST: &str = "$LATEST";
/// Default async retry attempts when no `EventInvokeConfig` is set.
pub const DEFAULT_MAX_RETRY_ATTEMPTS: u32 = 2;
/// Maximum allowed `MaximumRetryAttempts`.
pub const MAX_RETRY_ATTEMPTS: u32 = 2;
/// Minimum allowed `MaximumEventAgeInSeconds`.
pub const MIN_EVENT_AGE_SECS: u32 = 60;
/// Maximum and default allowed `MaximumEventAgeInSeconds` (6 hours).
pub const MAX_EVENT_AGE_SECS: u32 = 21_600;
pub const DEFAULT_MAX_EVENT_AGE_SECS: u32 = MAX_EVENT_AGE_SECS;

/// `$LATEST` or a published version number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub enum VersionRef {
    Latest,
    Published(u64),
}

impl fmt::Display for VersionRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Latest => f.write_str(LATEST),
            Self::Published(version) => version.fmt(f),
        }
    }
}

impl FromStr for VersionRef {
    type Err = FunctionError;

    fn from_str(raw: &str) -> FunctionResult<Self> {
        if raw == LATEST {
            return Ok(Self::Latest);
        }
        raw.parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && raw.as_bytes()[0].is_ascii_digit() && !raw.starts_with('0'))
            .map(Self::Published)
            .ok_or_else(|| {
                FunctionError::invalid(
                    "Value at 'functionVersion' failed to satisfy constraint: Member must satisfy regular expression pattern: (\\$LATEST|[1-9][0-9]*)",
                )
            })
    }
}

impl From<VersionRef> for String {
    fn from(version: VersionRef) -> Self {
        version.to_string()
    }
}

impl TryFrom<String> for VersionRef {
    type Error = FunctionError;

    fn try_from(raw: String) -> FunctionResult<Self> {
        raw.parse()
    }
}

/// User-controlled configuration frozen into each published version.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSettings {
    pub runtime: SupportedRuntime,
    pub role_arn: String,
    pub handler: String,
    pub description: String,
    pub memory_mb: u32,
    pub timeout_secs: u32,
    pub environment: BTreeMap<String, String>,
    pub architecture: Architecture,
}

/// Environment values commonly hold secrets, so only their keys are printed.
impl fmt::Debug for FunctionSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FunctionSettings")
            .field("runtime", &self.runtime)
            .field("role_arn", &self.role_arn)
            .field("handler", &self.handler)
            .field("description", &self.description)
            .field("memory_mb", &self.memory_mb)
            .field("timeout_secs", &self.timeout_secs)
            .field("environment_keys", &self.environment.keys())
            .field("architecture", &self.architecture)
            .finish()
    }
}

/// Stored code bundle. Each blob key is owned by exactly one function or version record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeArtifact {
    pub blob_key: String,
    pub sha256_base64: String,
    pub code_size: u64,
}

/// Blob key owned by the record revision that introduced it.
pub fn code_blob_key(namespace: &str, function_name: &str, revision_id: &str) -> String {
    format!("code/{namespace}/{function_name}/{revision_id}")
}

/// `$LATEST` state plus function-wide metadata, keyed by `(namespace, name)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionRecord {
    pub namespace: String,
    pub name: String,
    pub settings: FunctionSettings,
    pub code: CodeArtifact,
    pub tags: BTreeMap<String, String>,
    /// Changes on every code, configuration, or publish commit, but not on tag changes.
    pub revision_id: String,
    pub last_modified_ms: u64,
    /// Highest version number ever published; deleted numbers are never reused.
    pub last_version: u64,
    /// `revision_id` left by the last publish. While it still equals `revision_id`, `$LATEST` is
    /// unchanged since `last_version`.
    pub published_revision_id: Option<String>,
    /// Immutable unique generation assigned at `CreateFunction` to fence cross-replica
    /// delete-and-recreate races for invocation records.
    pub instance_id: String,
}

/// Immutable published version, keyed by `(namespace, name, version)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionVersionRecord {
    pub namespace: String,
    pub name: String,
    pub version: u64,
    pub settings: FunctionSettings,
    pub code: CodeArtifact,
    pub revision_id: String,
    pub last_modified_ms: u64,
    pub function_instance_id: String,
}

/// Named pointer to a version, keyed by `(namespace, function_name, name)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasRecord {
    pub namespace: String,
    pub function_name: String,
    pub name: String,
    pub target: VersionRef,
    pub description: String,
    pub revision_id: String,
}

/// Destination ARN target for async invocation `OnSuccess` or `OnFailure`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct DestinationTarget {
    pub destination: String,
}

/// Async invocation destination configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct DestinationConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_success: Option<DestinationTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_failure: Option<DestinationTarget>,
}

/// Per-qualifier asynchronous invocation configuration, keyed by `(namespace/function_name, qualifier)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventInvokeConfigRecord {
    pub namespace: String,
    pub function_name: String,
    /// `"$LATEST"`, published version number, or alias name.
    pub qualifier: String,
    pub maximum_retry_attempts: u32,
    pub maximum_event_age_in_seconds: u32,
    pub destination_config: DestinationConfig,
    pub revision_id: String,
    pub last_modified_ms: u64,
}

impl EventInvokeConfigRecord {
    pub fn check_revision(&self, expected: &str) -> FunctionResult<()> {
        check_revision(&self.revision_id, expected)
    }
}

/// Per-qualifier resource-based IAM policy document, keyed by `(namespace/function_name, qualifier)`.
/// Unqualified function policies use `qualifier = ""`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionPolicyRecord {
    pub namespace: String,
    pub function_name: String,
    /// `""` for unqualified function policy, published version number, or alias name.
    pub qualifier: String,
    pub policy_json: String,
    pub revision_id: String,
    pub last_modified_ms: u64,
}

impl FunctionPolicyRecord {
    pub fn check_revision(&self, expected: &str) -> FunctionResult<()> {
        check_revision(&self.revision_id, expected)
    }
}

/// Maximum UTF-8 byte length of `DeadLetterFailure::last_error_message` (4 KiB).
pub const MAX_FAILURE_ERROR_MESSAGE_BYTES: usize = 4 * 1024;

/// Origin of a failed event routed to the default per-account function DLQ.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailureSource {
    Async,
    Esm { mapping_id: String },
}

/// Structured failure metadata attached to dead-lettered function events.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterFailure {
    pub attempts: u32,
    pub last_error_type: String,
    pub last_error_message: String,
    pub first_attempt_ms: u64,
    pub last_attempt_ms: u64,
    pub source: FailureSource,
}

/// Outcome status of one invocation attempt stored in `_gamja.function.invocations`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvocationStatus {
    Succeeded,
    Failed,
    Retrying,
    DeadLettered,
}

impl InvocationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "Succeeded",
            Self::Failed => "Failed",
            Self::Retrying => "Retrying",
            Self::DeadLettered => "DeadLettered",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "Succeeded" => Some(Self::Succeeded),
            "Failed" => Some(Self::Failed),
            "Retrying" => Some(Self::Retrying),
            "DeadLettered" => Some(Self::DeadLettered),
            _ => None,
        }
    }
}

/// Trigger source recorded on each `_gamja.function.invocations` row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvocationSource {
    Sync,
    Async,
    Esm { mapping_id: String },
    S3,
    Schedule,
}

impl InvocationSource {
    pub fn encode_attr(&self) -> String {
        match self {
            Self::Sync => "Sync".to_owned(),
            Self::Async => "Async".to_owned(),
            Self::Esm { mapping_id } => format!("Esm{{{mapping_id}}}"),
            Self::S3 => "S3".to_owned(),
            Self::Schedule => "Schedule".to_owned(),
        }
    }

    pub fn decode_attr(raw: &str) -> Option<Self> {
        match raw {
            "Sync" => Some(Self::Sync),
            "Async" => Some(Self::Async),
            "S3" => Some(Self::S3),
            "Schedule" => Some(Self::Schedule),
            other => other
                .strip_prefix("Esm{")
                .and_then(|s| s.strip_suffix('}'))
                .map(|id| Self::Esm {
                    mapping_id: id.to_owned(),
                }),
        }
    }
}

/// Durable invocation attempt outcome stored in `_gamja.function.invocations` (no payload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationRecord {
    pub namespace: String,
    pub function_name: String,
    pub function_instance_id: String,
    pub started_ms: u64,
    pub request_id: String,
    pub status: InvocationStatus,
    pub attempts: u32,
    pub duration_ms: u64,
    pub source: InvocationSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    pub payload_digest: String,
    /// Unix epoch seconds at which this record expires via table TTL.
    pub ttl: u64,
}

/// Durable envelope enqueued into `_gamja.function.async` for `InvocationType=Event`,
/// and (with `failure` populated) into `_gamja.function.dlq.<account>` on terminal failure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsyncInvocationEnvelope {
    /// Pinned when the scheduler claims a slot, including an explicit default DLQ.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_destination: Option<DestinationConfig>,
    pub request_id: String,
    pub namespace: String,
    pub function_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_instance_id: Option<String>,
    /// Validated UTF-8 JSON event payload (`<= 256 KiB`).
    pub payload: String,
    pub enqueued_at_ms: u64,
    /// Durable execution admissions in this lifecycle. Zero until the first claim.
    pub attempt: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_attempt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<DeadLetterFailure>,
}

/// Replacement `$LATEST` code.
#[derive(Clone, Debug)]
pub struct CodeUpdate {
    pub code: CodeArtifact,
    pub revision_id: String,
    pub last_modified_ms: u64,
}

/// Complete replacement `$LATEST` settings.
#[derive(Clone, Debug)]
pub struct ConfigurationUpdate {
    pub settings: FunctionSettings,
    pub revision_id: String,
    pub last_modified_ms: u64,
}

/// Publish commit. `code` is the version's own copy of the `$LATEST` bundle.
#[derive(Clone, Debug)]
pub struct VersionPublish {
    /// Overrides the function description on the published version.
    pub description: Option<String>,
    pub code: CodeArtifact,
    pub version_revision_id: String,
    /// New `$LATEST` revision, which makes concurrent publishes conflict.
    pub function_revision_id: String,
    pub last_modified_ms: u64,
}

impl FunctionRecord {
    /// Fail with `PreconditionFailedException` unless `expected` is the current revision.
    pub fn check_revision(&self, expected: &str) -> FunctionResult<()> {
        check_revision(&self.revision_id, expected)
    }

    pub fn apply_code(&mut self, update: CodeUpdate) {
        self.code = update.code;
        self.revision_id = update.revision_id;
        self.last_modified_ms = update.last_modified_ms;
    }

    pub fn apply_configuration(&mut self, update: ConfigurationUpdate) {
        self.settings = update.settings;
        self.revision_id = update.revision_id;
        self.last_modified_ms = update.last_modified_ms;
    }

    /// Allocate the next version number and freeze `$LATEST` into it.
    pub fn apply_publish(
        &mut self,
        publish: VersionPublish,
    ) -> FunctionResult<FunctionVersionRecord> {
        let version = self
            .last_version
            .checked_add(1)
            .ok_or_else(|| FunctionError::Service("function version counter overflow".into()))?;
        let mut settings = self.settings.clone();
        if let Some(description) = publish.description {
            settings.description = description;
        }
        self.last_version = version;
        self.published_revision_id = Some(publish.function_revision_id.clone());
        self.revision_id = publish.function_revision_id;
        Ok(FunctionVersionRecord {
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            version,
            settings,
            code: publish.code,
            revision_id: publish.version_revision_id,
            last_modified_ms: publish.last_modified_ms,
            function_instance_id: self.instance_id.clone(),
        })
    }

    /// Merge `tags` over the existing ones, leaving the record unchanged on failure.
    pub fn apply_tags(&mut self, tags: BTreeMap<String, String>) -> FunctionResult<()> {
        let added = tags.keys().filter(|k| !self.tags.contains_key(*k)).count();
        validate_tag_count(self.tags.len() + added)?;
        self.tags.extend(tags);
        Ok(())
    }

    pub fn remove_tags(&mut self, keys: &[String]) {
        self.tags.retain(|key, _| !keys.contains(key));
    }
}

impl AliasRecord {
    /// Fail with `PreconditionFailedException` unless `expected` is the current revision.
    pub fn check_revision(&self, expected: &str) -> FunctionResult<()> {
        check_revision(&self.revision_id, expected)
    }
}

fn check_revision(current: &str, expected: &str) -> FunctionResult<()> {
    if current != expected {
        return Err(FunctionError::PreconditionFailed(
            "The Revision Id provided does not match the latest Revision Id. Call the GetFunction/GetAlias API to retrieve the latest Revision Id".into(),
        ));
    }
    Ok(())
}
