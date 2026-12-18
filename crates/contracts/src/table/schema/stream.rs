//! Table stream configuration and deterministic schema revision updates.

use super::TableSchema;
use crate::table::TableConflict;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum retained stream generations tracked per partition.
pub const MAX_STREAM_GENERATIONS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StreamViewType {
    KeysOnly,
    NewImage,
    OldImage,
    NewAndOldImages,
}

impl StreamViewType {
    pub const fn to_tag(self) -> u8 {
        match self {
            Self::KeysOnly => 0,
            Self::NewImage => 1,
            Self::OldImage => 2,
            Self::NewAndOldImages => 3,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::KeysOnly),
            1 => Ok(Self::NewImage),
            2 => Ok(Self::OldImage),
            3 => Ok(Self::NewAndOldImages),
            _ => Err(Error::corruption("unknown stream view type tag")),
        }
    }
}

/// Formats a millisecond stream generation timestamp into the canonical RFC3339 stream label.
pub fn format_stream_label(label_ms: u64) -> String {
    let timestamp = model::time::format_amz_date_utc(label_ms / 1000);
    let basic = timestamp.trim_end_matches('Z');
    format!("{basic}.{:03}Z", label_ms % 1000)
}

/// Durable per-partition stream generation bounds and preserved view type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamGeneration {
    pub label_ms: u64,
    pub view_type: StreamViewType,
    pub enabled: bool,
    pub activation_seq: u64,
    #[serde(
        default,
        skip_serializing_if = "crate::binary_serde::skip_none_in_human_readable"
    )]
    pub closure_seq: Option<u64>,
}

impl StreamGeneration {
    pub fn label(&self) -> String {
        format_stream_label(self.label_ms)
    }

    pub fn validate(&self) -> Result<()> {
        if self.label_ms == 0 || self.activation_seq == 0 {
            return Err(Error::InvalidArgument(
                "stream generation requires non-zero label and activation sequence".into(),
            ));
        }
        if model::time::UtcDateTime::from_unix_secs(self.label_ms / 1000).year > 9999 {
            return Err(Error::InvalidArgument(
                "stream label is outside RFC3339 range".into(),
            ));
        }
        if self.enabled != self.closure_seq.is_none() {
            return Err(Error::InvalidArgument(
                "enabled stream generation cannot be closed; disabled generation requires closure_seq"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Persisted stream metadata. The last activation timestamp survives disablement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamSpecification {
    pub enabled: bool,
    pub view_type: Option<StreamViewType>,
    pub label_ms: u64,
}

impl StreamSpecification {
    pub fn validate(&self) -> Result<()> {
        if self.enabled != self.view_type.is_some() || (self.enabled && self.label_ms == 0) {
            return Err(Error::InvalidArgument("enabled streams require a view type and label; disabled streams cannot have a view type".into()));
        }
        if model::time::UtcDateTime::from_unix_secs(self.label_ms / 1000).year > 9999 {
            return Err(Error::InvalidArgument(
                "stream label is outside RFC3339 range".into(),
            ));
        }
        Ok(())
    }

    pub fn label(&self) -> String {
        format_stream_label(self.label_ms)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableSchemaUpdate {
    SetStreamSpecification(StreamSpecification),
}

impl TableSchema {
    pub fn stream_enabled(&self) -> bool {
        self.stream_specification
            .as_ref()
            .is_some_and(|s| s.enabled)
    }

    /// Check that a controller-published descriptor only changes mutable schema fields
    /// and never regresses or overwrites a different incarnation at the same revision.
    pub fn validate_schema_revision(&self, next: &Self) -> Result<()> {
        if self.schema_version > next.schema_version {
            return Err(Error::Conflict("stale controller schema revision".into()));
        }
        if self == next {
            return Ok(());
        }
        let mut comparable = self.clone();
        comparable.schema_version = next.schema_version;
        comparable.stream_specification = next.stream_specification.clone();
        if comparable != *next || self.schema_version == next.schema_version {
            return Err(TableConflict::TableSchemaMismatch.into());
        }
        Ok(())
    }

    /// Apply a revision-checked, deterministic mutation. All timestamps originate in the proposal.
    pub fn apply_schema_update(
        &mut self,
        expected_schema_version: u64,
        update: &TableSchemaUpdate,
    ) -> Result<bool> {
        if self.schema_version != expected_schema_version {
            return Err(Error::Conflict("stale table schema version".into()));
        }
        if self.is_platform_managed() {
            return Err(Error::Unauthorized);
        }
        match update {
            TableSchemaUpdate::SetStreamSpecification(next) => {
                next.validate()?;
                let current = self.stream_specification.as_ref();
                if current.is_some_and(|cur| {
                    cur.enabled == next.enabled && cur.view_type == next.view_type
                }) || (current.is_none() && !next.enabled)
                {
                    return Ok(false);
                }
                let previous_label = current.map_or(0, |cur| cur.label_ms);
                let mut next = next.clone();
                next.label_ms = if next.enabled && !self.stream_enabled() {
                    next.label_ms.max(
                        previous_label.checked_add(1).ok_or_else(|| {
                            Error::ResourceExhausted("stream label overflow".into())
                        })?,
                    )
                } else {
                    previous_label
                };
                next.validate()?;
                let version = self.schema_version.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("table schema version overflow".into())
                })?;
                self.stream_specification = Some(next);
                self.schema_version = version;
                Ok(true)
            }
        }
    }
}
