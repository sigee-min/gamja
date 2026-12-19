//! Durable table split/schema-publication records and table-only stateless validators.

use contracts::{
    controller::ReplicaGroupRecord,
    table::{
        MAX_BOUNDARY_BYTES, MAX_ENSURE_PLATFORM_TABLES, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PlatformTableIdRecord, TableId, TableSchema,
    },
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Durable phase of an in-flight online table partition split persisted in Raft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TableSplitPhase {
    /// Split allocated and persisted before source fencing / target cutover.
    Preparing,
    /// Authoritative catch-up finished. Only idempotent target sealing remains before flip.
    Sealing,
    /// `FlipPartitionDirectory` committed atomically in Raft; source range purge must drain.
    Purging,
    /// Split aborted in Raft (flip guaranteed not committed); conditional source unfence pending.
    Aborting,
}

/// Durable pending schema revision committed in Raft before primary fan-out activation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchemaPublication {
    pub table_id: TableId,
    pub target_schema: TableSchema,
}

/// Durable controller Raft record for an in-flight online table partition split (B5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSplitOp {
    pub op_id: u64,
    pub owner_token: u64,
    pub table_id: TableId,
    pub expected_epoch: u64,
    pub expected_schema_version: u64,
    pub source_partition: PartitionRange,
    pub source_group: ReplicaGroupRecord,
    pub split_key: Vec<u8>,
    pub new_partition_id: PartitionId,
    pub target_group: ReplicaGroupRecord,
    pub phase: TableSplitPhase,
    pub started_at_ms: u64,
}

impl TableSplitOp {
    pub fn validate(&self) -> Result<()> {
        if self.op_id == 0 || self.owner_token == 0 {
            return Err(Error::InvalidArgument(
                "table split op_id and owner_token must be nonzero".into(),
            ));
        }
        self.table_id.validate()?;
        self.source_partition.validate()?;
        self.source_group.validate()?;
        self.new_partition_id.validate()?;
        self.target_group.validate()?;
        if self.source_partition.table_id != self.table_id {
            return Err(Error::InvalidArgument(
                "table split source_partition table_id mismatch".into(),
            ));
        }
        if self.split_key.is_empty()
            || self.split_key.len() > MAX_BOUNDARY_BYTES
            || self.split_key.as_slice() <= self.source_partition.start_key.as_slice()
            || self
                .source_partition
                .end_key
                .as_deref()
                .is_some_and(|end| self.split_key.as_slice() >= end)
        {
            return Err(Error::InvalidArgument(
                "table split_key must lie strictly inside source partition".into(),
            ));
        }
        if self.source_partition.group_id != self.source_group.group_id
            || self.source_group.group_id == self.target_group.group_id
            || self
                .source_group
                .members
                .iter()
                .any(|m| self.target_group.members.contains(m))
            || self.owner_token != self.op_id
            || self.expected_epoch == u64::MAX
            || self.source_partition.id == self.new_partition_id
        {
            return Err(Error::InvalidArgument(
                "invalid split ownership, epoch or group binding".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn validate_split_op_ref(table_id: &TableId, op_id: u64) -> Result<()> {
    table_id.validate()?;
    (op_id != 0)
        .then_some(())
        .ok_or_else(|| Error::InvalidArgument("table split op_id must be nonzero".into()))
}

pub(super) fn validate_directory_and_groups(
    expected_table_id: TableId,
    directory: &PartitionDirectorySnapshot,
    replica_groups: &[ReplicaGroupRecord],
    mismatch_label: &str,
) -> Result<()> {
    directory.validate()?;
    if directory.table_id != expected_table_id {
        return Err(Error::InvalidArgument(
            format!("partition directory table_id mismatches {mismatch_label}").into(),
        ));
    }
    replica_groups
        .iter()
        .try_for_each(ReplicaGroupRecord::validate)
}

pub(super) fn validate_table_and_directory(
    schema: &TableSchema,
    directory: &PartitionDirectorySnapshot,
    replica_groups: &[ReplicaGroupRecord],
) -> Result<()> {
    schema.validate()?;
    validate_directory_and_groups(schema.id, directory, replica_groups, "table schema id")
}

pub(super) fn validate_platform_table_id_batch(records: &[PlatformTableIdRecord]) -> Result<()> {
    if records.is_empty() || records.len() > MAX_ENSURE_PLATFORM_TABLES {
        return Err(Error::InvalidArgument(
            format!(
                "platform table id batch must contain 1..={MAX_ENSURE_PLATFORM_TABLES} entries"
            )
            .into(),
        ));
    }
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for record in records {
        record.validate()?;
        if !names.insert(record.name()) || !ids.insert(record.table_id()) {
            return Err(Error::InvalidArgument(
                format!("duplicate platform table '{}' in id batch", record.name()).into(),
            ));
        }
    }
    Ok(())
}
