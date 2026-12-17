//! Only a fresh, empty table can receive an initial range. An adopted identity
//! may already own data elsewhere and must never be placed by a retry.
use super::*;
use crate::store::{AGENTS_TABLE, platform_ownership::verify_group};
use contracts::table::{PartitionId, PartitionRange, PlatformTableIdRecord};

pub(super) fn bound(tx: &volume::kv::WriteTransaction<'_>, id: TableId) -> ApplyResult<bool> {
    let ids = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
    Ok(PLATFORM_TABLE_IDS_TABLE
        .scan(&ids)?
        .iter()
        .any(|r| r.table_id() == id))
}

pub(super) fn create(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: PlatformTableIdRecord,
    expected_revision: u64,
    audit: Option<AuditInput>,
) -> ApplyResult {
    record.validate().map_err(ApplyRejection::invalid)?;
    if meta.revision != expected_revision {
        return Err(ApplyRejection::conflict("stale platform placement revision").into());
    }
    let table_id = record.table_id();
    let key = table_id.get().to_be_bytes();
    let ids = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
    if ids.get(record.name().as_bytes())?.is_some() || table_id.get() < meta.next_table_id {
        return Err(ApplyRejection::conflict("platform table already allocated").into());
    }
    drop(ids);
    let groups = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    let records = REPLICA_GROUPS_TABLE.scan(&groups)?;
    let agents = tx.open_table(AGENTS_TABLE.def())?;
    let member = |id: contracts::replication::ReplicaId| {
        Ok(AGENTS_TABLE
            .get_from(&agents, id.as_bytes().as_slice())?
            .map(std::sync::Arc::new))
    };
    let group =
        crate::table_split::initial_committed_group(records.iter(), member)?.ok_or_else(|| {
            ApplyRejection::resource_exhausted("platform placement unavailable: no committed group")
        })?;
    if records
        .iter()
        .any(|other| crate::table_split::binding::overlaps_other(group, group, other))
    {
        return Err(ApplyRejection::resource_exhausted(
            "platform placement unavailable: ambiguous membership",
        )
        .into());
    }
    verify_group(group, member).map_err(|_| {
        ApplyRejection::resource_exhausted("platform placement unavailable: unconfirmed group")
    })?;
    drop(agents);
    drop(groups);
    let directory = PartitionDirectorySnapshot {
        table_id,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(meta.next_partition_id.max(1)),
            table_id,
            start_key: Vec::new(),
            end_key: None,
            group_id: group.group_id,
            epoch: 1,
        }],
    };
    directory.validate().map_err(ApplyRejection::invalid)?;
    let (outcome, mut delta) = apply_reserve_platform_table_ids(tx, meta, vec![record], audit)?;
    PARTITION_DIRECTORIES_TABLE.put(tx, key.as_slice(), &directory)?;
    advance_table_counters(meta, None, &directory);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    delta.catalog.upsert_directories.push(directory);
    Ok((outcome, delta))
}

pub(super) fn verify_cover(
    tx: &volume::kv::WriteTransaction<'_>,
    directory: &PartitionDirectorySnapshot,
) -> ApplyResult<()> {
    let groups = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    let agents = tx.open_table(AGENTS_TABLE.def())?;
    for part in &directory.partitions {
        if part.epoch > directory.epoch {
            return Err(ApplyRejection::conflict("future platform range epoch").into());
        }
        let group = REPLICA_GROUPS_TABLE
            .get_from(&groups, part.group_id.as_bytes().as_slice())?
            .ok_or_else(|| ApplyRejection::conflict("missing platform group"))?;
        verify_group(&group, |id| {
            Ok(AGENTS_TABLE
                .get_from(&agents, id.as_bytes().as_slice())?
                .map(std::sync::Arc::new))
        })
        .map_err(|_| ApplyRejection::conflict("inactive platform group"))?;
    }
    Ok(())
}
