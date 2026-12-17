use super::schema_pub::{ensure_no_pending_schema_publication, ensure_schema_version_for_split};
use super::{advance_table_counters, validate_partition_groups};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AGENTS_TABLE, AUDIT_LOG, PARTITION_DIRECTORIES_TABLE, REPLICA_GROUPS_TABLE,
    TABLE_SPLIT_OPS_TABLE,
    apply::{ApplyRejection, ApplyResult},
    commands::{ApplyOutcome, RaftMeta, TableSplitOp, TableSplitPhase},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use crate::table_split::{binding, build_split_directory};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{PartitionDirectorySnapshot, TableId, directory_epoch_mismatch_message},
};

pub(super) struct FlipDirectoryInput {
    pub(super) table_id: TableId,
    pub(super) expected_epoch: u64,
    pub(super) op_id: Option<u64>,
    pub(super) directory: PartitionDirectorySnapshot,
    pub(super) replica_groups: Vec<ReplicaGroupRecord>,
    pub(super) audit: Option<AuditInput>,
}

fn split_groups(
    tx: &volume::kv::WriteTransaction<'_>,
    op: &TableSplitOp,
    dir: &PartitionDirectorySnapshot,
) -> ApplyResult<Option<[ReplicaGroupRecord; 2]>> {
    let groups = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    let source = REPLICA_GROUPS_TABLE
        .get_from(&groups, op.source_group.group_id.as_bytes().as_slice())?
        .ok_or_else(|| ApplyRejection::conflict("missing source group"))?;
    let target =
        REPLICA_GROUPS_TABLE.get_from(&groups, op.target_group.group_id.as_bytes().as_slice())?;
    if !binding::successor(&op.source_group, &source)
        || source.group_id != op.source_partition.group_id
        || !dir.partitions.contains(&op.source_partition)
        || dir
            .partitions
            .iter()
            .any(|p| p.id != op.source_partition.id && p.group_id == source.group_id)
        || op.owner_token != op.op_id
        || !binding::independent(&source, &op.target_group, dir)
    {
        return Err(ApplyRejection::conflict("split source or target changed").into());
    }
    if source.members.len() == 1 && op.target_group.members.len() == 1 && target.is_none() {
        drop(groups);
        let agents = tx.open_table(AGENTS_TABLE.def())?;
        for group in [&source, &op.target_group] {
            if !AGENTS_TABLE
                .get_from(&agents, group.leader_replica.as_bytes().as_slice())?
                .is_some_and(|a| binding::standalone(group, &a))
            {
                return Err(ApplyRejection::conflict("invalid standalone split binding").into());
            }
        }
        return Ok(None);
    }
    let target = target.ok_or_else(|| ApplyRejection::conflict("missing live split target"))?;
    if !source.is_quorum_group()
        || !target.is_quorum_group()
        || !binding::successor(&op.target_group, &target)
    {
        return Err(ApplyRejection::conflict("invalid replicated split topology").into());
    }
    for row in groups.iter()? {
        let (_, value) = row?;
        let other = REPLICA_GROUPS_TABLE.codec().decode(value.value())?;
        if binding::overlaps_other(&source, &target, &other) {
            return Err(ApplyRejection::conflict("ambiguous replicated split membership").into());
        }
    }
    drop(groups);
    let agents = tx.open_table(AGENTS_TABLE.def())?;
    for group in [&source, &target] {
        if group.members.len() == 1 {
            // A lone heartbeat from a larger group is insufficient.
            crate::store::platform_ownership::verify_group(group, |id| {
                Ok(AGENTS_TABLE
                    .get_from(&agents, id.as_bytes().as_slice())?
                    .map(std::sync::Arc::new))
            })
            .map_err(|_| ApplyRejection::conflict("unconfirmed single-member split group"))?;
            continue;
        }
        for &id in &group.members {
            if !AGENTS_TABLE
                .get_from(&agents, id.as_bytes().as_slice())?
                .is_some_and(|a| binding::registered(group, id, &a))
            {
                return Err(ApplyRejection::conflict("unbound split group member").into());
            }
        }
    }
    Ok(Some([source, target]))
}

pub(super) fn apply_begin_table_split(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    op: TableSplitOp,
) -> ApplyResult {
    op.validate().map_err(ApplyRejection::invalid)?;
    if op.phase != TableSplitPhase::Preparing {
        return Err(
            ApplyRejection::invalid_arg("begin_table_split requires Preparing phase").into(),
        );
    }

    ensure_no_pending_schema_publication(tx, op.table_id)?;
    if super::platform::bound(tx, op.table_id)? {
        if op.expected_schema_version != 0
            || !binding::eligible(&op.target_group)
            || !binding::eligible(&op.source_group)
        {
            return Err(
                ApplyRejection::conflict("platform split requires replicated groups").into(),
            );
        }
    } else {
        ensure_schema_version_for_split(tx, op.table_id, op.expected_schema_version, "begin")?;
    }

    let key = op.table_id.get().to_be_bytes();
    let dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let current = PARTITION_DIRECTORIES_TABLE
        .get_from(&dir_tbl, key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!(
                "partition directory for table {} not found",
                op.table_id
            ))
        })?;
    drop(dir_tbl);

    if current.epoch != op.expected_epoch {
        return Err(ApplyRejection::conflict(directory_epoch_mismatch_message(
            op.expected_epoch,
            current.epoch,
        ))
        .into());
    }

    if let Some([source, target]) = split_groups(tx, &op, &current)?
        && (source != op.source_group || target != op.target_group)
    {
        return Err(ApplyRejection::conflict("split leadership changed before begin").into());
    }
    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    if let Some(existing) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, key.as_slice())? {
        return Err(ApplyRejection::conflict(format!(
            "table {} already has active split op {} in phase {:?}",
            op.table_id, existing.op_id, existing.phase
        ))
        .into());
    }
    TABLE_SPLIT_OPS_TABLE.put_into(&mut split_tbl, key.as_slice(), &op)?;
    drop(split_tbl);

    meta.next_partition_id = meta
        .next_partition_id
        .max(op.new_partition_id.get().saturating_add(1));
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            upsert_split_ops: vec![op],
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_split_transition(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    op_id: u64,
    expected_groups: Option<[ReplicaGroupRecord; 2]>,
) -> ApplyResult {
    table_id.validate().map_err(ApplyRejection::invalid)?;
    let key = table_id.get().to_be_bytes();
    let split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    let mut op = TABLE_SPLIT_OPS_TABLE
        .get_from(&split_tbl, key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!("no active split op for table {table_id}"))
        })?;
    if op.op_id != op_id {
        return Err(ApplyRejection::conflict(format!(
            "table split op_id mismatch: expected {}, active {}",
            op_id, op.op_id
        ))
        .into());
    }
    drop(split_tbl);
    // Raft serializes the transaction. Release each table handle before
    // consulting another so no split lock nests a topology or transfer lock.
    match expected_groups {
        Some(expected) if op.phase == TableSplitPhase::Preparing => {
            let dir = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
            let current = PARTITION_DIRECTORIES_TABLE
                .get_from(&dir, key.as_slice())?
                .ok_or_else(|| ApplyRejection::conflict("missing split directory"))?;
            drop(dir);
            if op.expected_epoch != current.epoch
                || split_groups(tx, &op, &current)?.as_ref() != Some(&expected)
            {
                return Err(ApplyRejection::conflict("stale split seal").into());
            }
            [op.source_group, op.target_group] = expected;
            op.phase = TableSplitPhase::Sealing;
        }
        None if op.phase != TableSplitPhase::Purging => {
            // Serialize the decision with FlipPartitionDirectory. A promotion alone
            // is resumable and cannot authorize abandoning a replicated transfer.
            if op.phase != TableSplitPhase::Aborting {
                let groups = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
                let target = REPLICA_GROUPS_TABLE
                    .get_from(&groups, op.target_group.group_id.as_bytes().as_slice())?;
                if target.is_none()
                    && (op.source_group.members.len() != 1 || op.target_group.members.len() != 1)
                {
                    return Err(ApplyRejection::conflict("missing split target").into());
                }
                if target.is_some_and(|target| {
                    crate::store::same_membership(&op.target_group.members, &target.members)
                }) {
                    return Err(
                        ApplyRejection::conflict("split target membership unchanged").into(),
                    );
                }
            }
            op.phase = TableSplitPhase::Aborting;
        }
        _ => return Err(ApplyRejection::conflict("invalid split transition").into()),
    }
    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    TABLE_SPLIT_OPS_TABLE.put_into(&mut split_tbl, key.as_slice(), &op)?;
    drop(split_tbl);

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            upsert_split_ops: vec![op],
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_complete_table_split(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    op_id: u64,
) -> ApplyResult {
    table_id.validate().map_err(ApplyRejection::invalid)?;
    let key = table_id.get().to_be_bytes();
    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    let Some(op) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, key.as_slice())? else {
        meta.revision = meta.revision.saturating_add(1);
        return Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    };
    if op.op_id != op_id {
        return Err(ApplyRejection::conflict(format!(
            "table split op_id mismatch: expected {}, active {}",
            op_id, op.op_id
        ))
        .into());
    }
    if matches!(
        op.phase,
        TableSplitPhase::Preparing | TableSplitPhase::Sealing
    ) {
        return Err(ApplyRejection::conflict(format!(
            "cannot complete split op {op_id} while still in Preparing phase"
        ))
        .into());
    }
    split_tbl.remove(key.as_slice())?;
    drop(split_tbl);

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_split_ops: vec![table_id],
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        delta,
    ))
}

pub(super) fn apply_flip_partition_directory(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    input: FlipDirectoryInput,
) -> ApplyResult {
    let FlipDirectoryInput {
        table_id,
        expected_epoch,
        op_id,
        directory,
        mut replica_groups,
        audit,
    } = input;
    table_id.validate().map_err(ApplyRejection::invalid)?;
    directory.validate().map_err(ApplyRejection::invalid)?;
    if directory.table_id != table_id {
        return Err(ApplyRejection::invalid_arg(
            "partition directory table_id mismatches command table_id",
        )
        .into());
    }
    for group in &replica_groups {
        group.validate().map_err(ApplyRejection::invalid)?;
    }

    ensure_no_pending_schema_publication(tx, table_id)?;
    let dir_key = table_id.get().to_be_bytes();
    let dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let current = PARTITION_DIRECTORIES_TABLE
        .get_from(&dir_tbl, dir_key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!(
                "partition directory for table {table_id} not found"
            ))
        })?;

    if current.epoch != expected_epoch {
        return Err(ApplyRejection::conflict(directory_epoch_mismatch_message(
            expected_epoch,
            current.epoch,
        ))
        .into());
    }
    if directory.epoch != expected_epoch.saturating_add(1) {
        return Err(ApplyRejection::conflict(format!(
            "partition directory epoch must advance from {expected_epoch} to {}, got {}",
            expected_epoch.saturating_add(1),
            directory.epoch
        ))
        .into());
    }

    drop(dir_tbl);
    let split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    let active = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, dir_key.as_slice())?;
    drop(split_tbl);
    let platform = super::platform::bound(tx, table_id)?;
    if platform
        && (expected_epoch == u64::MAX
            || !active.as_ref().is_some_and(|op| {
                op.phase == TableSplitPhase::Sealing && op.expected_schema_version == 0
            }))
    {
        return Err(ApplyRejection::conflict(
            "platform range reassignment requires a sealed split",
        )
        .into());
    }
    let updated_split_op = if let Some(mut op) = active {
        if op_id != Some(op.op_id) {
            return Err(ApplyRejection::conflict(format!(
                "table {table_id} has active split op {} (caller supplied {:?})",
                op.op_id, op_id
            ))
            .into());
        }
        match split_groups(tx, &op, &current)? {
            Some(live) => {
                // Replicated flips carry read-only preconditions. Never upsert them.
                if op.phase != TableSplitPhase::Sealing || replica_groups.as_slice() != live {
                    return Err(ApplyRejection::conflict("stale replicated split flip").into());
                }
                [op.source_group, op.target_group] = live;
                replica_groups.clear();
            }
            None if op.phase == TableSplitPhase::Preparing
                && replica_groups.as_slice() == std::slice::from_ref(&op.target_group) => {}
            None => return Err(ApplyRejection::conflict("invalid standalone split flip").into()),
        }
        let index = current
            .partitions
            .iter()
            .position(|p| p == &op.source_partition)
            .ok_or_else(|| ApplyRejection::conflict("source partition changed"))?;
        if op.expected_epoch != expected_epoch
            || build_split_directory(&current, index, &op)
                .map_err(ApplyRejection::invalid)?
                .0
                != directory
        {
            return Err(
                ApplyRejection::conflict("split directory does not match operation").into(),
            );
        }
        if !platform {
            ensure_schema_version_for_split(tx, table_id, op.expected_schema_version, "flip")?;
        } else {
            super::platform::verify_cover(tx, &directory)?;
        }
        op.phase = TableSplitPhase::Purging;

        Some(op)
    } else if let Some(req_op_id) = op_id {
        return Err(ApplyRejection::conflict(format!(
            "table split op {req_op_id} not found for table {table_id}"
        ))
        .into());
    } else {
        None
    };

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    validate_partition_groups(&grp_tbl, &directory, &replica_groups)?;
    for group in &replica_groups {
        REPLICA_GROUPS_TABLE.put_into(&mut grp_tbl, group.group_id.as_bytes().as_slice(), group)?;
    }
    drop(grp_tbl);

    if let Some(op) = &updated_split_op {
        TABLE_SPLIT_OPS_TABLE.put(tx, dir_key.as_slice(), op)?;
    }
    PARTITION_DIRECTORIES_TABLE.put(tx, dir_key.as_slice(), &directory)?;

    let entry = if let Some(audit_input) = audit {
        let mut audit_tbl = tx.open_table(AUDIT_LOG)?;
        Some(Box::new(append_audit_entry(
            &mut audit_tbl,
            &mut meta.audit_head_seq,
            &mut meta.audit_head_hash,
            audit_input,
        )?))
    } else {
        None
    };

    advance_table_counters(meta, None, &directory);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups,
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_directories: vec![directory],
            upsert_split_ops: updated_split_op.into_iter().collect(),
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}
