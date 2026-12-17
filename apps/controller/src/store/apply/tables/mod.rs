mod platform;
mod publication;
mod schema_pub;
mod split;

use self::schema_pub::{apply_complete_table_schema_publication, apply_update_table_schema};
use self::split::{
    FlipDirectoryInput, apply_begin_table_split, apply_complete_table_split,
    apply_flip_partition_directory, apply_split_transition,
};
use super::{
    ApplyError, ApplyRejection, ApplyResult,
    platform_ids::{TableIdOwners, apply_reserve_platform_table_ids},
};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_RECORDS, PARTITION_DIRECTORIES_TABLE, PLATFORM_TABLE_IDS_TABLE,
    REPLICA_GROUPS_TABLE, TABLE_CATALOG_TABLE, TABLE_SCHEMA_PUBLICATIONS_TABLE,
    TABLE_SPLIT_OPS_TABLE,
    commands::{ApplyOutcome, ControllerCommand, RaftMeta},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{
        PartitionDirectorySnapshot, TableId, TableSchema, table_id_conflict,
        table_id_exists_message, table_name_exists_message,
    },
};

pub(super) fn apply_create_table(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    schema: TableSchema,
    directory: PartitionDirectorySnapshot,
    replica_groups: Vec<ReplicaGroupRecord>,
    audit: Option<AuditInput>,
) -> ApplyResult {
    schema.validate().map_err(ApplyRejection::invalid)?;
    directory.validate().map_err(ApplyRejection::invalid)?;
    if directory.table_id != schema.id {
        return Err(ApplyRejection::invalid_arg(
            "partition directory table_id mismatches table schema id",
        )
        .into());
    }
    for group in &replica_groups {
        group.validate().map_err(ApplyRejection::invalid)?;
    }

    let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    if tbl.get(schema.name.as_bytes())?.is_some() {
        return Err(ApplyRejection::conflict(table_name_exists_message(&schema.name)).into());
    }
    if tbl.len()? >= MAX_RECORDS {
        return Err(ApplyRejection::resource_exhausted("table_catalog limit reached").into());
    }

    let dir_key = schema.id.get().to_be_bytes();
    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let holder = {
        let platform = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
        TableIdOwners {
            catalog: &tbl,
            directories: &dir_tbl,
            platform: &platform,
        }
        .holder(schema.id)?
    };
    match holder {
        None => {}
        Some(holder) if holder.starts_with(contracts::table::PLATFORM_TABLE_PREFIX) => {
            let err = table_id_conflict(schema.id, &schema.name, &holder);
            let message = err.message().unwrap_or_default().to_owned();
            return Err(ApplyRejection::conflict(message).into());
        }
        Some(_) => {
            return Err(ApplyRejection::conflict(table_id_exists_message(schema.id)).into());
        }
    }

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    validate_partition_groups(&grp_tbl, &directory, &replica_groups)?;
    for group in &replica_groups {
        REPLICA_GROUPS_TABLE.put_into(&mut grp_tbl, group.group_id.as_bytes().as_slice(), group)?;
    }
    drop(grp_tbl);

    TABLE_CATALOG_TABLE.put_into(&mut tbl, schema.name.as_bytes(), &schema)?;
    drop(tbl);

    PARTITION_DIRECTORIES_TABLE.put_into(&mut dir_tbl, dir_key.as_slice(), &directory)?;
    drop(dir_tbl);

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

    advance_table_counters(meta, Some(schema.id), &directory);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups,
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_tables: vec![schema],
            upsert_directories: vec![directory],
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

pub(super) fn apply_delete_table(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_name: String,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let schema = TABLE_CATALOG_TABLE
        .get_from(&tbl, table_name.as_bytes())?
        .ok_or_else(|| ApplyRejection::not_found(format!("table '{table_name}' not found")))?;
    let dir_key = schema.id.get().to_be_bytes();
    if tx
        .open_table(TABLE_SPLIT_OPS_TABLE.def())?
        .get(dir_key.as_slice())?
        .is_some()
    {
        return Err(ApplyRejection::conflict("table has an active split").into());
    }
    tbl.remove(table_name.as_bytes())?;
    drop(tbl);

    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    dir_tbl.remove(dir_key.as_slice())?;
    drop(dir_tbl);

    let mut pub_tbl = tx.open_table(TABLE_SCHEMA_PUBLICATIONS_TABLE.def())?;
    pub_tbl.remove(dir_key.as_slice())?;
    drop(pub_tbl);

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

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_tables: vec![(schema.id, schema.name)],
            delete_directories: vec![schema.id],
            schema_publications: [(schema.id, None)].into(),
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

pub(super) fn validate_partition_groups(
    grp_tbl: &volume::kv::Table<'_, '_, &[u8], &[u8]>,
    directory: &PartitionDirectorySnapshot,
    replica_groups: &[ReplicaGroupRecord],
) -> std::result::Result<(), ApplyError> {
    for part in &directory.partitions {
        let in_batch = replica_groups.iter().any(|g| g.group_id == part.group_id);
        if !in_batch && grp_tbl.get(part.group_id.as_bytes().as_slice())?.is_none() {
            return Err(ApplyRejection::not_found(format!(
                "replica group {} not found for partition",
                part.group_id
            ))
            .into());
        }
    }
    Ok(())
}

pub(super) fn advance_table_counters(
    meta: &mut RaftMeta,
    table_id: Option<TableId>,
    directory: &PartitionDirectorySnapshot,
) {
    if let Some(tid) = table_id {
        meta.next_table_id = meta.next_table_id.max(tid.get().saturating_add(1));
    }
    for part in &directory.partitions {
        meta.next_partition_id = meta.next_partition_id.max(part.id.get().saturating_add(1));
    }
}

pub(super) fn apply_tables_command(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: ControllerCommand,
) -> ApplyResult {
    publication::check_conflicts(tx, &cmd)?;
    match &cmd {
        ControllerCommand::DeleteTable { table_name, .. }
            if super::rag::by_name(tx, table_name)?.is_some() =>
        {
            return Err(ApplyRejection::conflict("use bound generation drop").into());
        }
        ControllerCommand::DropGenerationTable { table_id, .. }
        | ControllerCommand::UpdateTableSchema { table_id, .. } => {
            super::rag::refuse_bound_id(tx, *table_id)?
        }
        _ => {}
    }
    match cmd {
        ControllerCommand::TablePublication { step } => publication::apply(tx, meta, step),
        ControllerCommand::CreateTable {
            schema,
            directory,
            replica_groups,
            audit,
        } => apply_create_table(
            tx,
            meta,
            *schema,
            *directory,
            replica_groups,
            audit.map(|a| *a),
        ),
        ControllerCommand::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update,
        } => apply_update_table_schema(tx, meta, table_id, expected_schema_version, &update),
        ControllerCommand::CompleteTableSchemaPublication {
            table_id,
            schema_version,
            expected_directory_epoch,
        } => apply_complete_table_schema_publication(
            tx,
            meta,
            table_id,
            schema_version,
            expected_directory_epoch,
        ),
        ControllerCommand::DeleteTable { table_name, audit } => {
            apply_delete_table(tx, meta, table_name, audit.map(|a| *a))
        }
        ControllerCommand::CreatePlatformTable {
            record,
            expected_revision,
            audit,
        } => platform::create(tx, meta, *record, expected_revision, audit.map(|a| *a)),
        ControllerCommand::ReservePlatformTableIds { records, audit } => {
            apply_reserve_platform_table_ids(tx, meta, records, audit.map(|a| *a))
        }
        ControllerCommand::BeginTableSplit { op } => apply_begin_table_split(tx, meta, *op),
        ControllerCommand::SealTableSplit {
            table_id,
            op_id,
            groups,
        } => apply_split_transition(tx, meta, table_id, op_id, Some(*groups)),
        ControllerCommand::AbortTableSplit { table_id, op_id } => {
            apply_split_transition(tx, meta, table_id, op_id, None)
        }
        ControllerCommand::CompleteTableSplit { table_id, op_id } => {
            apply_complete_table_split(tx, meta, table_id, op_id)
        }
        ControllerCommand::FlipPartitionDirectory {
            table_id,
            expected_epoch,
            op_id,
            directory,
            replica_groups,
            audit,
        } => apply_flip_partition_directory(
            tx,
            meta,
            FlipDirectoryInput {
                table_id,
                expected_epoch,
                op_id: op_id.map(std::num::NonZeroU64::get),
                directory: *directory,
                replica_groups: replica_groups.into_vec(),
                audit: audit.map(|a| *a),
            },
        ),
        ControllerCommand::CreateGenerationTable(cmd) => super::rag::create(tx, meta, *cmd),
        ControllerCommand::DropBoundRagGeneration {
            policy_id,
            generation,
            audit,
        } => super::rag::drop_bound(tx, meta, policy_id, generation, *audit),
        ControllerCommand::SwapTableGeneration {
            table_name,
            expected_old_table_id,
            new_table_id,
            audit,
        } => super::table_generations::apply_swap_table_generation(
            tx,
            meta,
            table_name,
            expected_old_table_id,
            new_table_id,
            audit.map(|a| *a),
        ),
        ControllerCommand::DropGenerationTable { table_id, audit } => {
            super::table_generations::apply_drop_generation_table(
                tx,
                meta,
                table_id,
                audit.map(|a| *a),
            )
        }
        _ => Err(ApplyRejection::invalid_arg("unexpected non-tables command").into()),
    }
}
