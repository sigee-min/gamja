//! Apply handlers for hidden generation table creation, atomic catalog CAS swap, and retirement drop.

use super::{
    ApplyRejection, ApplyResult,
    platform_ids::TableIdOwners,
    tables::{advance_table_counters, validate_partition_groups},
};
use crate::audit::{AuditInput, append_audit_entry};
use crate::store::{
    AUDIT_LOG, MAX_RECORDS, PARTITION_DIRECTORIES_TABLE, PLATFORM_TABLE_IDS_TABLE,
    REPLICA_GROUPS_TABLE, TABLE_CATALOG_TABLE, TABLE_GENERATIONS_TABLE, TABLE_SPLIT_OPS_TABLE,
    commands::{ApplyOutcome, RaftMeta, StoredGenerationTable},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta, TopologySnapshotDelta},
};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{
        PartitionDirectorySnapshot, TableGeneration, TableId, TableSchema, table_id_conflict,
        table_id_exists_message,
    },
};

pub(super) fn apply_create_generation_table(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    schema: TableSchema,
    generation: TableGeneration,
    directory: PartitionDirectorySnapshot,
    replica_groups: Vec<ReplicaGroupRecord>,
    audit: Option<AuditInput>,
) -> ApplyResult {
    schema.validate().map_err(ApplyRejection::invalid)?;
    generation.validate().map_err(ApplyRejection::invalid)?;
    directory.validate().map_err(ApplyRejection::invalid)?;
    if directory.table_id != schema.id {
        return Err(ApplyRejection::invalid_arg(
            "partition directory table_id mismatches generation table schema id",
        )
        .into());
    }
    for group in &replica_groups {
        group.validate().map_err(ApplyRejection::invalid)?;
    }

    let tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let mut gen_tbl = tx.open_table(TABLE_GENERATIONS_TABLE.def())?;
    if gen_tbl.len()? >= MAX_RECORDS {
        return Err(ApplyRejection::resource_exhausted("table_generations limit reached").into());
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
    drop(tbl);

    let mut grp_tbl = tx.open_table(REPLICA_GROUPS_TABLE.def())?;
    validate_partition_groups(&grp_tbl, &directory, &replica_groups)?;
    for group in &replica_groups {
        REPLICA_GROUPS_TABLE.put_into(&mut grp_tbl, group.group_id.as_bytes().as_slice(), group)?;
    }
    drop(grp_tbl);

    let stored = StoredGenerationTable { schema, generation };
    TABLE_GENERATIONS_TABLE.put_into(&mut gen_tbl, dir_key.as_slice(), &stored)?;
    drop(gen_tbl);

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

    advance_table_counters(meta, Some(stored.schema.id), &directory);
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);

    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups,
            ..TopologySnapshotDelta::default()
        },
        catalog: CatalogSnapshotDelta {
            upsert_generation_tables: vec![stored],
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

pub(super) fn apply_swap_table_generation(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_name: String,
    expected_old_table_id: TableId,
    new_table_id: TableId,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let old_schema = TABLE_CATALOG_TABLE
        .get_from(&tbl, table_name.as_bytes())?
        .ok_or_else(|| ApplyRejection::not_found(format!("table '{table_name}' not found")))?;
    if old_schema.id != expected_old_table_id {
        return Err(ApplyRejection::conflict(format!(
            "table '{table_name}' generation CAS mismatch: expected {}, actual {}",
            expected_old_table_id.get(),
            old_schema.id.get()
        ))
        .into());
    }

    let mut gen_tbl = tx.open_table(TABLE_GENERATIONS_TABLE.def())?;
    let new_key = new_table_id.get().to_be_bytes();
    let new_entry = TABLE_GENERATIONS_TABLE
        .get_from(&gen_tbl, new_key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!(
                "hidden generation table {} not found",
                new_table_id.get()
            ))
        })?;
    if new_entry.schema.name != table_name {
        return Err(ApplyRejection::conflict(format!(
            "hidden generation table {} belongs to '{}', not '{table_name}'",
            new_table_id.get(),
            new_entry.schema.name
        ))
        .into());
    }

    let mut row = super::rag::by_name(tx, &table_name)?;
    let retired = if let Some(row) = &mut row {
        let mut pending = row
            .pending
            .take()
            .ok_or_else(|| ApplyRejection::conflict("no pending generation"))?;
        if row.active.table_id != expected_old_table_id
            || pending.table_id != new_table_id
            || row.retiring.is_some()
        {
            return Err(ApplyRejection::conflict("binding swap CAS mismatch").into());
        }
        let actor = audit
            .as_ref()
            .ok_or_else(|| ApplyRejection::invalid_arg("missing activation time"))?;
        super::rag::require_owner(tx, actor, expected_old_table_id)?;
        let ts = actor.timestamp_ms;
        pending.activated_at_ms = Some(ts.max(row.active.activated_at_ms.unwrap_or_default()));
        let retired = row.active.metadata();
        row.retiring = Some(std::mem::replace(&mut row.active, pending));
        Some(retired)
    } else {
        None
    };
    // Move active schema into TABLE_GENERATIONS_TABLE for draining, and promote new_entry into TABLE_CATALOG_TABLE.
    let retired_entry = StoredGenerationTable {
        schema: old_schema.clone(),
        generation: retired.unwrap_or_else(|| TableGeneration {
            n: new_entry.generation.n.saturating_sub(1),
            provider_fingerprint: format!("retired-{}", old_schema.id.get()),
            activated_at_ms: None,
        }),
    };
    let old_key = old_schema.id.get().to_be_bytes();
    gen_tbl.remove(new_key.as_slice())?;
    TABLE_GENERATIONS_TABLE.put_into(&mut gen_tbl, old_key.as_slice(), &retired_entry)?;
    drop(gen_tbl);

    TABLE_CATALOG_TABLE.put_into(&mut tbl, table_name.as_bytes(), &new_entry.schema)?;
    drop(tbl);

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

    let mut delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_tables: vec![(expected_old_table_id, table_name)],
            upsert_tables: vec![new_entry.schema],
            upsert_generation_tables: vec![retired_entry],
            delete_generation_tables: vec![new_table_id],
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    if let Some(row) = row {
        super::rag::commit(tx, &mut delta, row)?;
    }
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: entry,
        },
        delta,
    ))
}

pub(super) fn apply_drop_generation_table(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    audit: Option<AuditInput>,
) -> ApplyResult {
    let tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    for active in TABLE_CATALOG_TABLE.scan(&tbl)? {
        if active.id == table_id {
            return Err(ApplyRejection::conflict(format!(
                "cannot drop active generation table {} for '{}'",
                table_id.get(),
                active.name
            ))
            .into());
        }
    }
    drop(tbl);

    let key = table_id.get().to_be_bytes();
    let mut gen_tbl = tx.open_table(TABLE_GENERATIONS_TABLE.def())?;
    if gen_tbl.remove(key.as_slice())?.is_none() {
        return Err(ApplyRejection::not_found(format!(
            "hidden generation table {} not found",
            table_id.get()
        ))
        .into());
    }
    drop(gen_tbl);

    let mut dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    dir_tbl.remove(key.as_slice())?;
    drop(dir_tbl);

    let mut split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    split_tbl.remove(key.as_slice())?;
    drop(split_tbl);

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
            delete_generation_tables: vec![table_id],
            delete_directories: vec![table_id],
            delete_split_ops: vec![table_id],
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
