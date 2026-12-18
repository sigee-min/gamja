//! Apply handlers for hidden generation table creation, atomic catalog CAS swap, and retirement drop.

use super::{
    ApplyRejection, ApplyResult,
    tables::{InstallTarget, commit_topology_delta, install_table},
};
use crate::audit::AuditInput;
use crate::store::{
    PARTITION_DIRECTORIES_TABLE, TABLE_CATALOG_TABLE, TABLE_GENERATIONS_TABLE,
    TABLE_SPLIT_OPS_TABLE,
    commands::{RaftMeta, StoredGenerationTable},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta},
};
use contracts::{
    controller::ReplicaGroupRecord,
    table::{PartitionDirectorySnapshot, TableGeneration, TableId, TableSchema},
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
    install_table(
        tx,
        meta,
        InstallTarget::Generation(StoredGenerationTable { schema, generation }),
        directory,
        replica_groups,
        audit,
    )
}

pub(in crate::store) fn apply_swap_table_generation(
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
        pending.activated_at_ms = Some(
            actor
                .timestamp_ms
                .max(row.active.activated_at_ms.unwrap_or_default()),
        );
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
    commit_topology_delta(tx, meta, audit, delta)
}

pub(in crate::store) fn apply_drop_generation_table(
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

    tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?
        .remove(key.as_slice())?;
    tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?
        .remove(key.as_slice())?;

    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            delete_generation_tables: vec![table_id],
            delete_directories: vec![table_id],
            delete_split_ops: vec![table_id],
            ..CatalogSnapshotDelta::default()
        },
        ..SnapshotDelta::default()
    };
    commit_topology_delta(tx, meta, audit, delta)
}
