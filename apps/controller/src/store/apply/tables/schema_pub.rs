use super::super::{ApplyRejection, ApplyResult};
use crate::store::{
    PARTITION_DIRECTORIES_TABLE, TABLE_CATALOG_TABLE, TABLE_SCHEMA_PUBLICATIONS_TABLE,
    TABLE_SPLIT_OPS_TABLE,
    commands::{ApplyOutcome, RaftMeta, TableSchemaPublication},
    snapshot::{CatalogSnapshotDelta, SnapshotDelta},
};
use contracts::table::{TableId, TableSchema, TableSchemaUpdate, directory_epoch_mismatch_message};

pub(super) fn find_table_schema_by_id(
    tbl: &volume::kv::Table<'_, '_, &[u8], &[u8]>,
    table_id: TableId,
) -> ApplyResult<TableSchema> {
    for row in tbl.iter()? {
        let (_, val) = row?;
        let candidate = TABLE_CATALOG_TABLE.codec().decode(val.value())?;
        if candidate.id == table_id {
            return Ok(candidate);
        }
    }
    Err(ApplyRejection::not_found(format!("table {table_id} not found")).into())
}

pub(super) fn ensure_no_pending_schema_publication(
    tx: &volume::kv::WriteTransaction<'_>,
    table_id: TableId,
) -> ApplyResult<()> {
    let key = table_id.get().to_be_bytes();
    let pub_tbl = tx.open_table(TABLE_SCHEMA_PUBLICATIONS_TABLE.def())?;
    if let Some(pub_rec) = TABLE_SCHEMA_PUBLICATIONS_TABLE.get_from(&pub_tbl, key.as_slice())? {
        return Err(ApplyRejection::conflict(format!(
            "table {table_id} has pending schema publication at version {}",
            pub_rec.target_schema.schema_version
        ))
        .into());
    }
    Ok(())
}

pub(super) fn ensure_schema_version_for_split(
    tx: &volume::kv::WriteTransaction<'_>,
    table_id: TableId,
    expected_schema_version: u64,
    phase: &str,
) -> ApplyResult<()> {
    let tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let current_schema = find_table_schema_by_id(&tbl, table_id)?;
    if current_schema.schema_version != expected_schema_version {
        return Err(ApplyRejection::conflict(format!(
            "stale table schema version at split {phase}: expected {expected_schema_version}, current {}",
            current_schema.schema_version
        ))
        .into());
    }
    Ok(())
}

fn same_pending_schema_target(existing: &TableSchema, candidate: &TableSchema) -> bool {
    existing.id == candidate.id
        && existing.schema_version == candidate.schema_version
        && existing
            .stream_specification
            .as_ref()
            .map(|s| (s.enabled, s.view_type))
            == candidate
                .stream_specification
                .as_ref()
                .map(|s| (s.enabled, s.view_type))
}

pub(super) fn apply_update_table_schema(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    expected_schema_version: u64,
    update: &TableSchemaUpdate,
) -> ApplyResult {
    let tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let schema = find_table_schema_by_id(&tbl, table_id)?;
    drop(tbl);

    let key = table_id.get().to_be_bytes();
    let split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    if let Some(op) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, key.as_slice())? {
        return Err(ApplyRejection::conflict(format!(
            "table {table_id} has active split op {} in phase {:?}",
            op.op_id, op.phase
        ))
        .into());
    }
    drop(split_tbl);

    let mut pub_tbl = tx.open_table(TABLE_SCHEMA_PUBLICATIONS_TABLE.def())?;
    let pending = TABLE_SCHEMA_PUBLICATIONS_TABLE.get_from(&pub_tbl, key.as_slice())?;

    // Always compare against the committed catalog revision, even during a
    // pending disable. Reconciliation can finish an already-committed target
    // independently of any stale client request.
    let mut candidate = schema.clone();
    let changed = candidate
        .apply_schema_update(expected_schema_version, update)
        .map_err(|err| match err {
            model::Error::Conflict(message) => ApplyRejection::conflict(message.to_string()),
            other => ApplyRejection::invalid(other),
        })?;

    if let Some(existing) = pending {
        if same_pending_schema_target(&existing.target_schema, &candidate) {
            return Ok((
                ApplyOutcome::Ok {
                    revision: meta.revision,
                    audit: None,
                },
                SnapshotDelta::default(),
            ));
        }
        return Err(ApplyRejection::conflict(format!(
            "table {table_id} has pending schema publication at version {}",
            existing.target_schema.schema_version
        ))
        .into());
    }

    if !changed {
        return Ok((
            ApplyOutcome::Ok {
                revision: meta.revision,
                audit: None,
            },
            SnapshotDelta::default(),
        ));
    }

    // Publication order is directional: all primaries must emit before enabling
    // the advertised stream, but the catalog must stop advertising it before
    // ANY primary is permitted to stop emitting. Both orders use the same
    // durable pending record to resume fan-out after partial failure or restart.
    let mut upsert_tables = Vec::new();
    if schema.stream_enabled() && !candidate.stream_enabled() {
        let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
        TABLE_CATALOG_TABLE.put_into(&mut tbl, candidate.name.as_bytes(), &candidate)?;
        upsert_tables.push(candidate.clone());
    }
    let pub_rec = TableSchemaPublication {
        table_id,
        target_schema: candidate,
    };
    TABLE_SCHEMA_PUBLICATIONS_TABLE.put_into(&mut pub_tbl, key.as_slice(), &pub_rec)?;
    drop(pub_tbl);

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            upsert_tables,
            schema_publications: [(table_id, Some(pub_rec))].into(),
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

pub(super) fn apply_complete_table_schema_publication(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    table_id: TableId,
    schema_version: u64,
    expected_directory_epoch: u64,
) -> ApplyResult {
    table_id.validate().map_err(ApplyRejection::invalid)?;
    if schema_version == 0 || expected_directory_epoch == 0 {
        return Err(ApplyRejection::invalid_arg(
            "complete_table_schema_publication requires nonzero schema_version and directory epoch",
        )
        .into());
    }

    let mut tbl = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let current = find_table_schema_by_id(&tbl, table_id)?;

    let key = table_id.get().to_be_bytes();
    let split_tbl = tx.open_table(TABLE_SPLIT_OPS_TABLE.def())?;
    if let Some(op) = TABLE_SPLIT_OPS_TABLE.get_from(&split_tbl, key.as_slice())? {
        return Err(ApplyRejection::conflict(format!(
            "table {table_id} has active split op {} in phase {:?}",
            op.op_id, op.phase
        ))
        .into());
    }
    drop(split_tbl);

    let dir_tbl = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    let dir = PARTITION_DIRECTORIES_TABLE
        .get_from(&dir_tbl, key.as_slice())?
        .ok_or_else(|| {
            ApplyRejection::not_found(format!(
                "partition directory for table {table_id} not found"
            ))
        })?;
    drop(dir_tbl);

    let mut pub_tbl = tx.open_table(TABLE_SCHEMA_PUBLICATIONS_TABLE.def())?;
    let Some(pub_rec) = TABLE_SCHEMA_PUBLICATIONS_TABLE.get_from(&pub_tbl, key.as_slice())? else {
        if current.schema_version == schema_version {
            return Ok((
                ApplyOutcome::Ok {
                    revision: meta.revision,
                    audit: None,
                },
                SnapshotDelta::default(),
            ));
        }
        return Err(ApplyRejection::conflict(format!(
            "no pending schema publication for table {table_id} at version {schema_version}"
        ))
        .into());
    };
    if pub_rec.target_schema.schema_version != schema_version {
        return Err(ApplyRejection::conflict(format!(
            "pending schema publication version mismatch for table {table_id}: expected {schema_version}, pending {}",
            pub_rec.target_schema.schema_version
        ))
        .into());
    }
    if dir.epoch != expected_directory_epoch {
        return Err(ApplyRejection::conflict(directory_epoch_mismatch_message(
            expected_directory_epoch,
            dir.epoch,
        ))
        .into());
    }

    TABLE_CATALOG_TABLE.put_into(
        &mut tbl,
        pub_rec.target_schema.name.as_bytes(),
        &pub_rec.target_schema,
    )?;
    drop(tbl);

    pub_tbl.remove(key.as_slice())?;
    drop(pub_tbl);

    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        catalog: CatalogSnapshotDelta {
            upsert_tables: vec![pub_rec.target_schema],
            schema_publications: [(table_id, None)].into(),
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
