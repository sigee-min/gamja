//! Deterministic Raft projection. No participant makes a lease decision here.
use super::*;
use crate::store::publication::{CLOSED, Image, PENDING, Pending, Step, fingerprint};
use contracts::table::{TableIdCatalog, ddl_publication::Change, decision::Outcome};
use stack::publication::Preparation;

fn conflict() -> ApplyError {
    ApplyRejection::conflict("table publication conflict").into()
}
fn success(meta: &RaftMeta) -> (ApplyOutcome, SnapshotDelta) {
    (
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        SnapshotDelta::default(),
    )
}

// Consult transaction state, including earlier commands in a coalesced batch.
pub(super) fn check_conflicts(
    tx: &volume::kv::WriteTransaction<'_>,
    cmd: &ControllerCommand,
) -> ApplyResult<()> {
    use ControllerCommand::*;
    if matches!(cmd, TablePublication { .. }) {
        return Ok(());
    }
    let tbl = tx.open_table(PENDING.def())?;
    if tbl.len()? == 0 {
        return Ok(());
    }
    let mut reserved = 0;
    for work in PENDING.scan(&tbl)? {
        let s = &work.image.plan.schema;
        let overlaps = |schema: &TableSchema| schema.name == s.name || schema.id == s.id;
        let clash = match cmd {
            CreateTable { schema, .. } => overlaps(schema),
            CreateGenerationTable(c) => overlaps(&c.schema),
            DeleteTable { table_name, .. } => table_name == &s.name,
            SwapTableGeneration {
                table_name,
                expected_old_table_id,
                new_table_id,
                ..
            } => table_name == &s.name || *expected_old_table_id == s.id || *new_table_id == s.id,
            ReservePlatformTableIds { records, .. } => records.iter().any(|r| r.table_id() == s.id),
            BeginTableSplit { op } => op.table_id == s.id,
            UpdateTableSchema { table_id, .. }
            | CompleteTableSchemaPublication { table_id, .. }
            | DropGenerationTable { table_id, .. }
            | FlipPartitionDirectory { table_id, .. }
            | SealTableSplit { table_id, .. }
            | AbortTableSplit { table_id, .. }
            | CompleteTableSplit { table_id, .. } => *table_id == s.id,
            _ => false,
        };
        if clash {
            return Err(conflict());
        }
        reserved += u64::from(work.image.plan.change == Change::Create);
    }
    if matches!(cmd, CreateTable { .. })
        && tx.open_table(TABLE_CATALOG_TABLE.def())?.len()? + reserved >= MAX_RECORDS
    {
        return Err(conflict());
    }
    Ok(())
}

fn record(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    work: Pending,
) -> ApplyResult {
    let id = work.image.plan.schema.id;
    PENDING.put(tx, &id.get().to_be_bytes(), &work)?;
    meta.revision = meta.revision.saturating_add(1);
    let (result, mut delta) = success(meta);
    delta.catalog.pending_ddl.insert(id, Some(work));
    Ok((result, delta))
}

fn prepare(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    image: Image,
) -> ApplyResult {
    let s = &image.plan.schema;
    let key = s.id.get().to_be_bytes();
    if tx
        .open_table(CLOSED.def())?
        .get(image.reference.decision.key().as_slice())?
        .is_some()
    {
        return Err(conflict());
    }
    let mut reserved = 0;
    for old in PENDING.scan(&tx.open_table(PENDING.def())?)? {
        if old.image == image {
            return Ok(success(meta));
        }
        if old.image.reference.decision.logical_key() == image.reference.decision.logical_key()
            || old.image.plan.schema.id == s.id
            || old.image.plan.schema.name == s.name
        {
            return Err(conflict());
        }
        reserved += u64::from(old.image.plan.change == Change::Create);
    }
    // Bound the conflict set and recovery work independently of catalog size.
    if tx.open_table(PENDING.def())?.len()? >= contracts::table::decision::MAX_DECISION_PAGE as u64
    {
        return Err(ApplyRejection::resource_exhausted("table publication backlog full").into());
    }
    let catalog = tx.open_table(TABLE_CATALOG_TABLE.def())?;
    let dirs = tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?;
    super::super::rag::refuse_bound_id(tx, s.id)?;
    let current = TABLE_CATALOG_TABLE.get_from(&catalog, s.name.as_bytes())?;
    let directory = PARTITION_DIRECTORIES_TABLE.get_from(&dirs, &key)?;
    schema_pub::ensure_no_pending_schema_publication(tx, s.id)?;
    if tx
        .open_table(TABLE_SPLIT_OPS_TABLE.def())?
        .get(key.as_slice())?
        .is_some()
    {
        return Err(conflict());
    }
    if image.plan.change == Change::Create {
        let platform = tx.open_table(PLATFORM_TABLE_IDS_TABLE.def())?;
        let owners = TableIdOwners {
            catalog: &catalog,
            directories: &dirs,
            platform: &platform,
        };
        if !TableIdCatalog::is_next_user_id(meta.next_table_id, s.id)
            .map_err(ApplyRejection::invalid)?
            || current.is_some()
            || owners.holder(s.id)?.is_some()
            || catalog.len()? + reserved >= MAX_RECORDS
            || image.placement.epoch != 1
        {
            return Err(conflict());
        }
        for (i, part) in image.placement.partitions.iter().enumerate() {
            if part.id.get() != meta.next_partition_id.max(1).saturating_add(i as u64)
                || part.epoch != 1
            {
                return Err(conflict());
            }
        }
        validate_partition_groups(
            &tx.open_table(REPLICA_GROUPS_TABLE.def())?,
            &image.placement,
            &[],
        )?;
        advance_table_counters(meta, Some(s.id), &image.placement);
    } else if current.as_ref() != Some(s) || directory.as_ref() != Some(&image.placement) {
        return Err(conflict());
    }
    record(
        tx,
        meta,
        Pending {
            image,
            committed: false,
        },
    )
}

fn resolve(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    p: Preparation,
    outcome: Outcome,
) -> ApplyResult {
    let key = p.decision.key();
    let proof = (fingerprint(&p)?, outcome);
    if let Some(old) = CLOSED.get_from(&tx.open_table(CLOSED.def())?, &key)? {
        return if old == proof {
            Ok(success(meta))
        } else {
            Err(conflict())
        };
    }
    let pending = PENDING
        .scan(&tx.open_table(PENDING.def())?)?
        .into_iter()
        .find(|w| w.image.reference.decision.logical_key() == p.decision.logical_key());
    if let Some(mut work) = pending {
        if work.image.reference != p {
            return Err(conflict());
        }
        if outcome == Outcome::Commit {
            if work.committed {
                return Ok(success(meta));
            }
            work.committed = true;
            return record(tx, meta, work);
        }
        if work.committed {
            return Err(conflict());
        }
        let id = work.image.plan.schema.id;
        PENDING.delete(tx, &id.get().to_be_bytes())?;
        CLOSED.put(tx, &key, &proof)?;
        meta.revision = meta.revision.saturating_add(1);
        let (result, mut delta) = success(meta);
        delta.catalog.pending_ddl.insert(id, None);
        return Ok((result, delta));
    }
    // Abort can overtake a delayed prepare.
    if outcome != Outcome::Abort {
        return Err(conflict());
    }
    CLOSED.put(tx, &key, &proof)?;
    Ok(success(meta))
}

fn activate(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    id: TableId,
    digest: [u8; 32],
) -> ApplyResult {
    let key = id.get().to_be_bytes();
    let Some(work) = PENDING.get_from(&tx.open_table(PENDING.def())?, &key)? else {
        return Ok(success(meta));
    };
    let image = work.image;
    if !work.committed || fingerprint(&image.reference)? != digest {
        return Err(conflict());
    }
    let s = &image.plan.schema;
    let (result, mut delta) = match &image.plan.change {
        Change::CreateIndex(_) | Change::RetainIndex => return Err(conflict()),
        Change::Create => apply_create_table(tx, meta, s.clone(), image.placement, vec![], None)?,
        Change::Delete => apply_delete_table(tx, meta, s.name.clone(), None)?,
        Change::Stream(_) => {
            // The committed reservation fenced every reader throughout fan-out.
            let next = image
                .plan
                .target()
                .map_err(ApplyRejection::invalid)?
                .ok_or_else(conflict)?;
            TABLE_CATALOG_TABLE.put(tx, s.name.as_bytes(), &next)?;
            meta.revision = meta.revision.saturating_add(1);
            meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
            let (result, mut delta) = success(meta);
            delta.catalog.upsert_tables.push(next);
            (result, delta)
        }
    };
    PENDING.delete(tx, &key)?;
    CLOSED.put(
        tx,
        &image.reference.decision.key(),
        &(digest, Outcome::Commit),
    )?;
    delta.catalog.pending_ddl.insert(id, None);
    Ok((result, delta))
}

pub(super) fn apply(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    step: Step,
) -> ApplyResult {
    match step {
        Step::Prepare(image) => prepare(tx, meta, *image),
        Step::Resolve { reference, outcome } => resolve(tx, meta, *reference, outcome),
        Step::Activate { id, digest } => activate(tx, meta, id, digest),
    }
}
