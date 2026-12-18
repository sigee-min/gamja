//! All ownership checks run against the applying transaction, including earlier batch writes.
use super::{ApplyRejection, ApplyResult, table_generations, tables};
use crate::{
    audit::AuditInput,
    store::{
        CreateGenerationTableCmd, RAG_BINDINGS, TABLE_CATALOG_TABLE, TABLE_GENERATIONS_TABLE,
        commands::{ApplyOutcome, RaftMeta},
        snapshot::SnapshotDelta,
    },
};
use contracts::table::{RagBinding, RagGeneration, TableId};

pub(super) fn by_name(
    tx: &volume::kv::WriteTransaction<'_>,
    name: &str,
) -> ApplyResult<Option<RagBinding>> {
    let rows = tx.open_table(RAG_BINDINGS.def())?;
    Ok(RAG_BINDINGS
        .scan(&rows)?
        .into_iter()
        .find(|r| r.table_name == name))
}
fn policy(tx: &volume::kv::WriteTransaction<'_>, id: &str) -> ApplyResult<Option<RagBinding>> {
    let rows = tx.open_table(RAG_BINDINGS.def())?;
    Ok(RAG_BINDINGS.get_from(&rows, id.as_bytes())?)
}

// Verify the authenticated actor against committed placement again at apply,
// so a stale primary cannot mutate a binding after promotion.
fn require_primary(
    tx: &volume::kv::WriteTransaction<'_>,
    actor: &AuditInput,
    directory: &contracts::table::PartitionDirectorySnapshot,
) -> ApplyResult<()> {
    use crate::store::{AGENTS_TABLE, REPLICA_GROUPS_TABLE};
    use contracts::controller::PeerRole;
    if actor.actor_role == PeerRole::Controller {
        return Ok(());
    }
    let denied = || ApplyRejection::conflict("generation owner changed");
    if actor.actor_role != PeerRole::Agent {
        return Err(denied().into());
    }
    for part in &directory.partitions {
        let group = REPLICA_GROUPS_TABLE
            .get_from(
                &tx.open_table(REPLICA_GROUPS_TABLE.def())?,
                part.group_id.as_bytes(),
            )?
            .ok_or_else(denied)?;
        let agent = AGENTS_TABLE
            .get_from(
                &tx.open_table(AGENTS_TABLE.def())?,
                group.leader_replica.as_bytes(),
            )?
            .ok_or_else(denied)?;
        if agent.node_id != actor.actor
            || agent.node_state != contracts::agent::NodeState::Active
            || agent.role != contracts::replication::ReplicaRole::Primary
        {
            return Err(denied().into());
        }
    }
    Ok(())
}

pub(super) fn require_owner(
    tx: &volume::kv::WriteTransaction<'_>,
    actor: &AuditInput,
    id: TableId,
) -> ApplyResult<()> {
    use crate::store::PARTITION_DIRECTORIES_TABLE;
    let directory = PARTITION_DIRECTORIES_TABLE
        .get_from(
            &tx.open_table(PARTITION_DIRECTORIES_TABLE.def())?,
            &id.get().to_be_bytes(),
        )?
        .ok_or_else(|| ApplyRejection::conflict("missing binding directory"))?;
    require_primary(tx, actor, &directory)
}

fn unchanged(meta: &RaftMeta) -> ApplyResult {
    Ok((
        ApplyOutcome::Ok {
            revision: meta.revision,
            audit: None,
        },
        SnapshotDelta::default(),
    ))
}

pub(super) fn commit(
    tx: &volume::kv::WriteTransaction<'_>,
    delta: &mut SnapshotDelta,
    row: RagBinding,
) -> ApplyResult<()> {
    RAG_BINDINGS.put(tx, row.policy_id.as_bytes(), &row)?;
    delta
        .catalog
        .rag_bindings
        .insert(row.policy_id.clone(), Some(row));
    Ok(())
}

pub(in crate::store) fn create(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    cmd: CreateGenerationTableCmd,
) -> ApplyResult {
    let CreateGenerationTableCmd {
        schema,
        generation,
        directory,
        replica_groups,
        audit,
        policy_id,
    } = cmd;
    let Some(id) = policy_id else {
        if by_name(tx, &schema.name)?.is_some() {
            return Err(ApplyRejection::conflict("use bound generation create").into());
        }
        return table_generations::apply_create_generation_table(
            tx,
            meta,
            schema,
            generation,
            directory,
            replica_groups,
            audit,
        );
    };
    let bucket = id
        .strip_prefix(contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX)
        .ok_or_else(|| ApplyRejection::invalid_arg("expected bucket policy"))?;
    contracts::auto_rag::bucket_auto_index_policy_id(bucket).map_err(ApplyRejection::invalid)?;
    generation.validate().map_err(ApplyRejection::invalid)?;
    if schema.is_platform_managed()
        || contracts::table::is_platform_table_name(&schema.name)
        || generation.activated_at_ms.is_some()
    {
        return Err(ApplyRejection::conflict("invalid bound generation").into());
    }
    let actor = audit
        .as_ref()
        .ok_or_else(|| ApplyRejection::invalid_arg("missing activation time"))?;
    require_primary(tx, actor, &directory)?;
    let ts = actor.timestamp_ms;
    let mut slot = RagGeneration {
        generation: generation.n,
        table_id: schema.id,
        provider_fingerprint: generation.provider_fingerprint.clone(),
        activated_at_ms: None,
    };
    let (row, (out, mut delta)) = if let Some(mut row) = policy(tx, &id)? {
        require_owner(tx, actor, row.active.table_id)?;
        if row.table_name != schema.name {
            return Err(ApplyRejection::conflict("policy table name changed").into());
        }
        if let Some(prev) = row.slots().find(|g| g.generation == slot.generation) {
            let old = if prev.table_id == row.active.table_id {
                TABLE_CATALOG_TABLE.get_from(
                    &tx.open_table(TABLE_CATALOG_TABLE.def())?,
                    schema.name.as_bytes(),
                )?
            } else {
                TABLE_GENERATIONS_TABLE
                    .get_from(
                        &tx.open_table(TABLE_GENERATIONS_TABLE.def())?,
                        &prev.table_id.get().to_be_bytes(),
                    )?
                    .map(|g| g.schema)
            };
            let mut expected = schema;
            expected.id = prev.table_id;
            if generation.provider_fingerprint != prev.provider_fingerprint
                || old.as_ref() != Some(&expected)
            {
                return Err(ApplyRejection::conflict("generation request changed").into());
            }
            return unchanged(meta);
        }
        if row.pending.is_some() || slot.generation <= row.active.generation {
            return Err(ApplyRejection::conflict("generation unavailable").into());
        }
        row.pending = Some(slot);
        (
            row,
            table_generations::apply_create_generation_table(
                tx,
                meta,
                schema,
                generation,
                directory,
                replica_groups,
                audit,
            )?,
        )
    } else {
        if slot.generation != 0
            || by_name(tx, &schema.name)?.is_some()
            || TABLE_GENERATIONS_TABLE
                .scan(&tx.open_table(TABLE_GENERATIONS_TABLE.def())?)?
                .iter()
                .any(|g| g.schema.name == schema.name)
        {
            return Err(ApplyRejection::conflict("generation name or number unavailable").into());
        }
        slot.activated_at_ms = Some(ts);
        let row = RagBinding {
            policy_id: id,
            table_name: schema.name.clone(),
            active: slot,
            pending: None,
            retiring: None,
        };
        (
            row,
            tables::apply_create_table(tx, meta, schema, directory, replica_groups, audit)?,
        )
    };
    commit(tx, &mut delta, row)?;
    Ok((out, delta))
}

pub(in crate::store) fn drop_bound(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    id: String,
    generation: u64,
    audit: AuditInput,
) -> ApplyResult {
    let Some(mut row) = policy(tx, &id)? else {
        return unchanged(meta);
    };
    require_owner(tx, &audit, row.active.table_id)?;
    if row.active.generation == generation {
        if row.pending.is_some()
            || row.retiring.is_some()
            || TABLE_CATALOG_TABLE
                .get_from(
                    &tx.open_table(TABLE_CATALOG_TABLE.def())?,
                    row.table_name.as_bytes(),
                )?
                .map(|s| s.id)
                != Some(row.active.table_id)
        {
            return Err(ApplyRejection::conflict("cannot remove active binding").into());
        }
        let (out, mut delta) = tables::apply_delete_table(tx, meta, row.table_name, Some(audit))?;
        tx.open_table(RAG_BINDINGS.def())?.remove(id.as_bytes())?;
        delta.catalog.rag_bindings.insert(id, None);
        return Ok((out, delta));
    }
    let Some(slot) = row
        .pending
        .take_if(|s| s.generation == generation)
        .or_else(|| row.retiring.take_if(|s| s.generation == generation))
    else {
        return unchanged(meta);
    };
    let (out, mut delta) =
        table_generations::apply_drop_generation_table(tx, meta, slot.table_id, Some(audit))?;
    commit(tx, &mut delta, row)?;
    Ok((out, delta))
}

pub(super) fn refuse_bound_id(
    tx: &volume::kv::WriteTransaction<'_>,
    id: TableId,
) -> ApplyResult<()> {
    if RAG_BINDINGS
        .scan(&tx.open_table(RAG_BINDINGS.def())?)?
        .iter()
        .any(|r| r.slots().any(|s| s.table_id == id))
    {
        return Err(ApplyRejection::conflict("use bound generation operation").into());
    }
    Ok(())
}
