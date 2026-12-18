//! Partition primary client resolution, schema propagation, and table lookup helpers.

use crate::{
    admin_proxy::parse_agent_addr,
    consensus::{ConsensusEngine, ProposeError},
    store::ControllerCommand,
    table_split::build_table_client,
};
use contracts::{
    replication::{ReplicaGroupId, ReplicaId},
    table::{PartitionDirectorySnapshot, TableId, TableSchema},
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::BTreeSet, sync::OnceLock};
use transport::TableSplitPort;

struct InFlightSchemaPublicationGuard(TableId);

impl InFlightSchemaPublicationGuard {
    fn registry() -> &'static Mutex<BTreeSet<TableId>> {
        static REGISTRY: OnceLock<Mutex<BTreeSet<TableId>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(BTreeSet::new()))
    }

    fn try_acquire(table_id: TableId) -> Result<Self> {
        let mut active = Self::registry().lock();
        if !active.insert(table_id) {
            return Err(Error::Conflict(
                format!("schema publication already in progress for table {table_id}").into(),
            ));
        }
        Ok(Self(table_id))
    }
}

impl Drop for InFlightSchemaPublicationGuard {
    fn drop(&mut self) {
        Self::registry().lock().remove(&self.0);
    }
}

fn resolve_primary_client_for_leader(
    consensus: &ConsensusEngine,
    leader_replica: ReplicaId,
) -> Result<transport::TableClient> {
    let agent = consensus
        .store()
        .find_agent_by_replica_id(leader_replica)?
        .ok_or(Error::NotFound)?;
    let addr = parse_agent_addr(&agent.rpc_addr)?;
    build_table_client(consensus, addr)
}

pub(super) fn resolve_group_primary_client(
    consensus: &ConsensusEngine,
    group_id: ReplicaGroupId,
) -> Result<(ReplicaId, transport::TableClient)> {
    let group = consensus
        .store()
        .find_replica_group(group_id)?
        .ok_or(Error::NotFound)?;
    let client = resolve_primary_client_for_leader(consensus, group.leader_replica)?;
    Ok((group.leader_replica, client))
}

fn for_each_partition_primary(
    consensus: &ConsensusEngine,
    directory: &PartitionDirectorySnapshot,
    best_effort: bool,
    mut op: impl FnMut(&transport::TableClient) -> Result<()>,
) -> Result<()> {
    let store = consensus.store();
    let mut seen_leaders = BTreeSet::new();
    for part in &directory.partitions {
        let group = match store.find_replica_group(part.group_id) {
            Ok(Some(group)) => group,
            _ if best_effort => continue,
            Ok(None) => return Err(Error::NotFound),
            Err(err) => return Err(err),
        };
        if !seen_leaders.insert(group.leader_replica) {
            continue;
        }
        match resolve_primary_client_for_leader(consensus, group.leader_replica) {
            Ok(client) => {
                if let Err(err) = op(&client)
                    && !best_effort
                {
                    return Err(err);
                }
            }
            Err(_) if best_effort => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

pub(super) fn sync_schema_to_partition_primaries(
    consensus: &ConsensusEngine,
    directory: &PartitionDirectorySnapshot,
    schema: &TableSchema,
) -> Result<()> {
    for_each_partition_primary(consensus, directory, false, |client| {
        client.sync_table_schema(schema)
    })
}

/// Fan out a durable pending [`crate::store::TableSchemaPublication`] to every partition primary
/// in the current directory epoch and commit `CompleteTableSchemaPublication` once all succeed.
pub(crate) fn reconcile_table_schema_publication(
    consensus: &ConsensusEngine,
    table_id: TableId,
) -> std::result::Result<(), ProposeError> {
    let _ = consensus.require_leader()?;
    let _guard = InFlightSchemaPublicationGuard::try_acquire(table_id)?;
    let store = consensus.store();
    let Some(pub_rec) = store.get_table_schema_publication(table_id) else {
        return Ok(());
    };
    if let Some(op) = store.get_table_split_op(table_id) {
        return Err(Error::Conflict(
            format!(
                "table {table_id} has active split op {} in phase {:?}",
                op.op_id, op.phase
            )
            .into(),
        )
        .into());
    }
    let directory = store
        .get_partition_directory(table_id)?
        .ok_or(Error::NotFound)?;
    // A primary that missed initial creation may install this target only
    // after confirming the catalog incarnation under its local DDL lock.
    sync_schema_to_partition_primaries(consensus, &directory, &pub_rec.target_schema)?;
    consensus
        .propose(ControllerCommand::CompleteTableSchemaPublication {
            table_id,
            schema_version: pub_rec.target_schema.schema_version,
            expected_directory_epoch: directory.epoch,
        })?
        .into_result()?;
    Ok(())
}

/// Reconcile every durable pending table schema publication independently after leader election,
/// controller restart, or partial primary fan-out failure.
pub(crate) fn reconcile_all_table_schema_publications(
    consensus: &ConsensusEngine,
) -> std::result::Result<(), ProposeError> {
    let mut first_err: Option<ProposeError> = None;
    for pub_rec in consensus.store().list_table_schema_publications() {
        match reconcile_table_schema_publication(consensus, pub_rec.table_id) {
            Ok(()) => {}
            Err(err @ (ProposeError::NotLeader { .. } | ProposeError::NoQuorum(_))) => {
                return Err(err);
            }
            Err(err) if first_err.is_none() => first_err = Some(err),
            Err(_) => {}
        }
    }
    first_err.map_or(Ok(()), Err)
}

pub(super) fn drop_schema_on_partition_primaries(
    consensus: &ConsensusEngine,
    directory: &PartitionDirectorySnapshot,
    table_id: TableId,
) {
    let _ = for_each_partition_primary(consensus, directory, true, |client| {
        client.drop_table_schema(table_id)
    });
}

pub(super) fn resolve_table_schema(
    consensus: &ConsensusEngine,
    table_id: Option<TableId>,
    table_name: Option<&str>,
) -> Result<TableSchema> {
    let store = consensus.store();
    if let Some(id) = table_id {
        let by_id = store.get_table_by_id(id)?.ok_or(Error::NotFound)?;
        if let Some(name) = table_name
            && by_id.name != name
        {
            return Err(Error::InvalidArgument(
                "table_id and table_name refer to different tables".into(),
            ));
        }
        return Ok(by_id);
    }
    if let Some(name) = table_name {
        return store.get_table_by_name(name)?.ok_or(Error::NotFound);
    }
    Err(Error::InvalidArgument(
        "table request requires table_id or table_name".into(),
    ))
}
