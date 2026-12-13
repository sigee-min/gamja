//! Join binding, partition cover and live group terms in one committed read view.
use super::{AgentRecord, ControllerStore, ReplicaGroupRecord, ReplicaId};
use crate::table_split::binding;
use contracts::table::TableId;
use model::{Error, Result};
use std::sync::Arc;
use transport::control::PlatformDirectoryReply;

fn unavailable() -> Error {
    Error::resource_exhausted("platform placement unavailable")
}

pub(super) fn verify_group(
    group: &ReplicaGroupRecord,
    mut member: impl FnMut(ReplicaId) -> Result<Option<Arc<AgentRecord>>>,
) -> Result<()> {
    binding::live_quorum(
        group,
        |id| member(id)?.ok_or_else(unavailable),
        |a| a.last_status.clone().ok_or_else(unavailable),
    )
}

impl ControllerStore {
    pub(crate) fn platform_directory(&self, id: TableId) -> Result<PlatformDirectoryReply> {
        let snap = self.snapshot.load();
        let catalog = &snap.catalog;
        let ids = &catalog.platform_table_ids;
        let name = ids.by_id.get(&id).ok_or(Error::NotFound)?;
        let binding = ids.by_name.get(name.as_ref()).ok_or_else(unavailable)?;
        let dir = catalog
            .partition_directory
            .partitions
            .get(&id)
            .ok_or_else(unavailable)?;
        if binding.table_id() != id
            || dir.table_id != id
            || catalog.table_catalog.table_ids.contains_key(&id)
            || catalog.table_catalog.generation_tables.contains_key(&id)
        {
            return Err(unavailable());
        }
        dir.validate().map_err(|_| unavailable())?;
        let mut groups = Vec::new();
        let mut visited = std::collections::BTreeSet::new();
        for part in &dir.partitions {
            if part.epoch > dir.epoch {
                return Err(unavailable());
            }
            if !visited.insert(part.group_id) {
                return Err(unavailable());
            }
            let group = snap
                .topology
                .replica_groups
                .get(&part.group_id)
                .ok_or_else(unavailable)?;
            if snap
                .topology
                .replica_groups
                .values()
                .any(|other| binding::overlaps_other(group, group, other))
            {
                return Err(unavailable());
            }
            verify_group(group, |id| {
                Ok(snap.topology.agents_by_replica.get(&id).cloned())
            })
            .map_err(|_| unavailable())?;
            groups.push((**group).clone());
        }
        Ok(PlatformDirectoryReply {
            directory: (**dir).clone(),
            groups,
            binding: (**binding).clone(),
        })
    }
}
