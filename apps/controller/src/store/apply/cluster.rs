use super::ApplyResult;
use crate::store::{
    REPLICA_GROUPS_TABLE,
    commands::{ApplyOutcome, RaftMeta},
    snapshot::{SnapshotDelta, TopologySnapshotDelta},
};
use contracts::controller::ReplicaGroupRecord;

pub(in crate::store) fn apply_upsert_replica_group(
    tx: &volume::kv::WriteTransaction<'_>,
    meta: &mut RaftMeta,
    record: ReplicaGroupRecord,
) -> ApplyResult {
    REPLICA_GROUPS_TABLE.put(tx, record.group_id.as_bytes().as_slice(), &record)?;
    meta.revision = meta.revision.saturating_add(1);
    meta.domain_revisions.topology = meta.domain_revisions.topology.saturating_add(1);
    let delta = SnapshotDelta {
        topology: TopologySnapshotDelta {
            replica_groups: vec![record],
            ..TopologySnapshotDelta::default()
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
