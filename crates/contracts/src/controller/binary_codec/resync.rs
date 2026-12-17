//! Bounded multi-frame full-resync pagination and reassembly for 100k-node topologies.
//!
//! Splits a large [`ClusterMapEpoch`] inside [`WatchTopologyDeltaReply`] into bounded
//! `<= MAX_CTRL_FRAME_BYTES` (8 MiB) binary frames addressed by [`SnapshotResyncCursor`],
//! and reassembles them fail-closed on the receiver.

use super::{WireCodec, encode_watch_topology_delta_reply, write_features};
use crate::controller::{
    ClusterMapEpoch, MAX_CTRL_AGENTS_PER_FRAME, MAX_CTRL_FRAME_BYTES, MAX_CTRL_GROUPS_PER_FRAME,
    MAX_CTRL_UNAVAILABLE_PER_FRAME, MAX_FULL_RESYNC_RECORDS, SnapshotResyncCursor,
    WatchTopologyDeltaReply,
};
use model::{Error, Result, binary::BinaryWriter};

/// Fixed binary frame overhead for a `WatchTopologyDeltaReply` carrying a `ClusterMapEpoch`
/// page and optional `SnapshotResyncCursor`:
/// - `seal_versioned_frame`: 6B magic + 2B version + 32B BLAKE3 trailer = 40B
/// - reply header: 1B flags + 8B revision + 8B epoch + 16B leader_id + 2B leader_addr len = 35B
/// - `ClusterMapEpoch` fixed fields: 24B (epoch/revision/min_term) + 12B (3x u32 counts) + up to 17B (decision group) = 53B
/// - `SnapshotResyncCursor`: 20B (revision + 3x u32 offsets)
const FULL_RESYNC_PAGE_FIXED_OVERHEAD: usize = 40 + 35 + 53 + 20;

/// Encode one bounded `<= MAX_CTRL_FRAME_BYTES` page of a full-resync [`WatchTopologyDeltaReply`].
///
/// Starting from `cursor` (`None` for the first page), packs as many agents, replica groups, and
/// unavailable replica IDs from `reply.full_snapshot` as fit within both [`MAX_CTRL_FRAME_BYTES`]
/// and the per-frame record caps. Returns `(encoded_frame, next_cursor)` where `next_cursor` is
/// `None` once the final page has been emitted.
pub fn encode_full_resync_page(
    reply: &WatchTopologyDeltaReply,
    cursor: Option<SnapshotResyncCursor>,
) -> Result<(Vec<u8>, Option<SnapshotResyncCursor>)> {
    let snapshot = reply.full_snapshot.as_ref().ok_or_else(|| {
        Error::InvalidArgument("encode_full_resync_page requires full_snapshot".into())
    })?;
    if snapshot.revision != reply.revision {
        return Err(Error::InvalidArgument(
            "full_snapshot revision must match WatchTopologyDeltaReply revision".into(),
        ));
    }
    if snapshot.agents.len() > MAX_FULL_RESYNC_RECORDS
        || snapshot.replica_groups.len() > MAX_FULL_RESYNC_RECORDS
        || snapshot.unavailable_replicas.len() > MAX_FULL_RESYNC_RECORDS
    {
        return Err(Error::InvalidArgument(
            "full_snapshot record count exceeds MAX_FULL_RESYNC_RECORDS".into(),
        ));
    }
    let start = match cursor {
        Some(c) => {
            c.validate()?;
            if c.snapshot_revision != snapshot.revision {
                return Err(Error::InvalidArgument(
                    "snapshot resync cursor revision does not match full_snapshot".into(),
                ));
            }
            c
        }
        None => SnapshotResyncCursor {
            snapshot_revision: snapshot.revision,
            agent_offset: 0,
            group_offset: 0,
            unavailable_offset: 0,
        },
    };
    let agent_start = start.agent_offset as usize;
    let group_start = start.group_offset as usize;
    let unavail_start = start.unavailable_offset as usize;
    if agent_start > snapshot.agents.len()
        || group_start > snapshot.replica_groups.len()
        || unavail_start > snapshot.unavailable_replicas.len()
    {
        return Err(Error::InvalidArgument(
            "snapshot resync cursor offset exceeds snapshot length".into(),
        ));
    }

    let is_first_page = agent_start == 0 && group_start == 0 && unavail_start == 0;
    let page_delta = if is_first_page {
        reply.delta.clone()
    } else {
        None
    };
    let mut w = BinaryWriter::with_capacity(128);
    if let Some(features) = &reply.active_features {
        write_features(&mut w, features)?;
    }
    if let Some(delta) = &page_delta {
        delta.write_wire(&mut w)?;
    }
    let base_bytes = FULL_RESYNC_PAGE_FIXED_OVERHEAD
        .saturating_add(reply.leader_addr.len())
        .saturating_add(w.len());
    if base_bytes > MAX_CTRL_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            "full-resync page header and delta exceed MAX_CTRL_FRAME_BYTES".into(),
        ));
    }
    let mut remaining_bytes = MAX_CTRL_FRAME_BYTES - base_bytes;

    let mut page_agents = Vec::new();
    let mut scratch = BinaryWriter::with_capacity(512);
    let mut next_agent = agent_start;
    while next_agent < snapshot.agents.len() && page_agents.len() < MAX_CTRL_AGENTS_PER_FRAME {
        scratch.as_mut_vec().clear();
        snapshot.agents[next_agent].write_wire(&mut scratch)?;
        let record_len = scratch.len();
        if record_len > remaining_bytes {
            break;
        }
        remaining_bytes -= record_len;
        page_agents.push(snapshot.agents[next_agent].clone());
        next_agent += 1;
    }

    let mut page_groups = Vec::new();
    let mut next_group = group_start;
    if next_agent == snapshot.agents.len() {
        while next_group < snapshot.replica_groups.len()
            && page_groups.len() < MAX_CTRL_GROUPS_PER_FRAME
        {
            scratch.as_mut_vec().clear();
            snapshot.replica_groups[next_group].write_wire(&mut scratch)?;
            let record_len = scratch.len();
            if record_len > remaining_bytes {
                break;
            }
            remaining_bytes -= record_len;
            page_groups.push(snapshot.replica_groups[next_group].clone());
            next_group += 1;
        }
    }

    let mut page_unavail = Vec::new();
    let mut next_unavail = unavail_start;
    if next_agent == snapshot.agents.len() && next_group == snapshot.replica_groups.len() {
        let max_by_bytes = remaining_bytes / 16;
        let take = (snapshot.unavailable_replicas.len() - next_unavail)
            .min(MAX_CTRL_UNAVAILABLE_PER_FRAME)
            .min(max_by_bytes);
        page_unavail
            .extend_from_slice(&snapshot.unavailable_replicas[next_unavail..next_unavail + take]);
        next_unavail += take;
    }

    let has_more = next_agent < snapshot.agents.len()
        || next_group < snapshot.replica_groups.len()
        || next_unavail < snapshot.unavailable_replicas.len();
    if has_more
        && next_agent == agent_start
        && next_group == group_start
        && next_unavail == unavail_start
    {
        return Err(Error::InvalidArgument(
            "single full-resync record exceeds MAX_CTRL_FRAME_BYTES budget".into(),
        ));
    }

    let next_cursor = if has_more {
        Some(SnapshotResyncCursor {
            snapshot_revision: snapshot.revision,
            agent_offset: u32::try_from(next_agent).map_err(|_| {
                Error::InvalidArgument("full-resync agent offset overflows u32".into())
            })?,
            group_offset: u32::try_from(next_group).map_err(|_| {
                Error::InvalidArgument("full-resync group offset overflows u32".into())
            })?,
            unavailable_offset: u32::try_from(next_unavail).map_err(|_| {
                Error::InvalidArgument("full-resync unavailable offset overflows u32".into())
            })?,
        })
    } else {
        None
    };

    let page_reply = WatchTopologyDeltaReply {
        revision: reply.revision,
        epoch: reply.epoch,
        leader_id: reply.leader_id,
        leader_addr: reply.leader_addr.clone(),
        delta: page_delta,
        full_snapshot: Some(ClusterMapEpoch {
            epoch: snapshot.epoch,
            revision: snapshot.revision,
            min_term: snapshot.min_term,
            decision_group: snapshot.decision_group,
            agents: page_agents,
            replica_groups: page_groups,
            unavailable_replicas: page_unavail,
        }),
        active_features: reply.active_features.clone(),
        next_snapshot_cursor: next_cursor,
    };
    let frame = encode_watch_topology_delta_reply(&page_reply)?;
    Ok((frame, next_cursor))
}

/// Fail-closed receiver-side reassembler for paginated multi-frame [`ClusterMapEpoch`] resyncs.
#[derive(Clone, Debug, Default)]
pub struct FullResyncAssembler {
    assembled: Option<ClusterMapEpoch>,
    expected_cursor: Option<SnapshotResyncCursor>,
}

impl FullResyncAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one decoded [`WatchTopologyDeltaReply`] page.
    ///
    /// Returns `Ok(None)` when additional pages remain (caller should request the reply's
    /// `next_snapshot_cursor`), or `Ok(Some(ClusterMapEpoch))` once the final page completes the
    /// snapshot. Fails closed with [`Error::Corruption`] on revision/epoch drift, cursor mismatch,
    /// or total records exceeding [`MAX_FULL_RESYNC_RECORDS`].
    pub fn push_reply(
        &mut self,
        reply: WatchTopologyDeltaReply,
    ) -> Result<Option<ClusterMapEpoch>> {
        let page = reply.full_snapshot.ok_or_else(|| {
            Error::Corruption("full-resync reply missing full_snapshot page".into())
        })?;
        if page.revision != reply.revision {
            return Err(Error::Corruption(
                "full-resync page revision does not match reply revision".into(),
            ));
        }

        let (base_agents, base_groups, base_unavailable) = match &self.assembled {
            Some(existing) => {
                if existing.revision != page.revision
                    || existing.epoch != page.epoch
                    || existing.min_term != page.min_term
                    || existing.decision_group != page.decision_group
                {
                    return Err(Error::Corruption(
                        "full-resync page metadata drifted across pages".into(),
                    ));
                }
                (
                    existing.agents.len(),
                    existing.replica_groups.len(),
                    existing.unavailable_replicas.len(),
                )
            }
            None => (0, 0, 0),
        };

        let next_agents = base_agents.saturating_add(page.agents.len());
        let next_groups = base_groups.saturating_add(page.replica_groups.len());
        let next_unavailable = base_unavailable.saturating_add(page.unavailable_replicas.len());
        if next_agents > MAX_FULL_RESYNC_RECORDS
            || next_groups > MAX_FULL_RESYNC_RECORDS
            || next_unavailable > MAX_FULL_RESYNC_RECORDS
        {
            return Err(Error::Corruption(
                "full-resync assembled record count exceeds MAX_FULL_RESYNC_RECORDS".into(),
            ));
        }

        if let Some(next_cursor) = reply.next_snapshot_cursor {
            if next_cursor.snapshot_revision != page.revision
                || (next_cursor.agent_offset as usize) != next_agents
                || (next_cursor.group_offset as usize) != next_groups
                || (next_cursor.unavailable_offset as usize) != next_unavailable
            {
                return Err(Error::Corruption(
                    "full-resync next_snapshot_cursor does not match accumulated counts".into(),
                ));
            }
            if let Some(prev) = self.expected_cursor
                && next_cursor == prev
            {
                return Err(Error::Corruption(
                    "full-resync next_snapshot_cursor made no forward progress".into(),
                ));
            }
        }

        let target = self.assembled.get_or_insert_with(|| ClusterMapEpoch {
            epoch: page.epoch,
            revision: page.revision,
            min_term: page.min_term,
            decision_group: page.decision_group,
            agents: Vec::new(),
            replica_groups: Vec::new(),
            unavailable_replicas: Vec::new(),
        });
        target.agents.extend(page.agents);
        target.replica_groups.extend(page.replica_groups);
        target
            .unavailable_replicas
            .extend(page.unavailable_replicas);

        if let Some(next_cursor) = reply.next_snapshot_cursor {
            self.expected_cursor = Some(next_cursor);
            return Ok(None);
        }

        self.expected_cursor = None;
        let finished = self
            .assembled
            .take()
            .ok_or_else(|| Error::Corruption("full-resync assembler missing state".into()))?;
        Ok(Some(finished))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::NodeState;
    use crate::controller::{
        AgentRecord, ClusterMapEpoch, NodeDescriptor, TopologyDelta, WatchTopologyDeltaReply,
        binary_codec::{decode_watch_topology_delta_reply, encode_watch_topology_delta_reply},
    };
    use crate::replication::{ReplicaGroupId, ReplicaId, ReplicaRole};
    use model::binary::{Magic, assert_sealed_codec_contract};
    use std::collections::BTreeMap;

    #[test]
    fn controller_hashing_and_resync_contract() {
        let mut d1 = NodeDescriptor {
            group_id: Some(ReplicaGroupId([1; 16])),
            node_id: "agent-1".into(),
            pool_id: "pool-1".into(),
            rack: "r1".into(),
            rpc_addr: "10.0.0.1:7000".into(),
            metrics_addr: None,
            zone: Some("z1".into()),
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: Some(10),
            version: "0.1.0".into(),
        };
        let h1 = d1.descriptor_hash().unwrap();
        assert_eq!(h1, d1.descriptor_hash().unwrap());
        d1.rpc_addr = "10.0.0.2:7000".into();
        assert_ne!(h1, d1.descriptor_hash().unwrap());

        let mut delta = TopologyDelta {
            from_revision: 1,
            to_revision: 2,
            epoch: 1,
            upserted_agents: vec![],
            removed_agents: vec![ReplicaId([4; 16])],
            upserted_groups: vec![],
            removed_groups: vec![],
            unavailable_replicas: vec![],
            requires_full_resync: false,
            delta_hash: [0; 32],
        };
        let dh = delta.compute_delta_hash().unwrap();
        delta.delta_hash = dh;
        delta.verify_delta_hash().unwrap();
        delta.removed_agents.push(ReplicaId([5; 16]));
        assert!(delta.verify_delta_hash().is_err());

        let full = ClusterMapEpoch {
            epoch: 3,
            revision: 7,
            min_term: 2,
            decision_group: None,
            agents: (1u8..=3)
                .map(|i| AgentRecord {
                    replica_id: ReplicaId([i; 16]),
                    node_id: format!("agent-{i}"),
                    pool_id: "pool-1".into(),
                    rack: "r1".into(),
                    rpc_addr: format!("10.0.0.{i}:7000"),
                    metrics_addr: None,
                    role: ReplicaRole::Primary,
                    node_state: NodeState::Active,
                    last_heartbeat_ms: 100,
                    last_status: None,
                    zone: None,
                    media_class: None,
                    tier_role: None,
                    labels: BTreeMap::new(),
                    primary_affinity: None,
                })
                .collect(),
            replica_groups: vec![],
            unavailable_replicas: vec![ReplicaId([9; 16])],
        };
        let mut cursor = None;
        let mut assembler = FullResyncAssembler::new();
        let assembled = loop {
            let reply = WatchTopologyDeltaReply {
                revision: full.revision,
                epoch: full.epoch,
                leader_id: ReplicaId([1; 16]),
                leader_addr: "10.0.0.1:7443".into(),
                delta: None,
                full_snapshot: Some(full.clone()),
                active_features: None,
                next_snapshot_cursor: None,
            };
            let (encoded, next) = encode_full_resync_page(&reply, cursor).unwrap();
            let decoded = decode_watch_topology_delta_reply(&encoded).unwrap();
            assert_eq!(decoded.next_snapshot_cursor, next);
            assert_sealed_codec_contract(
                &decoded,
                Magic::CtrlWatchDeltaRep,
                encode_watch_topology_delta_reply,
                decode_watch_topology_delta_reply,
            );
            cursor = next;
            if let Some(done) = assembler.push_reply(decoded).unwrap() {
                break done;
            }
        };
        assert_eq!(assembled.agents.len(), full.agents.len());
        assert_eq!(assembled.unavailable_replicas, full.unavailable_replicas);
    }
}
