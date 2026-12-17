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
        AgentRecord, ClusterMapEpoch, HeartbeatBatchRequest, HeartbeatItem, MAX_HEARTBEAT_BATCH,
        MAX_LIVENESS_NODES, NodeDescriptor, ReplicaGroupRecord, TopologyDelta,
        WatchTopologyDeltaReply,
        binary_codec::{
            CTRL_WIRE_VERSION, HEARTBEAT_REQUEST_VERSION, WATCH_REPLY_VERSION, WIRE_ENDIAN,
            decode_heartbeat_batch_reply, decode_heartbeat_batch_request,
            decode_liveness_delta_request, decode_watch_topology_delta_reply,
            decode_watch_topology_delta_request, encode_heartbeat_batch_request,
            encode_watch_topology_delta_reply,
        },
    };
    use crate::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole};
    use model::binary::{Magic, assert_sealed_codec_contract, seal_versioned_frame};
    use std::collections::BTreeMap;

    fn replica_id(n: u8) -> ReplicaId {
        ReplicaId([n; 16])
    }

    fn minimal_agent(n: u8) -> AgentRecord {
        AgentRecord {
            replica_id: replica_id(n),
            node_id: format!("agent-{n}"),
            pool_id: "pool-1".into(),
            rack: "r1".into(),
            rpc_addr: format!("10.0.0.{n}:7000"),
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
        }
    }

    fn minimal_group(id: u8, leader: ReplicaId) -> ReplicaGroupRecord {
        ReplicaGroupRecord {
            group_id: ReplicaGroupId([id; 16]),
            leader_replica: leader,
            term: AuthorityTerm(2),
            members: vec![leader],
            erasure: None,
            last_promotion_ms: 1_700_000_000_000,
            sub_quorum_fail_closed: false,
        }
    }

    fn sample_descriptor(n: u8) -> NodeDescriptor {
        NodeDescriptor {
            group_id: Some(ReplicaGroupId([n; 16])),
            node_id: format!("agent-{n}"),
            pool_id: "pool-1".into(),
            rack: "r1".into(),
            rpc_addr: format!("10.0.0.{n}:7000"),
            metrics_addr: None,
            zone: Some("z1".into()),
            media_class: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: Some(10),
            version: "0.1.0".into(),
        }
    }

    fn sample_heartbeat_item(n: u8, include_descriptor: bool) -> HeartbeatItem {
        let descriptor = sample_descriptor(n);
        let descriptor_hash = descriptor.descriptor_hash().unwrap();
        HeartbeatItem {
            replica_id: replica_id(n),
            role: ReplicaRole::Primary,
            node_state: NodeState::Active,
            descriptor_hash,
            descriptor: include_descriptor.then_some(descriptor),
            last_term: 10 + u64::from(n),
            durable_order: 5_000 + u64::from(n),
            in_flight_maintenance: 0,
            capacity_bytes: 16 * 1024 * 1024 * 1024,
            committed_bytes: 4 * 1024 * 1024 * 1024,
            memory_used_bytes: 512 * 1024 * 1024,
            memory_budget_bytes: 2 * 1024 * 1024 * 1024,
            activity_transactions: 12 + u32::from(n),
            activity_read_views: 5 + u32::from(n),
            activity_write_waiters: 1,
            activity_journal_waiters: 2,
            s3_fifo_hits_total: 100 + u64::from(n),
            quorum: None,
            reconcile_report: None,
        }
    }

    #[test]
    fn controller_hashing_and_tamper_rejection() {
        let mut d1 = sample_descriptor(1);
        let h1 = d1.descriptor_hash().unwrap();
        assert_eq!(h1, d1.descriptor_hash().unwrap());
        d1.rpc_addr = "10.0.0.2:7000".into();
        assert_ne!(h1, d1.descriptor_hash().unwrap());

        let mut bad_hb = sample_heartbeat_item(1, true);
        bad_hb.descriptor_hash ^= 1;
        assert!(matches!(bad_hb.validate(), Err(Error::InvalidArgument(_))));

        let delta_a = TopologyDelta {
            from_revision: 10,
            to_revision: 11,
            epoch: 2,
            upserted_agents: vec![minimal_agent(1)],
            removed_agents: vec![replica_id(4)],
            ..TopologyDelta::default()
        }
        .with_computed_hash()
        .unwrap();
        let delta_b = delta_a.clone().with_computed_hash().unwrap();
        assert_eq!(delta_a.delta_hash, delta_b.delta_hash);
        assert_ne!(delta_a.delta_hash, [0u8; 32]);
        delta_a.verify_delta_hash().unwrap();

        let mut tampered = delta_a.clone();
        tampered.epoch = 3;
        assert!(matches!(
            tampered.verify_delta_hash(),
            Err(Error::Corruption(_))
        ));
        let bad_reply = WatchTopologyDeltaReply {
            revision: 11,
            epoch: 3,
            leader_id: replica_id(1),
            leader_addr: String::new(),
            delta: Some(tampered),
            full_snapshot: None,
            active_features: None,
            next_snapshot_cursor: None,
        };
        assert!(matches!(
            encode_watch_topology_delta_reply(&bad_reply),
            Err(Error::InvalidArgument(_))
        ));

        // Encoding a controller-built delta with default all-zero hash populates a verified digest.
        let unhashed = TopologyDelta {
            from_revision: 10,
            to_revision: 11,
            epoch: 2,
            upserted_agents: vec![minimal_agent(1)],
            ..TopologyDelta::default()
        };
        let reply_with_default_hash = WatchTopologyDeltaReply {
            revision: 11,
            epoch: 2,
            leader_id: replica_id(1),
            leader_addr: "https://127.0.0.1:7443".into(),
            delta: Some(unhashed.clone()),
            full_snapshot: None,
            active_features: None,
            next_snapshot_cursor: None,
        };
        let encoded = encode_watch_topology_delta_reply(&reply_with_default_hash).unwrap();
        let decoded = decode_watch_topology_delta_reply(&encoded).unwrap();
        let decoded_delta = decoded.delta.as_ref().unwrap();
        assert_eq!(
            decoded_delta.delta_hash,
            unhashed.compute_delta_hash().unwrap()
        );
        decoded_delta.verify_delta_hash().unwrap();
        assert_sealed_codec_contract(
            &decoded,
            Magic::CtrlWatchDeltaRep,
            encode_watch_topology_delta_reply,
            decode_watch_topology_delta_reply,
        );

        // Forged valid BLAKE3-sealed frames with all-zero or wrong delta_hash must fail closed.
        for forged_hash in [[0u8; 32], [0xAAu8; 32]] {
            let forged_frame = seal_versioned_frame(
                Magic::CtrlWatchDeltaRep.as_bytes(),
                WATCH_REPLY_VERSION,
                WIRE_ENDIAN,
                128,
                |w: &mut BinaryWriter| {
                    w.write_u8(1 << 0); // WATCH_REPLY_FLAG_HAS_DELTA
                    w.write_u64(11, WIRE_ENDIAN);
                    w.write_u64(2, WIRE_ENDIAN);
                    w.write_bytes(&forged_hash);
                    w.write_u64(10, WIRE_ENDIAN);
                    w.write_u64(11, WIRE_ENDIAN);
                    w.write_u64(2, WIRE_ENDIAN);
                    w.write_bool(false);
                    w.write_u32(0, WIRE_ENDIAN);
                    w.write_u32(0, WIRE_ENDIAN);
                    w.write_u32(0, WIRE_ENDIAN);
                    w.write_u32(0, WIRE_ENDIAN);
                    w.write_u32(0, WIRE_ENDIAN);
                    Ok(())
                },
            )
            .unwrap();
            assert!(matches!(
                decode_watch_topology_delta_reply(&forged_frame),
                Err(Error::Corruption(_))
            ));
        }
    }

    #[test]
    fn controller_wrong_magic_and_oversized_counts_fail_closed() {
        let hb_bytes = encode_heartbeat_batch_request(&HeartbeatBatchRequest {
            entries: vec![sample_heartbeat_item(1, false)],
        })
        .unwrap();
        assert!(matches!(
            decode_heartbeat_batch_reply(&hb_bytes),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            decode_watch_topology_delta_request(&hb_bytes),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            decode_liveness_delta_request(&hb_bytes),
            Err(Error::Corruption(_))
        ));

        let oversized_hb = seal_versioned_frame(
            Magic::CtrlHeartbeatBatchReq.as_bytes(),
            HEARTBEAT_REQUEST_VERSION,
            WIRE_ENDIAN,
            16,
            |w: &mut BinaryWriter| {
                w.write_u32((MAX_HEARTBEAT_BATCH + 1) as u32, WIRE_ENDIAN);
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(
            decode_heartbeat_batch_request(&oversized_hb),
            Err(Error::Corruption(_))
        ));

        let empty_hb = seal_versioned_frame(
            Magic::CtrlHeartbeatBatchReq.as_bytes(),
            HEARTBEAT_REQUEST_VERSION,
            WIRE_ENDIAN,
            16,
            |w: &mut BinaryWriter| {
                w.write_u32(0, WIRE_ENDIAN);
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(
            decode_heartbeat_batch_request(&empty_hb),
            Err(Error::Corruption(_))
        ));

        let oversized_liveness = seal_versioned_frame(
            Magic::CtrlLivenessDeltaReq.as_bytes(),
            CTRL_WIRE_VERSION,
            WIRE_ENDIAN,
            32,
            |w: &mut BinaryWriter| {
                w.write_u64(1_700_000_000_000, WIRE_ENDIAN);
                w.write_u32((MAX_LIVENESS_NODES + 1) as u32, WIRE_ENDIAN);
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(
            decode_liveness_delta_request(&oversized_liveness),
            Err(Error::Corruption(_))
        ));

        let oversized_watch_req = seal_versioned_frame(
            Magic::CtrlWatchDeltaReq.as_bytes(),
            CTRL_WIRE_VERSION,
            WIRE_ENDIAN,
            32,
            |w: &mut BinaryWriter| {
                w.write_u64(1, WIRE_ENDIAN);
                w.write_u64(1_000, WIRE_ENDIAN);
                w.write_u8(1);
                w.write_u32((MAX_CTRL_AGENTS_PER_FRAME + 1) as u32, WIRE_ENDIAN);
                Ok(())
            },
        )
        .unwrap();
        assert!(matches!(
            decode_watch_topology_delta_request(&oversized_watch_req),
            Err(Error::Corruption(_))
        ));

        // Oversized raw frame exceeding MAX_CTRL_FRAME_BYTES fails closed before decode.
        let oversized_frame = vec![0u8; MAX_CTRL_FRAME_BYTES + 1];
        assert!(matches!(
            decode_watch_topology_delta_reply(&oversized_frame),
            Err(Error::Corruption(_))
        ));
    }

    #[test]
    fn full_resync_assembler_leaves_state_unchanged_on_rejected_continuation() {
        let make_reply =
            |revision: u64,
             epoch: u64,
             agents: Vec<AgentRecord>,
             replica_groups: Vec<ReplicaGroupRecord>,
             unavailable_replicas: Vec<ReplicaId>,
             next_snapshot_cursor: Option<SnapshotResyncCursor>| {
                WatchTopologyDeltaReply {
                    revision,
                    epoch,
                    leader_id: replica_id(1),
                    leader_addr: "https://127.0.0.1:7443".into(),
                    delta: None,
                    full_snapshot: Some(ClusterMapEpoch {
                        epoch,
                        revision,
                        min_term: epoch,
                        decision_group: None,
                        agents,
                        replica_groups,
                        unavailable_replicas,
                    }),
                    active_features: None,
                    next_snapshot_cursor,
                }
            };

        let source = ClusterMapEpoch {
            epoch: 7,
            revision: 120,
            min_term: 7,
            decision_group: None,
            agents: vec![minimal_agent(1), minimal_agent(2), minimal_agent(3)],
            replica_groups: vec![
                minimal_group(10, replica_id(1)),
                minimal_group(11, replica_id(2)),
            ],
            unavailable_replicas: vec![replica_id(2), replica_id(3)],
        };

        // End-to-end encode_full_resync_page + decode + reassembly round trip.
        let mut rt_cursor = None;
        let mut rt_assembler = FullResyncAssembler::new();
        let rt_assembled = loop {
            let reply = WatchTopologyDeltaReply {
                revision: source.revision,
                epoch: source.epoch,
                leader_id: replica_id(1),
                leader_addr: "https://127.0.0.1:7443".into(),
                delta: None,
                full_snapshot: Some(source.clone()),
                active_features: None,
                next_snapshot_cursor: None,
            };
            let (encoded, next) = encode_full_resync_page(&reply, rt_cursor).unwrap();
            let decoded = decode_watch_topology_delta_reply(&encoded).unwrap();
            assert_eq!(decoded.next_snapshot_cursor, next);
            rt_cursor = next;
            if let Some(done) = rt_assembler.push_reply(decoded).unwrap() {
                break done;
            }
        };
        assert_eq!(rt_assembled, source);

        let mut assembler = FullResyncAssembler::new();

        // Rejecting the first page on invalid continuation cursor must not initialize assembly state.
        let bad_first_page = make_reply(
            999,
            99,
            vec![minimal_agent(9)],
            Vec::new(),
            Vec::new(),
            Some(SnapshotResyncCursor {
                snapshot_revision: 999,
                agent_offset: 2,
                group_offset: 0,
                unavailable_offset: 0,
            }),
        );
        assert!(matches!(
            assembler.push_reply(bad_first_page),
            Err(Error::Corruption(_))
        ));

        // Page 1 succeeds with a different revision/epoch, proving the failed first page left no state.
        let page1_cursor = SnapshotResyncCursor {
            snapshot_revision: source.revision,
            agent_offset: 2,
            group_offset: 0,
            unavailable_offset: 0,
        };
        let page1 = make_reply(
            source.revision,
            source.epoch,
            source.agents[0..2].to_vec(),
            Vec::new(),
            Vec::new(),
            Some(page1_cursor),
        );
        assert_eq!(assembler.push_reply(page1).unwrap(), None);

        // Rejected Page 2 variants must leave the accumulator untouched:
        // (a) continuation cursor count mismatch
        let bad_count_page2 = make_reply(
            source.revision,
            source.epoch,
            source.agents[2..3].to_vec(),
            source.replica_groups[0..1].to_vec(),
            Vec::new(),
            Some(SnapshotResyncCursor {
                snapshot_revision: source.revision,
                agent_offset: 3,
                group_offset: 99,
                unavailable_offset: 0,
            }),
        );
        assert!(matches!(
            assembler.push_reply(bad_count_page2),
            Err(Error::Corruption(_))
        ));

        // (b) continuation cursor revision mismatch
        let bad_rev_page2 = make_reply(
            source.revision,
            source.epoch,
            source.agents[2..3].to_vec(),
            source.replica_groups[0..1].to_vec(),
            Vec::new(),
            Some(SnapshotResyncCursor {
                snapshot_revision: source.revision + 1,
                agent_offset: 3,
                group_offset: 1,
                unavailable_offset: 0,
            }),
        );
        assert!(matches!(
            assembler.push_reply(bad_rev_page2),
            Err(Error::Corruption(_))
        ));

        // (c) zero forward progress
        let no_progress_page2 = make_reply(
            source.revision,
            source.epoch,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Some(page1_cursor),
        );
        assert!(matches!(
            assembler.push_reply(no_progress_page2),
            Err(Error::Corruption(_))
        ));

        // (d) overflowing MAX_FULL_RESYNC_RECORDS
        let overflow_page2 = make_reply(
            source.revision,
            source.epoch,
            Vec::new(),
            Vec::new(),
            vec![replica_id(9); MAX_FULL_RESYNC_RECORDS + 1],
            None,
        );
        assert!(matches!(
            assembler.push_reply(overflow_page2),
            Err(Error::Corruption(_))
        ));

        // Retry Page 2 with the valid continuation cursor; fails if any rejected page mutated state.
        let valid_page2 = make_reply(
            source.revision,
            source.epoch,
            source.agents[2..3].to_vec(),
            source.replica_groups[0..1].to_vec(),
            Vec::new(),
            Some(SnapshotResyncCursor {
                snapshot_revision: source.revision,
                agent_offset: 3,
                group_offset: 1,
                unavailable_offset: 0,
            }),
        );
        assert_eq!(assembler.push_reply(valid_page2).unwrap(), None);

        // Final Page 3 completes the snapshot and matches the source exactly.
        let final_page3 = make_reply(
            source.revision,
            source.epoch,
            Vec::new(),
            source.replica_groups[1..2].to_vec(),
            source.unavailable_replicas.clone(),
            None,
        );
        let reassembled = assembler
            .push_reply(final_page3)
            .unwrap()
            .expect("final page completes full resync");
        assert_eq!(reassembled, source);
    }
}
