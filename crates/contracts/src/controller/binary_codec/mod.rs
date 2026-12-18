//! Fail-closed `binary_serde` codecs for internal control-plane wire messages.
//!
//! Uses the shared bounded Serde binary representation over `model::binary` framing
//! with explicit little-endian encoding and trailing 32-byte BLAKE3 seals.

mod resync;
#[cfg(test)]
mod tests;

pub use resync::{FullResyncAssembler, encode_full_resync_page};

use crate::{
    binary_serde::{LenWidth, WireConfig, WireInput, decode_exact, decode_prefix, encode_into},
    controller::{
        AgentRecord, AggregatedLivenessReport, ClusterMapEpoch, HeartbeatBatchReply,
        HeartbeatBatchRequest, LivenessDeltaReply, MAX_CTRL_AGENTS_PER_FRAME, MAX_CTRL_FRAME_BYTES,
        MAX_CTRL_GROUPS_PER_FRAME, MAX_CTRL_UNAVAILABLE_PER_FRAME, MAX_LIVENESS_NODES,
        NodeDescriptor, ReplicaGroupRecord, SnapshotResyncCursor, TopologyDelta,
        WatchTopologyDeltaReply, WatchTopologyDeltaRequest, delta_wire::MAX_ADDR_BYTES,
    },
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
    crypto::ct_eq,
};
use serde::{Deserialize, Serialize};

/// Binary wire format for control frames other than watch replies and heartbeat requests.
pub const CTRL_WIRE_VERSION: u16 = 1;
const HEARTBEAT_REQUEST_VERSION: u16 = 2;
const WATCH_REPLY_VERSION: u16 = 2;
pub(super) const WIRE_ENDIAN: Endian = Endian::Little;

const MAX_FEATURE_NAME_BYTES: usize = 128;
const NODE_DESCRIPTOR_HASH_DOMAIN: &[u8] = b"gamja-node-descriptor-v1:";
const TOPOLOGY_DELTA_HASH_DOMAIN: &[u8] = b"gamja-topology-delta-v1:";
const ZERO_REPLICA_ID: ReplicaId = ReplicaId([0u8; 16]);

const WATCH_REPLY_FLAG_HAS_DELTA: u8 = 1 << 0;
const WATCH_REPLY_FLAG_HAS_SNAPSHOT: u8 = 1 << 1;
const WATCH_REPLY_FLAG_HAS_LEADER_ID: u8 = 1 << 2;
const WATCH_REPLY_FLAG_HAS_LEADER_ADDR: u8 = 1 << 3;
const WATCH_REPLY_FLAG_NOOP: u8 = 1 << 4;
const WATCH_REPLY_FLAG_HAS_NEXT_CURSOR: u8 = 1 << 5;
const WATCH_REPLY_FLAG_FEATURES: u8 = 1 << 6;
const WATCH_REPLY_FLAGS_VALID: u8 = WATCH_REPLY_FLAG_HAS_DELTA
    | WATCH_REPLY_FLAG_HAS_SNAPSHOT
    | WATCH_REPLY_FLAG_HAS_LEADER_ID
    | WATCH_REPLY_FLAG_HAS_LEADER_ADDR
    | WATCH_REPLY_FLAG_NOOP
    | WATCH_REPLY_FLAG_FEATURES
    | WATCH_REPLY_FLAG_HAS_NEXT_CURSOR;

pub(super) const CTRL_WIRE_CONFIG: WireConfig = WireConfig {
    endian: WIRE_ENDIAN,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U32,
    max_str_bytes: 512,
    max_bytes: MAX_CTRL_FRAME_BYTES,
    max_seq_len: MAX_CTRL_UNAVAILABLE_PER_FRAME,
    max_depth: 16,
    reject_non_finite_floats: false,
    label: "control wire",
};

fn map_validation_as_corruption(err: Error, label: &'static str) -> Error {
    match err {
        Error::Corruption(detail) => Error::Corruption(detail),
        other => Error::Corruption(format!("corrupt {label}: {other}").into()),
    }
}

fn validate_cluster_map_bounds(map: &ClusterMapEpoch) -> Result<()> {
    if map.agents.len() > MAX_CTRL_AGENTS_PER_FRAME
        || map.replica_groups.len() > MAX_CTRL_GROUPS_PER_FRAME
        || map.unavailable_replicas.len() > MAX_CTRL_UNAVAILABLE_PER_FRAME
    {
        return Err(Error::InvalidArgument(
            "ClusterMapEpoch record count exceeds frame bound".into(),
        ));
    }
    map.validate()
}

fn validate_topology_delta_bounds(delta: &TopologyDelta) -> Result<()> {
    if delta.upserted_agents.len() > MAX_CTRL_AGENTS_PER_FRAME
        || delta.removed_agents.len() > MAX_CTRL_AGENTS_PER_FRAME
        || delta.upserted_groups.len() > MAX_CTRL_GROUPS_PER_FRAME
        || delta.removed_groups.len() > MAX_CTRL_GROUPS_PER_FRAME
        || delta.unavailable_replicas.len() > MAX_CTRL_UNAVAILABLE_PER_FRAME
    {
        return Err(Error::InvalidArgument(
            "TopologyDelta record count exceeds frame bound".into(),
        ));
    }
    delta.validate()
}

fn encode_cluster_map(w: &mut BinaryWriter, map: &ClusterMapEpoch) -> Result<()> {
    validate_cluster_map_bounds(map)?;
    encode_into(
        w.as_mut_vec(),
        &(
            map.epoch,
            map.revision,
            map.min_term,
            map.decision_group,
            &map.agents,
            &map.replica_groups,
            &map.unavailable_replicas,
        ),
        CTRL_WIRE_CONFIG,
    )
}

type ClusterMapWire = (
    u64,
    u64,
    u64,
    Option<ReplicaGroupId>,
    Vec<AgentRecord>,
    Vec<ReplicaGroupRecord>,
    Vec<ReplicaId>,
);

fn decode_cluster_map(input: &mut WireInput<'_>) -> Result<ClusterMapEpoch> {
    let (epoch, revision, min_term, decision_group, agents, replica_groups, unavailable_replicas): ClusterMapWire =
        decode_prefix(input, CTRL_WIRE_CONFIG)?;
    let map = ClusterMapEpoch {
        epoch,
        revision,
        min_term,
        decision_group,
        agents,
        replica_groups,
        unavailable_replicas,
    };
    validate_cluster_map_bounds(&map)
        .map_err(|err| map_validation_as_corruption(err, "ClusterMapEpoch"))?;
    Ok(map)
}

/// Compute the deterministic 64-bit BLAKE3-derived content hash for a [`NodeDescriptor`].
pub fn compute_node_descriptor_hash(desc: &NodeDescriptor) -> Result<u64> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(NODE_DESCRIPTOR_HASH_DOMAIN);
    encode_into(&mut buf, desc, CTRL_WIRE_CONFIG)?;
    let digest = ChunkId::from_bytes(&buf).0;
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    Ok(u64::from_le_bytes(prefix))
}

fn encode_topology_delta_payload(buf: &mut Vec<u8>, d: &TopologyDelta) -> Result<()> {
    encode_into(
        buf,
        &(
            d.from_revision,
            d.to_revision,
            d.epoch,
            d.requires_full_resync,
            &d.upserted_agents,
            &d.removed_agents,
            &d.upserted_groups,
            &d.removed_groups,
            &d.unavailable_replicas,
        ),
        CTRL_WIRE_CONFIG,
    )
}

/// Compute the deterministic BLAKE3 digest over a [`TopologyDelta`]'s canonical binary payload.
pub fn compute_topology_delta_hash(delta: &TopologyDelta) -> Result<[u8; 32]> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(TOPOLOGY_DELTA_HASH_DOMAIN);
    encode_topology_delta_payload(&mut buf, delta)?;
    Ok(ChunkId::from_bytes(&buf).0)
}

pub(super) fn encode_topology_delta(w: &mut BinaryWriter, delta: &TopologyDelta) -> Result<()> {
    validate_topology_delta_bounds(delta)?;
    let mut payload_buf = Vec::with_capacity(128);
    payload_buf.extend_from_slice(TOPOLOGY_DELTA_HASH_DOMAIN);
    encode_topology_delta_payload(&mut payload_buf, delta)?;
    let expected = ChunkId::from_bytes(&payload_buf).0;
    if delta.delta_hash != [0u8; 32] && !ct_eq(&delta.delta_hash, &expected) {
        return Err(Error::InvalidArgument(
            "topology delta_hash does not match canonical payload".into(),
        ));
    }
    w.write_bytes(&expected);
    w.write_bytes(&payload_buf[TOPOLOGY_DELTA_HASH_DOMAIN.len()..]);
    Ok(())
}

type TopologyDeltaWire = (
    u64,
    u64,
    u64,
    bool,
    Vec<AgentRecord>,
    Vec<ReplicaId>,
    Vec<ReplicaGroupRecord>,
    Vec<ReplicaGroupId>,
    Vec<ReplicaId>,
);

fn decode_topology_delta(input: &mut WireInput<'_>) -> Result<TopologyDelta> {
    let delta_hash = input.take::<32>()?;
    let payload_before = input
        .remaining_slice()
        .ok_or_else(|| Error::corruption("control wire must be contiguous"))?;
    let (
        from_revision,
        to_revision,
        epoch,
        requires_full_resync,
        upserted_agents,
        removed_agents,
        upserted_groups,
        removed_groups,
        unavailable_replicas,
    ): TopologyDeltaWire = decode_prefix(input, CTRL_WIRE_CONFIG)?;
    let remaining_len = input.len();
    let wire_payload = &payload_before[..payload_before.len().saturating_sub(remaining_len)];
    let delta = TopologyDelta {
        from_revision,
        to_revision,
        epoch,
        requires_full_resync,
        upserted_agents,
        removed_agents,
        upserted_groups,
        removed_groups,
        unavailable_replicas,
        delta_hash,
    };
    validate_topology_delta_bounds(&delta)
        .map_err(|err| map_validation_as_corruption(err, "TopologyDelta"))?;
    let mut hasher_buf = Vec::with_capacity(TOPOLOGY_DELTA_HASH_DOMAIN.len() + wire_payload.len());
    hasher_buf.extend_from_slice(TOPOLOGY_DELTA_HASH_DOMAIN);
    hasher_buf.extend_from_slice(wire_payload);
    if !ct_eq(&delta.delta_hash, &ChunkId::from_bytes(&hasher_buf).0) {
        return Err(Error::Corruption(
            "topology delta BLAKE3 delta_hash mismatch".into(),
        ));
    }
    delta.verify_delta_hash()?;
    Ok(delta)
}

#[derive(Serialize)]
struct FeaturesRef<'a>(#[serde(with = "crate::binary_serde::vec_u8_len")] &'a Vec<String>);

#[derive(Deserialize)]
struct FeaturesOwned(#[serde(with = "crate::binary_serde::vec_u8_len")] Vec<String>);

pub(super) fn write_features(w: &mut BinaryWriter, features: &[String]) -> Result<()> {
    w.write_len_u8(features.len(), u8::MAX as usize, "active_features")?;
    for f in features {
        w.write_str_u16(f, MAX_FEATURE_NAME_BYTES, "feature", WIRE_ENDIAN)?;
    }
    Ok(())
}

fn encode_watch_reply_body(w: &mut BinaryWriter, reply: &WatchTopologyDeltaReply) -> Result<()> {
    if reply.leader_addr.len() > MAX_ADDR_BYTES {
        return Err(Error::InvalidArgument(
            "watch topology delta reply leader_addr exceeds MAX_ADDR_BYTES".into(),
        ));
    }
    if let Some(cursor) = reply.next_snapshot_cursor {
        cursor.validate()?;
        if reply.full_snapshot.is_none() {
            return Err(Error::InvalidArgument(
                "watch topology delta reply next_snapshot_cursor requires full_snapshot".into(),
            ));
        }
        if cursor.snapshot_revision != reply.revision {
            return Err(Error::InvalidArgument(
                "watch topology delta reply next_snapshot_cursor revision mismatch".into(),
            ));
        }
    }
    let is_noop = if reply.full_snapshot.is_none() && reply.next_snapshot_cursor.is_none() {
        match &reply.delta {
            None => true,
            Some(delta) => {
                validate_topology_delta_bounds(delta)?;
                if delta.delta_hash != [0u8; 32]
                    && !ct_eq(&delta.delta_hash, &compute_topology_delta_hash(delta)?)
                {
                    return Err(Error::InvalidArgument(
                        "topology delta_hash does not match canonical payload".into(),
                    ));
                }
                delta.is_noop_for(reply.revision, reply.epoch)
            }
        }
    } else {
        false
    };

    let mut flags = 0u8;
    if reply.active_features.is_some() {
        flags |= WATCH_REPLY_FLAG_FEATURES;
    }
    if reply.leader_id != ZERO_REPLICA_ID {
        flags |= WATCH_REPLY_FLAG_HAS_LEADER_ID;
    }
    if is_noop {
        flags |= WATCH_REPLY_FLAG_NOOP;
    } else {
        if reply.delta.is_some() {
            flags |= WATCH_REPLY_FLAG_HAS_DELTA;
        }
        if reply.full_snapshot.is_some() {
            flags |= WATCH_REPLY_FLAG_HAS_SNAPSHOT;
        }
        if !reply.leader_addr.is_empty() {
            flags |= WATCH_REPLY_FLAG_HAS_LEADER_ADDR;
        }
        if reply.next_snapshot_cursor.is_some() {
            flags |= WATCH_REPLY_FLAG_HAS_NEXT_CURSOR;
        }
    }
    w.write_u8(flags);
    w.write_u64(reply.revision, WIRE_ENDIAN);
    w.write_u64(reply.epoch, WIRE_ENDIAN);
    if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
        w.write_bytes(&reply.leader_id.0);
    }
    if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
        w.write_str_u16(
            &reply.leader_addr,
            MAX_ADDR_BYTES,
            "leader_addr",
            WIRE_ENDIAN,
        )?;
    }
    if flags & WATCH_REPLY_FLAG_HAS_DELTA != 0
        && let Some(delta) = &reply.delta
    {
        encode_topology_delta(w, delta)?;
    }
    if flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0
        && let Some(snapshot) = &reply.full_snapshot
    {
        encode_cluster_map(w, snapshot)?;
    }
    if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0
        && let Some(cursor) = &reply.next_snapshot_cursor
    {
        encode_into(w.as_mut_vec(), cursor, CTRL_WIRE_CONFIG)?;
    }
    if let Some(features) = &reply.active_features {
        for f in features {
            if f.len() > MAX_FEATURE_NAME_BYTES {
                return Err(Error::invalid_input(
                    "feature",
                    "feature name exceeds MAX_FEATURE_NAME_BYTES",
                ));
            }
        }
        encode_into(w.as_mut_vec(), &FeaturesRef(features), CTRL_WIRE_CONFIG)?;
    }
    Ok(())
}

fn decode_watch_reply_body(input: &mut WireInput<'_>) -> Result<WatchTopologyDeltaReply> {
    let flags = input.take::<1>()?[0];
    if flags & !WATCH_REPLY_FLAGS_VALID != 0 {
        return Err(Error::Corruption(
            format!("corrupt WatchTopologyDeltaReply: unknown flags 0x{flags:02x}").into(),
        ));
    }
    let payload_flags = WATCH_REPLY_FLAG_HAS_DELTA
        | WATCH_REPLY_FLAG_HAS_SNAPSHOT
        | WATCH_REPLY_FLAG_HAS_NEXT_CURSOR;
    if flags & WATCH_REPLY_FLAG_NOOP != 0 {
        if flags & (payload_flags | WATCH_REPLY_FLAG_HAS_LEADER_ADDR) != 0 {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: NOOP flag cannot combine with payload or leader_addr"
                    .into(),
            ));
        }
    } else if flags & payload_flags == 0 {
        return Err(Error::Corruption(
            "corrupt WatchTopologyDeltaReply: unchanged reply must set NOOP flag".into(),
        ));
    }
    if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0 && flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT == 0 {
        return Err(Error::Corruption(
            "corrupt WatchTopologyDeltaReply: next_snapshot_cursor requires full_snapshot".into(),
        ));
    }
    let (revision, epoch): (u64, u64) = decode_prefix(input, CTRL_WIRE_CONFIG)?;
    let leader_id = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
        let id: ReplicaId = decode_prefix(input, CTRL_WIRE_CONFIG)?;
        if id == ZERO_REPLICA_ID {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: zero leader_id with HAS_LEADER_ID flag".into(),
            ));
        }
        id
    } else {
        ZERO_REPLICA_ID
    };
    let leader_addr = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
        let addr: String = decode_prefix(
            input,
            WireConfig {
                max_str_bytes: MAX_ADDR_BYTES,
                ..CTRL_WIRE_CONFIG
            },
        )?;
        if addr.is_empty() {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: empty leader_addr with HAS_LEADER_ADDR flag"
                    .into(),
            ));
        }
        addr
    } else {
        String::new()
    };
    let delta = (flags & WATCH_REPLY_FLAG_HAS_DELTA != 0)
        .then(|| decode_topology_delta(input))
        .transpose()?;
    let full_snapshot = (flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0)
        .then(|| decode_cluster_map(input))
        .transpose()?;
    let next_snapshot_cursor = if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0 {
        let cursor: SnapshotResyncCursor = decode_prefix(input, CTRL_WIRE_CONFIG)?;
        cursor
            .validate()
            .map_err(|err| map_validation_as_corruption(err, "SnapshotResyncCursor"))?;
        if cursor.snapshot_revision != revision {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: next_snapshot_cursor revision mismatch".into(),
            ));
        }
        Some(cursor)
    } else {
        None
    };
    let active_features = (flags & WATCH_REPLY_FLAG_FEATURES != 0)
        .then(|| {
            let FeaturesOwned(list) = decode_prefix(
                input,
                WireConfig {
                    max_str_bytes: MAX_FEATURE_NAME_BYTES,
                    ..CTRL_WIRE_CONFIG
                },
            )?;
            Ok::<_, Error>(list)
        })
        .transpose()?;
    Ok(WatchTopologyDeltaReply {
        active_features,
        revision,
        epoch,
        leader_id,
        leader_addr,
        delta,
        full_snapshot,
        next_snapshot_cursor,
    })
}

fn encode_ctrl_sealed(
    magic: Magic,
    version: u16,
    hint: usize,
    label: &'static str,
    write: impl FnOnce(&mut BinaryWriter) -> Result<()>,
) -> Result<Vec<u8>> {
    let frame = seal_versioned_frame(magic.as_bytes(), version, WIRE_ENDIAN, hint, write)?;
    if frame.len() > MAX_CTRL_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            format!(
                "{label} encoded size {} exceeds MAX_CTRL_FRAME_BYTES ({MAX_CTRL_FRAME_BYTES})",
                frame.len()
            )
            .into(),
        ));
    }
    Ok(frame)
}

fn open_ctrl_sealed<'a>(
    bytes: &'a [u8],
    magic: Magic,
    version: u16,
    label: &'static str,
) -> Result<WireInput<'a>> {
    if bytes.len() > MAX_CTRL_FRAME_BYTES {
        return Err(Error::Corruption(
            format!(
                "corrupt {label}: frame size {} exceeds MAX_CTRL_FRAME_BYTES ({MAX_CTRL_FRAME_BYTES})",
                bytes.len()
            )
            .into(),
        ));
    }
    let reader = open_sealed_frame(bytes, magic.as_bytes(), version, WIRE_ENDIAN, label)?;
    Ok(WireInput::from_slice(reader.remaining()))
}

macro_rules! ctrl_frame_pair {
    ($enc:ident, $dec:ident, $ty:ty, $magic:expr, $ver:expr, $label:literal, |$v:ident| $hint:expr) => {
        pub fn $enc($v: &$ty) -> Result<Vec<u8>> {
            $v.validate()?;
            encode_ctrl_sealed($magic, $ver, $hint, $label, |w| {
                encode_into(w.as_mut_vec(), $v, CTRL_WIRE_CONFIG)
            })
        }
        pub fn $dec(bytes: &[u8]) -> Result<$ty> {
            let input = open_ctrl_sealed(bytes, $magic, $ver, $label)?;
            let val: $ty = decode_exact(input, CTRL_WIRE_CONFIG)?;
            val.validate()
                .map_err(|err| map_validation_as_corruption(err, $label))?;
            Ok(val)
        }
    };
}

ctrl_frame_pair!(
    encode_heartbeat_batch_request,
    decode_heartbeat_batch_request,
    HeartbeatBatchRequest,
    Magic::CtrlHeartbeatBatchReq,
    HEARTBEAT_REQUEST_VERSION,
    "HeartbeatBatchRequest",
    |req| 16usize.saturating_add(req.entries.len().saturating_mul(96))
);

ctrl_frame_pair!(
    encode_heartbeat_batch_reply,
    decode_heartbeat_batch_reply,
    HeartbeatBatchReply,
    Magic::CtrlHeartbeatBatchRep,
    CTRL_WIRE_VERSION,
    "HeartbeatBatchReply",
    |reply| 80usize
        .saturating_add(reply.desired_states.len().saturating_mul(17))
        .saturating_add(reply.missing_descriptors.len().saturating_mul(16))
);

ctrl_frame_pair!(
    encode_liveness_delta_request,
    decode_liveness_delta_request,
    AggregatedLivenessReport,
    Magic::CtrlLivenessDeltaReq,
    CTRL_WIRE_VERSION,
    "AggregatedLivenessReport",
    |r| 32usize.saturating_add(
        (r.dead_nodes.len() + r.alive_nodes.len() + r.degraded_nodes.len()).saturating_mul(16)
    )
);

fn encode_liveness_delta_reply_checked(r: &LivenessDeltaReply) -> Result<()> {
    if r.accepted_alive > MAX_LIVENESS_NODES || r.transitions_committed > MAX_LIVENESS_NODES {
        return Err(Error::InvalidArgument(
            "LivenessDeltaReply count exceeds MAX_LIVENESS_NODES".into(),
        ));
    }
    Ok(())
}

pub fn encode_liveness_delta_reply(r: &LivenessDeltaReply) -> Result<Vec<u8>> {
    encode_liveness_delta_reply_checked(r)?;
    encode_ctrl_sealed(
        Magic::CtrlLivenessDeltaRep,
        CTRL_WIRE_VERSION,
        24,
        "LivenessDeltaReply",
        |w| encode_into(w.as_mut_vec(), r, CTRL_WIRE_CONFIG),
    )
}

pub fn decode_liveness_delta_reply(bytes: &[u8]) -> Result<LivenessDeltaReply> {
    let input = open_ctrl_sealed(
        bytes,
        Magic::CtrlLivenessDeltaRep,
        CTRL_WIRE_VERSION,
        "LivenessDeltaReply",
    )?;
    let val: LivenessDeltaReply = decode_exact(input, CTRL_WIRE_CONFIG)?;
    encode_liveness_delta_reply_checked(&val)
        .map_err(|err| map_validation_as_corruption(err, "LivenessDeltaReply"))?;
    Ok(val)
}

#[derive(Serialize, Deserialize)]
struct WatchReqWire(
    u64,
    u64,
    #[serde(with = "crate::binary_serde::opt_usize_u32")] Option<usize>,
    Option<SnapshotResyncCursor>,
);

pub fn encode_watch_topology_delta_request(r: &WatchTopologyDeltaRequest) -> Result<Vec<u8>> {
    r.validate()?;
    if r.max_delta_entries
        .is_some_and(|n| n > MAX_CTRL_AGENTS_PER_FRAME)
    {
        return Err(Error::InvalidArgument(
            "WatchTopologyDeltaRequest max_delta_entries exceeds MAX_CTRL_AGENTS_PER_FRAME".into(),
        ));
    }
    let wire = WatchReqWire(
        r.since_revision,
        r.wait_timeout_ms,
        r.max_delta_entries,
        r.snapshot_cursor,
    );
    encode_ctrl_sealed(
        Magic::CtrlWatchDeltaReq,
        CTRL_WIRE_VERSION,
        24,
        "WatchTopologyDeltaRequest",
        |w| encode_into(w.as_mut_vec(), &wire, CTRL_WIRE_CONFIG),
    )
}

pub fn decode_watch_topology_delta_request(bytes: &[u8]) -> Result<WatchTopologyDeltaRequest> {
    let input = open_ctrl_sealed(
        bytes,
        Magic::CtrlWatchDeltaReq,
        CTRL_WIRE_VERSION,
        "WatchTopologyDeltaRequest",
    )?;
    let WatchReqWire(since_revision, wait_timeout_ms, max_delta_entries, snapshot_cursor) =
        decode_exact(input, CTRL_WIRE_CONFIG)?;
    if max_delta_entries.is_some_and(|n| n > MAX_CTRL_AGENTS_PER_FRAME) {
        return Err(Error::Corruption(
            "corrupt WatchTopologyDeltaRequest: max_delta_entries exceeds bound".into(),
        ));
    }
    let val = WatchTopologyDeltaRequest {
        since_revision,
        wait_timeout_ms,
        max_delta_entries,
        snapshot_cursor,
    };
    val.validate()
        .map_err(|err| map_validation_as_corruption(err, "WatchTopologyDeltaRequest"))?;
    Ok(val)
}

pub fn encode_watch_topology_delta_reply(r: &WatchTopologyDeltaReply) -> Result<Vec<u8>> {
    encode_ctrl_sealed(
        Magic::CtrlWatchDeltaRep,
        WATCH_REPLY_VERSION,
        48,
        "WatchTopologyDeltaReply",
        |w| encode_watch_reply_body(w, r),
    )
}

pub fn decode_watch_topology_delta_reply(bytes: &[u8]) -> Result<WatchTopologyDeltaReply> {
    let mut input = open_ctrl_sealed(
        bytes,
        Magic::CtrlWatchDeltaRep,
        WATCH_REPLY_VERSION,
        "WatchTopologyDeltaReply",
    )?;
    let val = decode_watch_reply_body(&mut input)?;
    if !input.is_empty() {
        return Err(Error::Corruption(
            "corrupt WatchTopologyDeltaReply: trailing bytes".into(),
        ));
    }
    Ok(val)
}
