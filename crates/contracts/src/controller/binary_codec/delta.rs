//! Binary codecs for [`WatchTopologyDeltaRequest`], [`WatchTopologyDeltaReply`],
//! and [`TopologyDelta`].

use super::{
    CTRL_WIRE_VERSION, WIRE_ENDIAN, check_decode_frame_size, check_encoded_frame_size,
    map_validation_as_corruption, read_replica_group_id, read_replica_id,
    topology_records::{
        read_agent_record, read_cluster_map_epoch, read_replica_group_record, write_agent_record,
        write_cluster_map_epoch, write_replica_group_record,
    },
    write_replica_group_id, write_replica_id,
};
use crate::{
    controller::{
        MAX_CTRL_AGENTS_PER_FRAME, MAX_CTRL_GROUPS_PER_FRAME, MAX_CTRL_UNAVAILABLE_PER_FRAME,
        SnapshotResyncCursor, TopologyDelta, WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
        delta_wire::MAX_ADDR_BYTES,
    },
    replication::ReplicaId,
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Magic, open_sealed_frame, seal_versioned_frame},
    crypto::ct_eq,
};

const TOPOLOGY_DELTA_HASH_DOMAIN: &[u8] = b"gamja-topology-delta-v1:";
const ZERO_REPLICA_ID: ReplicaId = ReplicaId([0u8; 16]);

const WATCH_REPLY_FLAG_HAS_DELTA: u8 = 1 << 0;
const WATCH_REPLY_FLAG_HAS_SNAPSHOT: u8 = 1 << 1;
const WATCH_REPLY_FLAG_HAS_LEADER_ID: u8 = 1 << 2;
const WATCH_REPLY_FLAG_HAS_LEADER_ADDR: u8 = 1 << 3;
const WATCH_REPLY_FLAG_NOOP: u8 = 1 << 4;
const WATCH_REPLY_FLAG_HAS_NEXT_CURSOR: u8 = 1 << 5;
const WATCH_REPLY_FLAG_FEATURES: u8 = 1 << 6;
const MAX_FEATURE_NAME_BYTES: usize = 128;

pub(super) fn write_features(writer: &mut BinaryWriter, features: &[String]) -> Result<()> {
    writer.write_len_u8(features.len(), u8::MAX as usize, "active_features")?;
    for feature in features {
        writer.write_str_u16(feature, MAX_FEATURE_NAME_BYTES, "feature", WIRE_ENDIAN)?;
    }
    Ok(())
}

const WATCH_REPLY_FLAGS_VALID: u8 = WATCH_REPLY_FLAG_HAS_DELTA
    | WATCH_REPLY_FLAG_HAS_SNAPSHOT
    | WATCH_REPLY_FLAG_HAS_LEADER_ID
    | WATCH_REPLY_FLAG_HAS_LEADER_ADDR
    | WATCH_REPLY_FLAG_NOOP
    | WATCH_REPLY_FLAG_FEATURES
    | WATCH_REPLY_FLAG_HAS_NEXT_CURSOR;

fn write_snapshot_cursor(writer: &mut BinaryWriter, cursor: SnapshotResyncCursor) {
    writer.write_u64(cursor.snapshot_revision, WIRE_ENDIAN);
    writer.write_u32(cursor.agent_offset, WIRE_ENDIAN);
    writer.write_u32(cursor.group_offset, WIRE_ENDIAN);
    writer.write_u32(cursor.unavailable_offset, WIRE_ENDIAN);
}

fn read_snapshot_cursor(reader: &mut BinaryReader<'_>) -> Result<SnapshotResyncCursor> {
    let cursor = SnapshotResyncCursor {
        snapshot_revision: reader.read_u64(WIRE_ENDIAN)?,
        agent_offset: reader.read_u32(WIRE_ENDIAN)?,
        group_offset: reader.read_u32(WIRE_ENDIAN)?,
        unavailable_offset: reader.read_u32(WIRE_ENDIAN)?,
    };
    cursor
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "SnapshotResyncCursor"))?;
    Ok(cursor)
}

fn write_topology_delta_payload(writer: &mut BinaryWriter, delta: &TopologyDelta) -> Result<()> {
    writer.write_u64(delta.from_revision, WIRE_ENDIAN);
    writer.write_u64(delta.to_revision, WIRE_ENDIAN);
    writer.write_u64(delta.epoch, WIRE_ENDIAN);
    writer.write_bool(delta.requires_full_resync);
    writer.write_len_u32(
        delta.upserted_agents.len(),
        MAX_CTRL_AGENTS_PER_FRAME,
        "upserted_agents",
        WIRE_ENDIAN,
    )?;
    for agent in &delta.upserted_agents {
        write_agent_record(writer, agent)?;
    }
    writer.write_len_u32(
        delta.removed_agents.len(),
        MAX_CTRL_AGENTS_PER_FRAME,
        "removed_agents",
        WIRE_ENDIAN,
    )?;
    for replica in &delta.removed_agents {
        write_replica_id(writer, *replica);
    }
    writer.write_len_u32(
        delta.upserted_groups.len(),
        MAX_CTRL_GROUPS_PER_FRAME,
        "upserted_groups",
        WIRE_ENDIAN,
    )?;
    for group in &delta.upserted_groups {
        write_replica_group_record(writer, group)?;
    }
    writer.write_len_u32(
        delta.removed_groups.len(),
        MAX_CTRL_GROUPS_PER_FRAME,
        "removed_groups",
        WIRE_ENDIAN,
    )?;
    for group_id in &delta.removed_groups {
        write_replica_group_id(writer, *group_id);
    }
    writer.write_len_u32(
        delta.unavailable_replicas.len(),
        MAX_CTRL_UNAVAILABLE_PER_FRAME,
        "unavailable_replicas",
        WIRE_ENDIAN,
    )?;
    for replica in &delta.unavailable_replicas {
        write_replica_id(writer, *replica);
    }
    Ok(())
}

fn hash_topology_delta_wire_payload(payload: &[u8]) -> [u8; 32] {
    let mut hasher_buf = BinaryWriter::with_capacity(
        TOPOLOGY_DELTA_HASH_DOMAIN
            .len()
            .saturating_add(payload.len()),
    );
    hasher_buf.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
    hasher_buf.write_bytes(payload);
    ChunkId::from_bytes(hasher_buf.as_bytes()).0
}

/// Compute the deterministic BLAKE3 digest over a [`TopologyDelta`]'s canonical binary payload.
pub fn compute_topology_delta_hash(delta: &TopologyDelta) -> Result<[u8; 32]> {
    let mut writer = BinaryWriter::with_capacity(128);
    writer.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
    write_topology_delta_payload(&mut writer, delta)?;
    Ok(ChunkId::from_bytes(writer.as_bytes()).0)
}

pub(super) fn write_topology_delta(writer: &mut BinaryWriter, delta: &TopologyDelta) -> Result<()> {
    delta.validate()?;
    let mut payload_buf = BinaryWriter::with_capacity(128);
    payload_buf.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
    write_topology_delta_payload(&mut payload_buf, delta)?;
    let expected = ChunkId::from_bytes(payload_buf.as_bytes()).0;
    if delta.delta_hash != [0u8; 32] && !ct_eq(&delta.delta_hash, &expected) {
        return Err(Error::InvalidArgument(
            "topology delta_hash does not match canonical payload".into(),
        ));
    }
    writer.write_bytes(&expected);
    writer.write_bytes(&payload_buf.as_bytes()[TOPOLOGY_DELTA_HASH_DOMAIN.len()..]);
    Ok(())
}

fn read_topology_delta(reader: &mut BinaryReader<'_>) -> Result<TopologyDelta> {
    let delta_hash = reader.read_bytes::<32>()?;
    let payload_before = reader.remaining();
    let from_revision = reader.read_u64(WIRE_ENDIAN)?;
    let to_revision = reader.read_u64(WIRE_ENDIAN)?;
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let requires_full_resync = reader.read_bool()?;
    let upserted_agent_count =
        reader.read_len_u32(MAX_CTRL_AGENTS_PER_FRAME, "upserted_agents", WIRE_ENDIAN)?;
    let mut upserted_agents = Vec::with_capacity(upserted_agent_count.min(256));
    for _ in 0..upserted_agent_count {
        upserted_agents.push(read_agent_record(reader)?);
    }
    let removed_agent_count =
        reader.read_len_u32(MAX_CTRL_AGENTS_PER_FRAME, "removed_agents", WIRE_ENDIAN)?;
    let mut removed_agents = Vec::with_capacity(removed_agent_count.min(256));
    for _ in 0..removed_agent_count {
        removed_agents.push(read_replica_id(reader)?);
    }
    let upserted_group_count =
        reader.read_len_u32(MAX_CTRL_GROUPS_PER_FRAME, "upserted_groups", WIRE_ENDIAN)?;
    let mut upserted_groups = Vec::with_capacity(upserted_group_count.min(256));
    for _ in 0..upserted_group_count {
        upserted_groups.push(read_replica_group_record(reader)?);
    }
    let removed_group_count =
        reader.read_len_u32(MAX_CTRL_GROUPS_PER_FRAME, "removed_groups", WIRE_ENDIAN)?;
    let mut removed_groups = Vec::with_capacity(removed_group_count.min(256));
    for _ in 0..removed_group_count {
        removed_groups.push(read_replica_group_id(reader)?);
    }
    let unavail_count = reader.read_len_u32(
        MAX_CTRL_UNAVAILABLE_PER_FRAME,
        "unavailable_replicas",
        WIRE_ENDIAN,
    )?;
    let mut unavailable_replicas = Vec::with_capacity(unavail_count.min(256));
    for _ in 0..unavail_count {
        unavailable_replicas.push(read_replica_id(reader)?);
    }
    let wire_payload_len = payload_before
        .len()
        .saturating_sub(reader.remaining().len());
    let wire_payload = &payload_before[..wire_payload_len];
    let delta = TopologyDelta {
        from_revision,
        to_revision,
        epoch,
        upserted_agents,
        removed_agents,
        upserted_groups,
        removed_groups,
        unavailable_replicas,
        requires_full_resync,
        delta_hash,
    };
    delta
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "TopologyDelta"))?;
    let wire_hash = hash_topology_delta_wire_payload(wire_payload);
    if !ct_eq(&delta.delta_hash, &wire_hash) {
        return Err(Error::Corruption(
            "topology delta BLAKE3 delta_hash mismatch".into(),
        ));
    }
    delta.verify_delta_hash()?;
    Ok(delta)
}

/// Encode a [`WatchTopologyDeltaRequest`] into a BLAKE3-sealed [`Magic::CtrlWatchDeltaReq`] frame.
pub fn encode_watch_topology_delta_request(req: &WatchTopologyDeltaRequest) -> Result<Vec<u8>> {
    req.validate()?;
    seal_versioned_frame(
        Magic::CtrlWatchDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        24,
        |writer| {
            writer.write_u64(req.since_revision, WIRE_ENDIAN);
            writer.write_u64(req.wait_timeout_ms, WIRE_ENDIAN);
            match req.max_delta_entries {
                None => writer.write_u8(0),
                Some(cap) => {
                    writer.write_u8(1);
                    writer.write_len_u32(
                        cap,
                        MAX_CTRL_AGENTS_PER_FRAME,
                        "max_delta_entries",
                        WIRE_ENDIAN,
                    )?;
                }
            }
            match req.snapshot_cursor {
                None => writer.write_u8(0),
                Some(cursor) => {
                    writer.write_u8(1);
                    write_snapshot_cursor(writer, cursor);
                }
            }
            Ok(())
        },
    )
}

/// Decode a BLAKE3-sealed [`Magic::CtrlWatchDeltaReq`] frame, failing closed on corruption.
pub fn decode_watch_topology_delta_request(bytes: &[u8]) -> Result<WatchTopologyDeltaRequest> {
    check_decode_frame_size(bytes, "WatchTopologyDeltaRequest")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlWatchDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        "WatchTopologyDeltaRequest",
    )?;
    let since_revision = reader.read_u64(WIRE_ENDIAN)?;
    let wait_timeout_ms = reader.read_u64(WIRE_ENDIAN)?;
    let max_delta_entries = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_len_u32(
            MAX_CTRL_AGENTS_PER_FRAME,
            "max_delta_entries",
            WIRE_ENDIAN,
        )?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt WatchTopologyDeltaRequest: invalid max_delta_entries tag {other}")
                    .into(),
            ));
        }
    };
    let snapshot_cursor = match reader.read_u8()? {
        0 => None,
        1 => Some(read_snapshot_cursor(&mut reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt WatchTopologyDeltaRequest: invalid snapshot_cursor tag {other}")
                    .into(),
            ));
        }
    };
    reader.finish()?;
    let req = WatchTopologyDeltaRequest {
        since_revision,
        wait_timeout_ms,
        max_delta_entries,
        snapshot_cursor,
    };
    req.validate()
        .map_err(|err| map_validation_as_corruption(err, "WatchTopologyDeltaRequest"))?;
    Ok(req)
}

/// Encode a [`WatchTopologyDeltaReply`] into a BLAKE3-sealed [`Magic::CtrlWatchDeltaRep`] frame.
///
/// Unchanged replies (`full_snapshot.is_none()`, `next_snapshot_cursor.is_none()`, and either
/// `delta.is_none()` or an empty no-op delta at `(revision, epoch)`) are encoded in the compact
/// no-op wire form (`<= 73` bytes) omitting `leader_addr` so steady-state polls stay `<= 80` bytes
/// even with realistic controller leader metadata.
pub fn encode_watch_topology_delta_reply(reply: &WatchTopologyDeltaReply) -> Result<Vec<u8>> {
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
                delta.validate()?;
                if delta.delta_hash != [0u8; 32] {
                    let expected = compute_topology_delta_hash(delta)?;
                    if !ct_eq(&delta.delta_hash, &expected) {
                        return Err(Error::InvalidArgument(
                            "topology delta_hash does not match canonical payload".into(),
                        ));
                    }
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
    let frame = seal_versioned_frame(
        Magic::CtrlWatchDeltaRep.as_bytes(),
        super::WATCH_REPLY_VERSION,
        WIRE_ENDIAN,
        48,
        |writer| {
            writer.write_u8(flags);
            writer.write_u64(reply.revision, WIRE_ENDIAN);
            writer.write_u64(reply.epoch, WIRE_ENDIAN);
            if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
                write_replica_id(writer, reply.leader_id);
            }
            if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
                writer.write_str_u16(
                    &reply.leader_addr,
                    MAX_ADDR_BYTES,
                    "leader_addr",
                    WIRE_ENDIAN,
                )?;
            }
            if flags & WATCH_REPLY_FLAG_HAS_DELTA != 0
                && let Some(delta) = &reply.delta
            {
                write_topology_delta(writer, delta)?;
            }
            if flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0
                && let Some(snapshot) = &reply.full_snapshot
            {
                write_cluster_map_epoch(writer, snapshot)?;
            }
            if let Some(cursor) = reply.next_snapshot_cursor
                && flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0
            {
                write_snapshot_cursor(writer, cursor);
            }
            if let Some(features) = &reply.active_features {
                write_features(writer, features)?;
            }
            Ok(())
        },
    )?;
    check_encoded_frame_size(&frame, "WatchTopologyDeltaReply")?;
    Ok(frame)
}

/// Decode a BLAKE3-sealed [`Magic::CtrlWatchDeltaRep`] frame, failing closed on corruption.
pub fn decode_watch_topology_delta_reply(bytes: &[u8]) -> Result<WatchTopologyDeltaReply> {
    check_decode_frame_size(bytes, "WatchTopologyDeltaReply")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlWatchDeltaRep.as_bytes(),
        super::WATCH_REPLY_VERSION,
        WIRE_ENDIAN,
        "WatchTopologyDeltaReply",
    )?;
    let flags = reader.read_u8()?;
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
    let revision = reader.read_u64(WIRE_ENDIAN)?;
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let leader_id = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
        let id = read_replica_id(&mut reader)?;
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
        let addr = reader
            .read_str_u16(MAX_ADDR_BYTES, "leader_addr", WIRE_ENDIAN)?
            .to_owned();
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
    let delta = if flags & WATCH_REPLY_FLAG_HAS_DELTA != 0 {
        Some(read_topology_delta(&mut reader)?)
    } else {
        None
    };
    let full_snapshot = if flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0 {
        Some(read_cluster_map_epoch(&mut reader)?)
    } else {
        None
    };
    let next_snapshot_cursor = if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0 {
        let cursor = read_snapshot_cursor(&mut reader)?;
        if cursor.snapshot_revision != revision {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: next_snapshot_cursor revision mismatch".into(),
            ));
        }
        Some(cursor)
    } else {
        None
    };
    let active_features = if flags & WATCH_REPLY_FLAG_FEATURES != 0 {
        let count = reader.read_u8()?;
        let mut features = Vec::with_capacity(count.into());
        for _ in 0..count {
            features.push(
                reader
                    .read_str_u16(MAX_FEATURE_NAME_BYTES, "feature", WIRE_ENDIAN)?
                    .to_owned(),
            );
        }
        Some(features)
    } else {
        None
    };
    reader.finish()?;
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
