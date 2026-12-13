//! Binary codecs for [`HeartbeatBatchRequest`], [`HeartbeatBatchReply`], and [`NodeDescriptor`].

use super::{
    CTRL_WIRE_VERSION, WIRE_ENDIAN,
    agent_status::{read_peers, read_reconcile_report, write_peers, write_reconcile_report},
    check_decode_frame_size, check_encoded_frame_size, map_validation_as_corruption, read_labels,
    read_node_state, read_opt_u8, read_replica_group_id, read_replica_id, read_replica_role,
    write_labels, write_node_state, write_opt_u8, write_replica_group_id, write_replica_id,
    write_replica_role,
};
use crate::controller::{
    ControlDomainRevisions, DesiredNodeState, HeartbeatBatchReply, HeartbeatBatchRequest,
    HeartbeatItem, MAINTENANCE_MASK_VALID, MAX_HEARTBEAT_BATCH, MAX_NODE_ID_BYTES, NodeDescriptor,
    delta_wire::{
        MAX_ADDR_BYTES, MAX_MEDIA_CLASS_BYTES, MAX_POOL_ID_BYTES, MAX_RACK_BYTES,
        MAX_TIER_ROLE_BYTES, MAX_VERSION_BYTES, MAX_ZONE_BYTES,
    },
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Magic, open_sealed_frame, seal_versioned_frame},
};

pub(super) const HEARTBEAT_REQUEST_VERSION: u16 = 2;
const NODE_DESCRIPTOR_HASH_DOMAIN: &[u8] = b"gamja-node-descriptor-v1:";

fn write_node_descriptor(writer: &mut BinaryWriter, desc: &NodeDescriptor) -> Result<()> {
    writer.write_str_u16(&desc.node_id, MAX_NODE_ID_BYTES, "node_id", WIRE_ENDIAN)?;
    writer.write_str_u16(&desc.pool_id, MAX_POOL_ID_BYTES, "pool_id", WIRE_ENDIAN)?;
    writer.write_str_u16(&desc.rack, MAX_RACK_BYTES, "rack", WIRE_ENDIAN)?;
    writer.write_str_u16(&desc.rpc_addr, MAX_ADDR_BYTES, "rpc_addr", WIRE_ENDIAN)?;
    writer.write_opt_str_u16(
        desc.metrics_addr.as_deref(),
        MAX_ADDR_BYTES,
        "metrics_addr",
        WIRE_ENDIAN,
    )?;
    writer.write_opt_str_u16(desc.zone.as_deref(), MAX_ZONE_BYTES, "zone", WIRE_ENDIAN)?;
    writer.write_opt_str_u16(
        desc.media_class.as_deref(),
        MAX_MEDIA_CLASS_BYTES,
        "media_class",
        WIRE_ENDIAN,
    )?;
    writer.write_opt_str_u16(
        desc.tier_role.as_deref(),
        MAX_TIER_ROLE_BYTES,
        "tier_role",
        WIRE_ENDIAN,
    )?;
    write_labels(writer, &desc.labels)?;
    write_opt_u8(writer, desc.primary_affinity);
    match desc.group_id {
        None => writer.write_u8(0),
        Some(group_id) => {
            writer.write_u8(1);
            write_replica_group_id(writer, group_id);
        }
    }
    writer.write_str_u16(&desc.version, MAX_VERSION_BYTES, "version", WIRE_ENDIAN)?;
    Ok(())
}

fn read_node_descriptor(reader: &mut BinaryReader<'_>) -> Result<NodeDescriptor> {
    let node_id = reader
        .read_str_u16(MAX_NODE_ID_BYTES, "node_id", WIRE_ENDIAN)?
        .to_owned();
    let pool_id = reader
        .read_str_u16(MAX_POOL_ID_BYTES, "pool_id", WIRE_ENDIAN)?
        .to_owned();
    let rack = reader
        .read_str_u16(MAX_RACK_BYTES, "rack", WIRE_ENDIAN)?
        .to_owned();
    let rpc_addr = reader
        .read_str_u16(MAX_ADDR_BYTES, "rpc_addr", WIRE_ENDIAN)?
        .to_owned();
    let metrics_addr = reader
        .read_opt_str_u16(MAX_ADDR_BYTES, "metrics_addr", WIRE_ENDIAN)?
        .map(str::to_owned);
    let zone = reader
        .read_opt_str_u16(MAX_ZONE_BYTES, "zone", WIRE_ENDIAN)?
        .map(str::to_owned);
    let media_class = reader
        .read_opt_str_u16(MAX_MEDIA_CLASS_BYTES, "media_class", WIRE_ENDIAN)?
        .map(str::to_owned);
    let tier_role = reader
        .read_opt_str_u16(MAX_TIER_ROLE_BYTES, "tier_role", WIRE_ENDIAN)?
        .map(str::to_owned);
    let labels = read_labels(reader)?;
    let primary_affinity = read_opt_u8(reader)?;
    let group_id = match reader.read_u8()? {
        0 => None,
        1 => Some(read_replica_group_id(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt NodeDescriptor: invalid group_id tag {other}").into(),
            ));
        }
    };
    let version = reader
        .read_str_u16(MAX_VERSION_BYTES, "version", WIRE_ENDIAN)?
        .to_owned();
    let desc = NodeDescriptor {
        group_id,
        node_id,
        pool_id,
        rack,
        rpc_addr,
        metrics_addr,
        zone,
        media_class,
        tier_role,
        labels,
        primary_affinity,
        version,
    };
    desc.validate()
        .map_err(|err| map_validation_as_corruption(err, "NodeDescriptor"))?;
    Ok(desc)
}

/// Compute the deterministic 64-bit BLAKE3-derived content hash for a [`NodeDescriptor`].
pub fn compute_node_descriptor_hash(desc: &NodeDescriptor) -> Result<u64> {
    let mut writer = BinaryWriter::with_capacity(128);
    writer.write_bytes(NODE_DESCRIPTOR_HASH_DOMAIN);
    write_node_descriptor(&mut writer, desc)?;
    let digest = ChunkId::from_bytes(writer.as_bytes()).0;
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    Ok(u64::from_le_bytes(prefix))
}

fn write_heartbeat_item(writer: &mut BinaryWriter, item: &HeartbeatItem) -> Result<()> {
    write_replica_id(writer, item.replica_id);
    writer.write_u64(item.descriptor_hash, WIRE_ENDIAN);
    match &item.descriptor {
        None => writer.write_u8(0),
        Some(desc) => {
            writer.write_u8(1);
            write_node_descriptor(writer, desc)?;
        }
    }
    write_node_state(writer, item.node_state);
    write_replica_role(writer, item.role);
    writer.write_u64(item.last_term, WIRE_ENDIAN);
    writer.write_u64(item.durable_order, WIRE_ENDIAN);
    writer.write_u8(item.in_flight_maintenance);
    writer.write_u64(item.capacity_bytes, WIRE_ENDIAN);
    writer.write_u64(item.committed_bytes, WIRE_ENDIAN);
    writer.write_u64(item.memory_used_bytes, WIRE_ENDIAN);
    writer.write_u64(item.memory_budget_bytes, WIRE_ENDIAN);
    writer.write_u32(item.activity_transactions, WIRE_ENDIAN);
    writer.write_u32(item.activity_read_views, WIRE_ENDIAN);
    writer.write_u32(item.activity_write_waiters, WIRE_ENDIAN);
    writer.write_u32(item.activity_journal_waiters, WIRE_ENDIAN);
    writer.write_u64(item.s3_fifo_hits_total, WIRE_ENDIAN);
    writer.write_bool(item.quorum.is_some());
    if let Some(q) = &item.quorum {
        writer.write_bool(q.fenced);
        writer.write_bool(q.draining);
        write_peers(writer, &q.peers)?;
    }
    match &item.reconcile_report {
        None => writer.write_u8(0),
        Some(report) => {
            writer.write_u8(1);
            write_reconcile_report(writer, report)?;
        }
    }
    Ok(())
}

fn read_heartbeat_item(reader: &mut BinaryReader<'_>) -> Result<HeartbeatItem> {
    let replica_id = read_replica_id(reader)?;
    let descriptor_hash = reader.read_u64(WIRE_ENDIAN)?;
    let descriptor = match reader.read_u8()? {
        0 => None,
        1 => Some(read_node_descriptor(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt HeartbeatItem: invalid descriptor tag {other}").into(),
            ));
        }
    };
    let node_state = read_node_state(reader)?;
    let role = read_replica_role(reader)?;
    let last_term = reader.read_u64(WIRE_ENDIAN)?;
    let durable_order = reader.read_u64(WIRE_ENDIAN)?;
    let in_flight_maintenance = reader.read_u8()?;
    if in_flight_maintenance & !MAINTENANCE_MASK_VALID != 0 {
        return Err(Error::Corruption(
            format!(
                "corrupt HeartbeatItem: unknown maintenance bits 0x{in_flight_maintenance:02x}"
            )
            .into(),
        ));
    }
    let capacity_bytes = reader.read_u64(WIRE_ENDIAN)?;
    let committed_bytes = reader.read_u64(WIRE_ENDIAN)?;
    let memory_used_bytes = reader.read_u64(WIRE_ENDIAN)?;
    let memory_budget_bytes = reader.read_u64(WIRE_ENDIAN)?;
    let activity_transactions = reader.read_u32(WIRE_ENDIAN)?;
    let activity_read_views = reader.read_u32(WIRE_ENDIAN)?;
    let activity_write_waiters = reader.read_u32(WIRE_ENDIAN)?;
    let activity_journal_waiters = reader.read_u32(WIRE_ENDIAN)?;
    let s3_fifo_hits_total = reader.read_u64(WIRE_ENDIAN)?;
    let quorum = if reader.read_bool()? {
        Some(crate::controller::HeartbeatQuorum {
            fenced: reader.read_bool()?,
            draining: reader.read_bool()?,
            peers: read_peers(reader)?,
        })
    } else {
        None
    };
    let reconcile_report = match reader.read_u8()? {
        0 => None,
        1 => Some(read_reconcile_report(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt HeartbeatItem: invalid reconcile_report tag {other}").into(),
            ));
        }
    };
    let item = HeartbeatItem {
        replica_id,
        descriptor_hash,
        descriptor,
        node_state,
        role,
        last_term,
        durable_order,
        in_flight_maintenance,
        capacity_bytes,
        committed_bytes,
        memory_used_bytes,
        memory_budget_bytes,
        activity_transactions,
        activity_read_views,
        activity_write_waiters,
        activity_journal_waiters,
        s3_fifo_hits_total,
        quorum,
        reconcile_report,
    };
    item.validate()
        .map_err(|err| map_validation_as_corruption(err, "HeartbeatItem"))?;
    Ok(item)
}

fn write_domain_revisions(writer: &mut BinaryWriter, rev: &ControlDomainRevisions) {
    writer.write_u64(rev.topology, WIRE_ENDIAN);
    writer.write_u64(rev.limits, WIRE_ENDIAN);
    writer.write_u64(rev.policy, WIRE_ENDIAN);
    writer.write_u64(rev.quota, WIRE_ENDIAN);
    writer.write_u64(rev.shield, WIRE_ENDIAN);
    writer.write_u64(rev.hooks, WIRE_ENDIAN);
}

fn read_domain_revisions(reader: &mut BinaryReader<'_>) -> Result<ControlDomainRevisions> {
    Ok(ControlDomainRevisions {
        topology: reader.read_u64(WIRE_ENDIAN)?,
        limits: reader.read_u64(WIRE_ENDIAN)?,
        policy: reader.read_u64(WIRE_ENDIAN)?,
        quota: reader.read_u64(WIRE_ENDIAN)?,
        shield: reader.read_u64(WIRE_ENDIAN)?,
        hooks: reader.read_u64(WIRE_ENDIAN)?,
    })
}

/// Encode a [`HeartbeatBatchRequest`] into a BLAKE3-sealed [`Magic::CtrlHeartbeatBatchReq`] frame.
pub fn encode_heartbeat_batch_request(req: &HeartbeatBatchRequest) -> Result<Vec<u8>> {
    req.validate()?;
    let hint = 16usize.saturating_add(req.entries.len().saturating_mul(96));
    let frame = seal_versioned_frame(
        Magic::CtrlHeartbeatBatchReq.as_bytes(),
        HEARTBEAT_REQUEST_VERSION,
        WIRE_ENDIAN,
        hint,
        |writer| {
            writer.write_len_u32(
                req.entries.len(),
                MAX_HEARTBEAT_BATCH,
                "entries",
                WIRE_ENDIAN,
            )?;
            for entry in &req.entries {
                write_heartbeat_item(writer, entry)?;
            }
            Ok(())
        },
    )?;
    check_encoded_frame_size(&frame, "HeartbeatBatchRequest")?;
    Ok(frame)
}

/// Decode a BLAKE3-sealed [`Magic::CtrlHeartbeatBatchReq`] frame, failing closed on corruption.
pub fn decode_heartbeat_batch_request(bytes: &[u8]) -> Result<HeartbeatBatchRequest> {
    check_decode_frame_size(bytes, "HeartbeatBatchRequest")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlHeartbeatBatchReq.as_bytes(),
        HEARTBEAT_REQUEST_VERSION,
        WIRE_ENDIAN,
        "HeartbeatBatchRequest",
    )?;
    let count = reader.read_len_u32(MAX_HEARTBEAT_BATCH, "entries", WIRE_ENDIAN)?;
    if count == 0 {
        return Err(Error::Corruption(
            "corrupt HeartbeatBatchRequest: entries must be >= 1".into(),
        ));
    }
    let mut entries = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        entries.push(read_heartbeat_item(&mut reader)?);
    }
    reader.finish()?;
    let req = HeartbeatBatchRequest { entries };
    req.validate()
        .map_err(|err| map_validation_as_corruption(err, "HeartbeatBatchRequest"))?;
    Ok(req)
}

/// Encode a [`HeartbeatBatchReply`] into a BLAKE3-sealed [`Magic::CtrlHeartbeatBatchRep`] frame.
pub fn encode_heartbeat_batch_reply(reply: &HeartbeatBatchReply) -> Result<Vec<u8>> {
    reply.validate()?;
    let hint = 80usize
        .saturating_add(reply.desired_states.len().saturating_mul(17))
        .saturating_add(reply.missing_descriptors.len().saturating_mul(16));
    let frame = seal_versioned_frame(
        Magic::CtrlHeartbeatBatchRep.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        hint,
        |writer| {
            writer.write_u64(reply.revision, WIRE_ENDIAN);
            writer.write_u64(reply.epoch, WIRE_ENDIAN);
            writer.write_u64(reply.server_time_ms, WIRE_ENDIAN);
            write_domain_revisions(writer, &reply.domain_revisions);
            writer.write_len_u32(
                reply.desired_states.len(),
                MAX_HEARTBEAT_BATCH,
                "desired_states",
                WIRE_ENDIAN,
            )?;
            for desired in &reply.desired_states {
                write_replica_id(writer, desired.replica_id);
                write_node_state(writer, desired.desired_state);
            }
            writer.write_len_u32(
                reply.missing_descriptors.len(),
                MAX_HEARTBEAT_BATCH,
                "missing_descriptors",
                WIRE_ENDIAN,
            )?;
            for replica_id in &reply.missing_descriptors {
                write_replica_id(writer, *replica_id);
            }
            Ok(())
        },
    )?;
    check_encoded_frame_size(&frame, "HeartbeatBatchReply")?;
    Ok(frame)
}

/// Decode a BLAKE3-sealed [`Magic::CtrlHeartbeatBatchRep`] frame, failing closed on corruption.
pub fn decode_heartbeat_batch_reply(bytes: &[u8]) -> Result<HeartbeatBatchReply> {
    check_decode_frame_size(bytes, "HeartbeatBatchReply")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlHeartbeatBatchRep.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        "HeartbeatBatchReply",
    )?;
    let revision = reader.read_u64(WIRE_ENDIAN)?;
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let server_time_ms = reader.read_u64(WIRE_ENDIAN)?;
    let domain_revisions = read_domain_revisions(&mut reader)?;
    let desired_count = reader.read_len_u32(MAX_HEARTBEAT_BATCH, "desired_states", WIRE_ENDIAN)?;
    let mut desired_states = Vec::with_capacity(desired_count.min(256));
    for _ in 0..desired_count {
        desired_states.push(DesiredNodeState {
            replica_id: read_replica_id(&mut reader)?,
            desired_state: read_node_state(&mut reader)?,
        });
    }
    let missing_count =
        reader.read_len_u32(MAX_HEARTBEAT_BATCH, "missing_descriptors", WIRE_ENDIAN)?;
    let mut missing_descriptors = Vec::with_capacity(missing_count.min(256));
    for _ in 0..missing_count {
        missing_descriptors.push(read_replica_id(&mut reader)?);
    }
    reader.finish()?;
    let reply = HeartbeatBatchReply {
        revision,
        epoch,
        server_time_ms,
        domain_revisions,
        desired_states,
        missing_descriptors,
    };
    reply
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "HeartbeatBatchReply"))?;
    Ok(reply)
}
