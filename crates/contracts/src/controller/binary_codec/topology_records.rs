//! Binary sub-codecs for [`AgentRecord`], [`ReplicaGroupRecord`], and [`ClusterMapEpoch`].

use super::{
    WIRE_ENDIAN,
    agent_status::{read_agent_status, write_agent_status},
    map_validation_as_corruption, read_erasure_scheme, read_labels, read_node_state, read_opt_u8,
    read_replica_group_id, read_replica_id, read_replica_role, write_erasure_scheme, write_labels,
    write_node_state, write_opt_u8, write_replica_group_id, write_replica_id, write_replica_role,
};
use crate::{
    controller::{
        AgentRecord, ClusterMapEpoch, MAX_CTRL_AGENTS_PER_FRAME, MAX_CTRL_GROUPS_PER_FRAME,
        MAX_CTRL_UNAVAILABLE_PER_FRAME, MAX_NODE_ID_BYTES, ReplicaGroupRecord,
        delta_wire::{
            MAX_ADDR_BYTES, MAX_MEDIA_CLASS_BYTES, MAX_POOL_ID_BYTES, MAX_RACK_BYTES,
            MAX_TIER_ROLE_BYTES, MAX_ZONE_BYTES,
        },
    },
    replication::{AuthorityTerm, MAX_REPLICAS_PER_GROUP},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter},
};

pub(super) fn write_agent_record(writer: &mut BinaryWriter, agent: &AgentRecord) -> Result<()> {
    write_replica_id(writer, agent.replica_id);
    writer.write_str_u16(&agent.pool_id, MAX_POOL_ID_BYTES, "pool_id", WIRE_ENDIAN)?;
    writer.write_str_u16(&agent.node_id, MAX_NODE_ID_BYTES, "node_id", WIRE_ENDIAN)?;
    writer.write_str_u16(&agent.rack, MAX_RACK_BYTES, "rack", WIRE_ENDIAN)?;
    writer.write_str_u16(&agent.rpc_addr, MAX_ADDR_BYTES, "rpc_addr", WIRE_ENDIAN)?;
    writer.write_opt_str_u16(
        agent.metrics_addr.as_deref(),
        MAX_ADDR_BYTES,
        "metrics_addr",
        WIRE_ENDIAN,
    )?;
    write_replica_role(writer, agent.role);
    write_node_state(writer, agent.node_state);
    writer.write_u64(agent.last_heartbeat_ms, WIRE_ENDIAN);
    match &agent.last_status {
        None => writer.write_u8(0),
        Some(status) => {
            writer.write_u8(1);
            write_agent_status(writer, status)?;
        }
    }
    writer.write_opt_str_u16(agent.zone.as_deref(), MAX_ZONE_BYTES, "zone", WIRE_ENDIAN)?;
    writer.write_opt_str_u16(
        agent.media_class.as_deref(),
        MAX_MEDIA_CLASS_BYTES,
        "media_class",
        WIRE_ENDIAN,
    )?;
    writer.write_opt_str_u16(
        agent.tier_role.as_deref(),
        MAX_TIER_ROLE_BYTES,
        "tier_role",
        WIRE_ENDIAN,
    )?;
    write_labels(writer, &agent.labels)?;
    write_opt_u8(writer, agent.primary_affinity);
    Ok(())
}

pub(super) fn read_agent_record(reader: &mut BinaryReader<'_>) -> Result<AgentRecord> {
    let replica_id = read_replica_id(reader)?;
    let pool_id = reader
        .read_str_u16(MAX_POOL_ID_BYTES, "pool_id", WIRE_ENDIAN)?
        .to_owned();
    let node_id = reader
        .read_str_u16(MAX_NODE_ID_BYTES, "node_id", WIRE_ENDIAN)?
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
    let role = read_replica_role(reader)?;
    let node_state = read_node_state(reader)?;
    let last_heartbeat_ms = reader.read_u64(WIRE_ENDIAN)?;
    let last_status = match reader.read_u8()? {
        0 => None,
        1 => Some(read_agent_status(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt AgentRecord: invalid last_status tag {other}").into(),
            ));
        }
    };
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
    let agent = AgentRecord {
        replica_id,
        pool_id,
        node_id,
        rack,
        rpc_addr,
        metrics_addr,
        role,
        node_state,
        last_heartbeat_ms,
        last_status,
        zone,
        media_class,
        tier_role,
        labels,
        primary_affinity,
    };
    agent
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "AgentRecord"))?;
    Ok(agent)
}

pub(super) fn write_replica_group_record(
    writer: &mut BinaryWriter,
    group: &ReplicaGroupRecord,
) -> Result<()> {
    write_replica_group_id(writer, group.group_id);
    write_replica_id(writer, group.leader_replica);
    writer.write_u64(group.term.0, WIRE_ENDIAN);
    writer.write_len_u8(group.members.len(), MAX_REPLICAS_PER_GROUP, "members")?;
    for member in &group.members {
        write_replica_id(writer, *member);
    }
    match group.erasure {
        None => writer.write_u8(0),
        Some(scheme) => {
            writer.write_u8(1);
            write_erasure_scheme(writer, scheme);
        }
    }
    writer.write_u64(group.last_promotion_ms, WIRE_ENDIAN);
    writer.write_bool(group.sub_quorum_fail_closed);
    Ok(())
}

pub(super) fn read_replica_group_record(
    reader: &mut BinaryReader<'_>,
) -> Result<ReplicaGroupRecord> {
    let group_id = read_replica_group_id(reader)?;
    let leader_replica = read_replica_id(reader)?;
    let term = AuthorityTerm(reader.read_u64(WIRE_ENDIAN)?);
    let member_count = reader.read_len_u8(MAX_REPLICAS_PER_GROUP, "members")?;
    let mut members = Vec::with_capacity(member_count);
    for _ in 0..member_count {
        members.push(read_replica_id(reader)?);
    }
    let erasure = match reader.read_u8()? {
        0 => None,
        1 => Some(read_erasure_scheme(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt ReplicaGroupRecord: invalid erasure tag {other}").into(),
            ));
        }
    };
    let last_promotion_ms = reader.read_u64(WIRE_ENDIAN)?;
    let sub_quorum_fail_closed = reader.read_bool()?;
    let group = ReplicaGroupRecord {
        group_id,
        leader_replica,
        term,
        members,
        erasure,
        last_promotion_ms,
        sub_quorum_fail_closed,
    };
    group
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "ReplicaGroupRecord"))?;
    Ok(group)
}

pub(super) fn write_cluster_map_epoch(
    writer: &mut BinaryWriter,
    epoch: &ClusterMapEpoch,
) -> Result<()> {
    epoch.validate()?;
    writer.write_u64(epoch.epoch, WIRE_ENDIAN);
    writer.write_u64(epoch.revision, WIRE_ENDIAN);
    writer.write_u64(epoch.min_term, WIRE_ENDIAN);
    writer.write_bool(epoch.decision_group.is_some());
    if let Some(home) = epoch.decision_group {
        write_replica_group_id(writer, home);
    }
    writer.write_len_u32(
        epoch.agents.len(),
        MAX_CTRL_AGENTS_PER_FRAME,
        "agents",
        WIRE_ENDIAN,
    )?;
    for agent in &epoch.agents {
        write_agent_record(writer, agent)?;
    }
    writer.write_len_u32(
        epoch.replica_groups.len(),
        MAX_CTRL_GROUPS_PER_FRAME,
        "replica_groups",
        WIRE_ENDIAN,
    )?;
    for group in &epoch.replica_groups {
        write_replica_group_record(writer, group)?;
    }
    writer.write_len_u32(
        epoch.unavailable_replicas.len(),
        MAX_CTRL_UNAVAILABLE_PER_FRAME,
        "unavailable_replicas",
        WIRE_ENDIAN,
    )?;
    for replica in &epoch.unavailable_replicas {
        write_replica_id(writer, *replica);
    }
    Ok(())
}

pub(super) fn read_cluster_map_epoch(reader: &mut BinaryReader<'_>) -> Result<ClusterMapEpoch> {
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let revision = reader.read_u64(WIRE_ENDIAN)?;
    let min_term = reader.read_u64(WIRE_ENDIAN)?;
    let decision_group = reader
        .read_bool()?
        .then(|| read_replica_group_id(reader))
        .transpose()?;
    let agent_count = reader.read_len_u32(MAX_CTRL_AGENTS_PER_FRAME, "agents", WIRE_ENDIAN)?;
    let mut agents = Vec::with_capacity(agent_count.min(256));
    for _ in 0..agent_count {
        agents.push(read_agent_record(reader)?);
    }
    let group_count =
        reader.read_len_u32(MAX_CTRL_GROUPS_PER_FRAME, "replica_groups", WIRE_ENDIAN)?;
    let mut replica_groups = Vec::with_capacity(group_count.min(256));
    for _ in 0..group_count {
        replica_groups.push(read_replica_group_record(reader)?);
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
    let full = ClusterMapEpoch {
        epoch,
        revision,
        min_term,
        decision_group,
        agents,
        replica_groups,
        unavailable_replicas,
    };
    full.validate()
        .map_err(|err| map_validation_as_corruption(err, "ClusterMapEpoch"))?;
    Ok(full)
}
