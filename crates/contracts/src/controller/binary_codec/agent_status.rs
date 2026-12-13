//! Binary sub-codec for [`AgentStatus`] embedded inside [`AgentRecord::last_status`].

use super::{
    WIRE_ENDIAN, read_maintenance_kind, read_node_state, read_opt_u64, read_replica_group_id,
    read_replica_id, read_replica_role, write_maintenance_kind, write_node_state, write_opt_u64,
    write_replica_group_id, write_replica_id, write_replica_role,
};
use crate::{
    agent::{AgentStatus, DiskGcStats, ElasticMemoryStats, StoreActivity},
    controller::{
        MAX_NODE_ID_BYTES,
        delta_wire::{MAX_ADDR_BYTES, MAX_POOL_ID_BYTES, MAX_RACK_BYTES, MAX_VERSION_BYTES},
    },
    replication::{
        AuthorityTerm, AutoSealStats, BrakeReason, MAX_REPLICAS_PER_GROUP, OrphanShardGcStats,
        PeerStatus, ReconcileReport, ReplicationStatus,
    },
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter},
};

const MAX_MAINTENANCE_KINDS: usize = 8;

fn write_usize_u64(writer: &mut BinaryWriter, value: usize) -> Result<()> {
    let raw = u64::try_from(value)
        .map_err(|_| Error::InvalidArgument("usize value exceeds u64".into()))?;
    writer.write_u64(raw, WIRE_ENDIAN);
    Ok(())
}

fn read_usize_u64(reader: &mut BinaryReader<'_>, field: &'static str) -> Result<usize> {
    let raw = reader.read_u64(WIRE_ENDIAN)?;
    usize::try_from(raw).map_err(|_| {
        Error::Corruption(format!("corrupt AgentStatus: {field} {raw} exceeds usize").into())
    })
}

fn write_disk_stats(writer: &mut BinaryWriter, disk: &DiskGcStats) {
    writer.write_u64(disk.capacity_bytes, WIRE_ENDIAN);
    writer.write_u64(disk.committed_bytes, WIRE_ENDIAN);
    writer.write_u64(disk.reusable_bytes, WIRE_ENDIAN);
    writer.write_u64(disk.unallocated_bytes, WIRE_ENDIAN);
    writer.write_bool(disk.append_only);
    writer.write_u64(disk.oldest_pinned_snapshot_age_secs, WIRE_ENDIAN);
    writer.write_u64(disk.pending_free_segments, WIRE_ENDIAN);
    writer.write_u64(disk.gc_runs_total, WIRE_ENDIAN);
    writer.write_u64(disk.gc_reclaimed_bytes_total, WIRE_ENDIAN);
    writer.write_u8(disk.gc_adaptive_threshold_percent);
}

fn read_disk_stats(reader: &mut BinaryReader<'_>) -> Result<DiskGcStats> {
    Ok(DiskGcStats {
        capacity_bytes: reader.read_u64(WIRE_ENDIAN)?,
        committed_bytes: reader.read_u64(WIRE_ENDIAN)?,
        reusable_bytes: reader.read_u64(WIRE_ENDIAN)?,
        unallocated_bytes: reader.read_u64(WIRE_ENDIAN)?,
        append_only: reader.read_bool()?,
        oldest_pinned_snapshot_age_secs: reader.read_u64(WIRE_ENDIAN)?,
        pending_free_segments: reader.read_u64(WIRE_ENDIAN)?,
        gc_runs_total: reader.read_u64(WIRE_ENDIAN)?,
        gc_reclaimed_bytes_total: reader.read_u64(WIRE_ENDIAN)?,
        gc_adaptive_threshold_percent: reader.read_u8()?,
    })
}

fn write_memory_stats(writer: &mut BinaryWriter, mem: &ElasticMemoryStats) {
    writer.write_u64(mem.budget_bytes, WIRE_ENDIAN);
    writer.write_u64(mem.used_bytes, WIRE_ENDIAN);
    writer.write_u64(mem.peak_bytes, WIRE_ENDIAN);
    writer.write_u64(mem.cache_bytes, WIRE_ENDIAN);
    write_opt_u64(writer, mem.rss_bytes);
    writer.write_u64(mem.s3_fifo_small_entries, WIRE_ENDIAN);
    writer.write_u64(mem.s3_fifo_main_entries, WIRE_ENDIAN);
    writer.write_u64(mem.s3_fifo_ghost_entries, WIRE_ENDIAN);
    writer.write_u64(mem.s3_fifo_hits_total, WIRE_ENDIAN);
    writer.write_u64(mem.s3_fifo_misses_total, WIRE_ENDIAN);
    writer.write_u64(mem.s3_fifo_promotions_total, WIRE_ENDIAN);
    writer.write_u64(mem.elastic_reclaims_total, WIRE_ENDIAN);
    writer.write_u64(mem.elastic_reclaimed_bytes_total, WIRE_ENDIAN);
    writer.write_u64(mem.memory_denials_total, WIRE_ENDIAN);
}

fn read_memory_stats(reader: &mut BinaryReader<'_>) -> Result<ElasticMemoryStats> {
    Ok(ElasticMemoryStats {
        budget_bytes: reader.read_u64(WIRE_ENDIAN)?,
        used_bytes: reader.read_u64(WIRE_ENDIAN)?,
        peak_bytes: reader.read_u64(WIRE_ENDIAN)?,
        cache_bytes: reader.read_u64(WIRE_ENDIAN)?,
        rss_bytes: read_opt_u64(reader)?,
        s3_fifo_small_entries: reader.read_u64(WIRE_ENDIAN)?,
        s3_fifo_main_entries: reader.read_u64(WIRE_ENDIAN)?,
        s3_fifo_ghost_entries: reader.read_u64(WIRE_ENDIAN)?,
        s3_fifo_hits_total: reader.read_u64(WIRE_ENDIAN)?,
        s3_fifo_misses_total: reader.read_u64(WIRE_ENDIAN)?,
        s3_fifo_promotions_total: reader.read_u64(WIRE_ENDIAN)?,
        elastic_reclaims_total: reader.read_u64(WIRE_ENDIAN)?,
        elastic_reclaimed_bytes_total: reader.read_u64(WIRE_ENDIAN)?,
        memory_denials_total: reader.read_u64(WIRE_ENDIAN)?,
    })
}

fn write_brake_reason(writer: &mut BinaryWriter, brake: BrakeReason) -> Result<()> {
    match brake {
        BrakeReason::GraceWindowPending => writer.write_u8(0),
        BrakeReason::ClusterUnhealthyRatioExceeded {
            unhealthy_nodes,
            total_nodes,
            limit_bps,
        } => {
            writer.write_u8(1);
            write_usize_u64(writer, unhealthy_nodes)?;
            write_usize_u64(writer, total_nodes)?;
            writer.write_u16(limit_bps, WIRE_ENDIAN);
        }
        BrakeReason::BandwidthBudgetExhausted => writer.write_u8(2),
        BrakeReason::InsufficientHealthyTargets => writer.write_u8(3),
    }
    Ok(())
}

fn read_brake_reason(reader: &mut BinaryReader<'_>) -> Result<BrakeReason> {
    match reader.read_u8()? {
        0 => Ok(BrakeReason::GraceWindowPending),
        1 => Ok(BrakeReason::ClusterUnhealthyRatioExceeded {
            unhealthy_nodes: read_usize_u64(reader, "unhealthy_nodes")?,
            total_nodes: read_usize_u64(reader, "total_nodes")?,
            limit_bps: reader.read_u16(WIRE_ENDIAN)?,
        }),
        2 => Ok(BrakeReason::BandwidthBudgetExhausted),
        3 => Ok(BrakeReason::InsufficientHealthyTargets),
        other => Err(Error::Corruption(
            format!("corrupt AgentStatus: unknown BrakeReason tag {other}").into(),
        )),
    }
}

pub(super) fn write_reconcile_report(
    writer: &mut BinaryWriter,
    report: &ReconcileReport,
) -> Result<()> {
    writer.write_u64(report.stripes_scanned, WIRE_ENDIAN);
    writer.write_u64(report.stripes_healthy, WIRE_ENDIAN);
    writer.write_u64(report.stripes_degraded, WIRE_ENDIAN);
    writer.write_u64(report.stripes_unrecoverable, WIRE_ENDIAN);
    writer.write_u64(report.stripes_repaired, WIRE_ENDIAN);
    writer.write_u64(report.shards_repaired, WIRE_ENDIAN);
    writer.write_u64(report.corrupt_shards_healed, WIRE_ENDIAN);
    writer.write_u64(report.bytes_repaired, WIRE_ENDIAN);
    match report.brake_triggered {
        None => writer.write_u8(0),
        Some(brake) => {
            writer.write_u8(1);
            write_brake_reason(writer, brake)?;
        }
    }
    Ok(())
}

pub(super) fn read_reconcile_report(reader: &mut BinaryReader<'_>) -> Result<ReconcileReport> {
    let stripes_scanned = reader.read_u64(WIRE_ENDIAN)?;
    let stripes_healthy = reader.read_u64(WIRE_ENDIAN)?;
    let stripes_degraded = reader.read_u64(WIRE_ENDIAN)?;
    let stripes_unrecoverable = reader.read_u64(WIRE_ENDIAN)?;
    let stripes_repaired = reader.read_u64(WIRE_ENDIAN)?;
    let shards_repaired = reader.read_u64(WIRE_ENDIAN)?;
    let corrupt_shards_healed = reader.read_u64(WIRE_ENDIAN)?;
    let bytes_repaired = reader.read_u64(WIRE_ENDIAN)?;
    let brake_triggered = match reader.read_u8()? {
        0 => None,
        1 => Some(read_brake_reason(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt ReconcileReport: invalid brake_triggered tag {other}").into(),
            ));
        }
    };
    Ok(ReconcileReport {
        stripes_scanned,
        stripes_healthy,
        stripes_degraded,
        stripes_unrecoverable,
        stripes_repaired,
        shards_repaired,
        corrupt_shards_healed,
        bytes_repaired,
        brake_triggered,
    })
}

pub(super) fn write_peers(writer: &mut BinaryWriter, peers: &[PeerStatus]) -> Result<()> {
    writer.write_len_u8(peers.len(), MAX_REPLICAS_PER_GROUP, "peers")?;
    for peer in peers {
        write_replica_id(writer, peer.replica);
        writer.write_str_u16(&peer.node, MAX_NODE_ID_BYTES, "peer_node", WIRE_ENDIAN)?;
        writer.write_bool(peer.reachable);
        writer.write_u64(peer.durable_order, WIRE_ENDIAN);
    }
    Ok(())
}

pub(super) fn read_peers(reader: &mut BinaryReader<'_>) -> Result<Vec<PeerStatus>> {
    let peer_count = reader.read_len_u8(MAX_REPLICAS_PER_GROUP, "peers")?;
    let mut peers = Vec::with_capacity(peer_count);
    for _ in 0..peer_count {
        peers.push(PeerStatus {
            replica: read_replica_id(reader)?,
            node: reader
                .read_str_u16(MAX_NODE_ID_BYTES, "peer_node", WIRE_ENDIAN)?
                .to_owned(),
            reachable: reader.read_bool()?,
            durable_order: reader.read_u64(WIRE_ENDIAN)?,
        });
    }
    Ok(peers)
}

fn write_replication_status(writer: &mut BinaryWriter, rep: &ReplicationStatus) -> Result<()> {
    write_replica_role(writer, rep.role);
    write_replica_group_id(writer, rep.group);
    write_replica_id(writer, rep.replica);
    writer.write_u64(rep.term.0, WIRE_ENDIAN);
    writer.write_u64(rep.committed_order, WIRE_ENDIAN);
    writer.write_u64(rep.applied_order, WIRE_ENDIAN);
    writer.write_bool(rep.fenced);
    write_peers(writer, &rep.peers)?;
    writer.write_u64(rep.local_shards, WIRE_ENDIAN);
    writer.write_u64(rep.local_shard_bytes, WIRE_ENDIAN);
    writer.write_u64(rep.stripe_manifests, WIRE_ENDIAN);
    match &rep.last_reconcile {
        None => writer.write_u8(0),
        Some(report) => {
            writer.write_u8(1);
            write_reconcile_report(writer, report)?;
        }
    }
    writer.write_u64(rep.auto_seal.sealed_segments_total, WIRE_ENDIAN);
    writer.write_u64(rep.auto_seal.sealed_bytes_total, WIRE_ENDIAN);
    writer.write_u64(
        rep.auto_seal.skipped_insufficient_domains_total,
        WIRE_ENDIAN,
    );
    writer.write_u64(rep.auto_seal.errors_total, WIRE_ENDIAN);
    writer.write_u64(rep.auto_seal.last_seal_unix_ms, WIRE_ENDIAN);
    writer.write_u64(rep.orphan_gc.pending_deletes, WIRE_ENDIAN);
    writer.write_u64(rep.orphan_gc.deleted_remote_shards_total, WIRE_ENDIAN);
    writer.write_u64(rep.orphan_gc.deleted_local_orphans_total, WIRE_ENDIAN);
    writer.write_u64(rep.orphan_gc.reclaimed_shard_bytes_total, WIRE_ENDIAN);
    writer.write_u64(rep.orphan_gc.reverse_scrub_runs_total, WIRE_ENDIAN);
    Ok(())
}

fn read_replication_status(reader: &mut BinaryReader<'_>) -> Result<ReplicationStatus> {
    let role = read_replica_role(reader)?;
    let group = read_replica_group_id(reader)?;
    let replica = read_replica_id(reader)?;
    let term = AuthorityTerm(reader.read_u64(WIRE_ENDIAN)?);
    let committed_order = reader.read_u64(WIRE_ENDIAN)?;
    let applied_order = reader.read_u64(WIRE_ENDIAN)?;
    let fenced = reader.read_bool()?;
    let peers = read_peers(reader)?;
    let local_shards = reader.read_u64(WIRE_ENDIAN)?;
    let local_shard_bytes = reader.read_u64(WIRE_ENDIAN)?;
    let stripe_manifests = reader.read_u64(WIRE_ENDIAN)?;
    let last_reconcile = match reader.read_u8()? {
        0 => None,
        1 => Some(read_reconcile_report(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt AgentStatus: invalid last_reconcile tag {other}").into(),
            ));
        }
    };
    let auto_seal = AutoSealStats {
        sealed_segments_total: reader.read_u64(WIRE_ENDIAN)?,
        sealed_bytes_total: reader.read_u64(WIRE_ENDIAN)?,
        skipped_insufficient_domains_total: reader.read_u64(WIRE_ENDIAN)?,
        errors_total: reader.read_u64(WIRE_ENDIAN)?,
        last_seal_unix_ms: reader.read_u64(WIRE_ENDIAN)?,
    };
    let orphan_gc = OrphanShardGcStats {
        pending_deletes: reader.read_u64(WIRE_ENDIAN)?,
        deleted_remote_shards_total: reader.read_u64(WIRE_ENDIAN)?,
        deleted_local_orphans_total: reader.read_u64(WIRE_ENDIAN)?,
        reclaimed_shard_bytes_total: reader.read_u64(WIRE_ENDIAN)?,
        reverse_scrub_runs_total: reader.read_u64(WIRE_ENDIAN)?,
    };
    Ok(ReplicationStatus {
        role,
        group,
        replica,
        term,
        committed_order,
        applied_order,
        fenced,
        peers,
        local_shards,
        local_shard_bytes,
        stripe_manifests,
        last_reconcile,
        auto_seal,
        orphan_gc,
    })
}

pub(super) fn write_agent_status(writer: &mut BinaryWriter, status: &AgentStatus) -> Result<()> {
    write_replica_id(writer, status.replica_id);
    writer.write_str_u16(&status.pool_id, MAX_POOL_ID_BYTES, "pool_id", WIRE_ENDIAN)?;
    writer.write_str_u16(&status.node_id, MAX_NODE_ID_BYTES, "node_id", WIRE_ENDIAN)?;
    writer.write_str_u16(&status.rack, MAX_RACK_BYTES, "rack", WIRE_ENDIAN)?;
    write_node_state(writer, status.node_state);
    write_replica_role(writer, status.role);
    match status.group_id {
        None => writer.write_u8(0),
        Some(group_id) => {
            writer.write_u8(1);
            write_replica_group_id(writer, group_id);
        }
    }
    writer.write_u64(status.last_term.0, WIRE_ENDIAN);
    writer.write_u64(status.last_order, WIRE_ENDIAN);
    writer.write_u64(status.committed_order, WIRE_ENDIAN);
    writer.write_u64(status.applied_order, WIRE_ENDIAN);
    writer.write_u64(status.generation, WIRE_ENDIAN);
    writer.write_u64(status.uptime_secs, WIRE_ENDIAN);
    writer.write_str_u16(&status.version, MAX_VERSION_BYTES, "version", WIRE_ENDIAN)?;
    write_disk_stats(writer, &status.disk);
    write_memory_stats(writer, &status.memory);
    match &status.replication {
        None => writer.write_u8(0),
        Some(rep) => {
            writer.write_u8(1);
            write_replication_status(writer, rep)?;
        }
    }
    write_usize_u64(writer, status.activity.transactions)?;
    write_usize_u64(writer, status.activity.journal_appends)?;
    write_usize_u64(writer, status.activity.journal_waiters)?;
    write_usize_u64(writer, status.activity.read_views)?;
    write_usize_u64(writer, status.activity.write_waiters)?;
    writer.write_bool(status.activity.draining);
    writer.write_str_u16(&status.rpc_addr, MAX_ADDR_BYTES, "rpc_addr", WIRE_ENDIAN)?;
    writer.write_opt_str_u16(
        status.metrics_addr.as_deref(),
        MAX_ADDR_BYTES,
        "metrics_addr",
        WIRE_ENDIAN,
    )?;
    writer.write_len_u8(
        status.in_flight_maintenance.len(),
        MAX_MAINTENANCE_KINDS,
        "in_flight_maintenance",
    )?;
    for kind in &status.in_flight_maintenance {
        write_maintenance_kind(writer, *kind);
    }
    Ok(())
}

pub(super) fn read_agent_status(reader: &mut BinaryReader<'_>) -> Result<AgentStatus> {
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
    let node_state = read_node_state(reader)?;
    let role = read_replica_role(reader)?;
    let group_id = match reader.read_u8()? {
        0 => None,
        1 => Some(read_replica_group_id(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt AgentStatus: invalid group_id tag {other}").into(),
            ));
        }
    };
    let last_term = AuthorityTerm(reader.read_u64(WIRE_ENDIAN)?);
    let last_order = reader.read_u64(WIRE_ENDIAN)?;
    let committed_order = reader.read_u64(WIRE_ENDIAN)?;
    let applied_order = reader.read_u64(WIRE_ENDIAN)?;
    let generation = reader.read_u64(WIRE_ENDIAN)?;
    let uptime_secs = reader.read_u64(WIRE_ENDIAN)?;
    let version = reader
        .read_str_u16(MAX_VERSION_BYTES, "version", WIRE_ENDIAN)?
        .to_owned();
    let disk = read_disk_stats(reader)?;
    let memory = read_memory_stats(reader)?;
    let replication = match reader.read_u8()? {
        0 => None,
        1 => Some(read_replication_status(reader)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt AgentStatus: invalid replication tag {other}").into(),
            ));
        }
    };
    let activity = StoreActivity {
        transactions: read_usize_u64(reader, "transactions")?,
        journal_appends: read_usize_u64(reader, "journal_appends")?,
        journal_waiters: read_usize_u64(reader, "journal_waiters")?,
        read_views: read_usize_u64(reader, "read_views")?,
        write_waiters: read_usize_u64(reader, "write_waiters")?,
        draining: reader.read_bool()?,
    };
    let rpc_addr = reader
        .read_str_u16(MAX_ADDR_BYTES, "rpc_addr", WIRE_ENDIAN)?
        .to_owned();
    let metrics_addr = reader
        .read_opt_str_u16(MAX_ADDR_BYTES, "metrics_addr", WIRE_ENDIAN)?
        .map(str::to_owned);
    let maint_count = reader.read_len_u8(MAX_MAINTENANCE_KINDS, "in_flight_maintenance")?;
    let mut in_flight_maintenance = Vec::with_capacity(maint_count);
    for _ in 0..maint_count {
        in_flight_maintenance.push(read_maintenance_kind(reader)?);
    }
    Ok(AgentStatus {
        replica_id,
        pool_id,
        node_id,
        rack,
        node_state,
        role,
        group_id,
        last_term,
        last_order,
        committed_order,
        applied_order,
        generation,
        uptime_secs,
        version,
        disk,
        memory,
        replication,
        activity,
        rpc_addr,
        metrics_addr,
        in_flight_maintenance,
    })
}
