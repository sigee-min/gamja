//! Fail-closed `model::binary` codecs for internal control-plane wire messages.
//!
//! Uses one bounded symmetric `WireCodec` layer over `model::binary::{BinaryWriter, BinaryReader,
//! Magic, seal_versioned_frame, open_sealed_frame}` with strict length caps, explicit little-endian
//! framing, and trailing 32-byte BLAKE3 seals.

mod resync;
#[cfg(test)]
mod tests;

pub use resync::{FullResyncAssembler, encode_full_resync_page};

use crate::{
    agent::{
        AgentStatus, DiskGcStats, ElasticMemoryStats, MaintenanceKind, NodeState, StoreActivity,
    },
    controller::{
        AgentRecord, AggregatedLivenessReport, ClusterMapEpoch, ControlDomainRevisions,
        DesiredNodeState, HeartbeatBatchReply, HeartbeatBatchRequest, HeartbeatItem,
        HeartbeatQuorum, LivenessDeltaReply, MAINTENANCE_MASK_VALID, MAX_CTRL_AGENTS_PER_FRAME,
        MAX_CTRL_FRAME_BYTES, MAX_CTRL_GROUPS_PER_FRAME, MAX_CTRL_UNAVAILABLE_PER_FRAME,
        MAX_HEARTBEAT_BATCH, MAX_LIVENESS_NODES, MAX_NODE_ID_BYTES, NodeDescriptor,
        ReplicaGroupRecord, SnapshotResyncCursor, TopologyDelta, WatchTopologyDeltaReply,
        WatchTopologyDeltaRequest,
        delta_wire::{
            MAX_ADDR_BYTES, MAX_LABEL_KEY_BYTES, MAX_LABEL_VALUE_BYTES, MAX_MEDIA_CLASS_BYTES,
            MAX_NODE_LABELS, MAX_POOL_ID_BYTES, MAX_RACK_BYTES, MAX_TIER_ROLE_BYTES,
            MAX_VERSION_BYTES, MAX_ZONE_BYTES,
        },
    },
    replication::{
        AuthorityTerm, AutoSealStats, BrakeReason, ErasureScheme, MAX_REPLICAS_PER_GROUP,
        OrphanShardGcStats, PeerStatus, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole,
        ReplicationStatus,
    },
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian, Magic, open_sealed_frame, seal_versioned_frame},
    crypto::ct_eq,
};
use std::collections::BTreeMap;

/// Binary wire format for control frames other than watch replies and heartbeat requests.
pub const CTRL_WIRE_VERSION: u16 = 1;
const HEARTBEAT_REQUEST_VERSION: u16 = 2;
const WATCH_REPLY_VERSION: u16 = 2;
pub(super) const WIRE_ENDIAN: Endian = Endian::Little;

const MAX_MAINTENANCE_KINDS: usize = 8;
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

pub(super) trait WireCodec: Sized {
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()>;
    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self>;
}

macro_rules! wire_prim {
    ($($ty:ty => |$self:ident, $w:ident| $wr:expr, |$r:ident| $rd:expr;)+) => {$(
        impl WireCodec for $ty {
            #[inline]
            fn write_wire(&$self, $w: &mut BinaryWriter) -> Result<()> { $wr; Ok(()) }
            #[inline]
            fn read_wire($r: &mut BinaryReader<'_>) -> Result<Self> { $rd }
        }
    )+};
}

wire_prim! {
    u8 => |self, w| w.write_u8(*self), |r| r.read_u8();
    bool => |self, w| w.write_bool(*self), |r| r.read_bool();
    u16 => |self, w| w.write_u16(*self, WIRE_ENDIAN), |r| r.read_u16(WIRE_ENDIAN);
    u32 => |self, w| w.write_u32(*self, WIRE_ENDIAN), |r| r.read_u32(WIRE_ENDIAN);
    u64 => |self, w| w.write_u64(*self, WIRE_ENDIAN), |r| r.read_u64(WIRE_ENDIAN);
    ReplicaId => |self, w| w.write_bytes(&self.0), |r| Ok(Self(r.read_bytes::<16>()?));
    ReplicaGroupId => |self, w| w.write_bytes(&self.0), |r| Ok(Self(r.read_bytes::<16>()?));
    AuthorityTerm => |self, w| w.write_u64(self.0, WIRE_ENDIAN), |r| Ok(Self(r.read_u64(WIRE_ENDIAN)?));
}

impl<T: WireCodec> WireCodec for Option<T> {
    #[inline]
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
        match self {
            None => w.write_u8(0),
            Some(v) => {
                w.write_u8(1);
                v.write_wire(w)?;
            }
        }
        Ok(())
    }
    #[inline]
    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
        match r.read_u8()? {
            0 => Ok(None),
            1 => T::read_wire(r).map(Some),
            other => Err(Error::Corruption(
                format!("corrupt control wire: invalid option tag {other}").into(),
            )),
        }
    }
}

impl WireCodec for BTreeMap<String, String> {
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_len_u16(self.len(), MAX_NODE_LABELS, "labels", WIRE_ENDIAN)?;
        for (k, v) in self {
            w.write_str_u16(k, MAX_LABEL_KEY_BYTES, "label_key", WIRE_ENDIAN)?;
            w.write_str_u16(v, MAX_LABEL_VALUE_BYTES, "label_value", WIRE_ENDIAN)?;
        }
        Ok(())
    }
    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
        let count = r.read_len_u16(MAX_NODE_LABELS, "labels", WIRE_ENDIAN)?;
        let mut labels = BTreeMap::new();
        let mut prev_key: Option<String> = None;
        for _ in 0..count {
            let key = r
                .read_str_u16(MAX_LABEL_KEY_BYTES, "label_key", WIRE_ENDIAN)?
                .to_owned();
            if let Some(prev) = &prev_key
                && key <= *prev
            {
                return Err(Error::Corruption(
                    "corrupt control wire: non-canonical or duplicate label key".into(),
                ));
            }
            let value = r
                .read_str_u16(MAX_LABEL_VALUE_BYTES, "label_value", WIRE_ENDIAN)?
                .to_owned();
            prev_key = Some(key.clone());
            labels.insert(key, value);
        }
        Ok(labels)
    }
}

impl WireCodec for ErasureScheme {
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
        match *self {
            Self::Rs {
                data_shards,
                parity_shards,
            } => w.write_bytes(&[0, data_shards, parity_shards]),
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => w.write_bytes(&[1, data_shards, local_parities, global_parities]),
        }
        Ok(())
    }
    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
        let scheme = match r.read_u8()? {
            0 => Self::Rs {
                data_shards: r.read_u8()?,
                parity_shards: r.read_u8()?,
            },
            1 => Self::Lrc {
                data_shards: r.read_u8()?,
                local_parities: r.read_u8()?,
                global_parities: r.read_u8()?,
            },
            other => {
                return Err(Error::Corruption(
                    format!("corrupt control wire: unknown ErasureScheme tag {other}").into(),
                ));
            }
        };
        scheme
            .validate()
            .map_err(|err| Error::Corruption(format!("corrupt control wire: {err}").into()))?;
        Ok(scheme)
    }
}

impl WireCodec for BrakeReason {
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
        match *self {
            Self::GraceWindowPending => w.write_u8(0),
            Self::ClusterUnhealthyRatioExceeded {
                unhealthy_nodes,
                total_nodes,
                limit_bps,
            } => {
                w.write_u8(1);
                write_usize_u64(w, unhealthy_nodes)?;
                write_usize_u64(w, total_nodes)?;
                w.write_u16(limit_bps, WIRE_ENDIAN);
            }
            Self::BandwidthBudgetExhausted => w.write_u8(2),
            Self::InsufficientHealthyTargets => w.write_u8(3),
        }
        Ok(())
    }
    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
        match r.read_u8()? {
            0 => Ok(Self::GraceWindowPending),
            1 => Ok(Self::ClusterUnhealthyRatioExceeded {
                unhealthy_nodes: read_usize_u64(r, "unhealthy_nodes")?,
                total_nodes: read_usize_u64(r, "total_nodes")?,
                limit_bps: r.read_u16(WIRE_ENDIAN)?,
            }),
            2 => Ok(Self::BandwidthBudgetExhausted),
            3 => Ok(Self::InsufficientHealthyTargets),
            other => Err(Error::Corruption(
                format!("corrupt AgentStatus: unknown BrakeReason tag {other}").into(),
            )),
        }
    }
}

macro_rules! wire_tag_enum {
    ($ty:ty, $name:literal { $($variant:ident => $tag:literal),+ $(,)? }) => {
        impl WireCodec for $ty {
            #[inline]
            fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
                w.write_u8(match self { $(Self::$variant => $tag),+ });
                Ok(())
            }
            #[inline]
            fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
                match r.read_u8()? {
                    $($tag => Ok(Self::$variant),)+
                    other => Err(Error::Corruption(
                        format!("corrupt control wire: unknown {} tag {other}", $name).into(),
                    )),
                }
            }
        }
    };
}

wire_tag_enum!(NodeState, "NodeState" {
    Active => 0u8, Cordoned => 1u8, Draining => 2u8,
    Maintenance => 3u8, Fenced => 4u8, Degraded => 5u8,
});
wire_tag_enum!(ReplicaRole, "ReplicaRole" {
    Primary => 0u8, Follower => 1u8, Standalone => 2u8,
});
wire_tag_enum!(MaintenanceKind, "MaintenanceKind" {
    AutoSealer => 0u8, Rebalance => 1u8, Scrub => 2u8,
    OnlineGc => 3u8, VectorCompact => 4u8,
});

fn write_usize_u64(w: &mut BinaryWriter, v: usize) -> Result<()> {
    let raw =
        u64::try_from(v).map_err(|_| Error::InvalidArgument("usize value exceeds u64".into()))?;
    w.write_u64(raw, WIRE_ENDIAN);
    Ok(())
}

fn read_usize_u64(r: &mut BinaryReader<'_>, field: &'static str) -> Result<usize> {
    let raw = r.read_u64(WIRE_ENDIAN)?;
    usize::try_from(raw).map_err(|_| {
        Error::Corruption(format!("corrupt AgentStatus: {field} {raw} exceeds usize").into())
    })
}

fn write_seq<T>(
    w: &mut BinaryWriter,
    items: &[T],
    u8_len: bool,
    max: usize,
    field: &'static str,
    mut write_item: impl FnMut(&mut BinaryWriter, &T) -> Result<()>,
) -> Result<()> {
    if u8_len {
        w.write_len_u8(items.len(), max, field)?;
    } else {
        w.write_len_u32(items.len(), max, field, WIRE_ENDIAN)?;
    }
    for item in items {
        write_item(w, item)?;
    }
    Ok(())
}

fn read_seq<T>(
    r: &mut BinaryReader<'_>,
    u8_len: bool,
    max: usize,
    field: &'static str,
    nonempty: bool,
    mut read_item: impl FnMut(&mut BinaryReader<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let count = if u8_len {
        r.read_len_u8(max, field)?
    } else {
        r.read_len_u32(max, field, WIRE_ENDIAN)?
    };
    if nonempty && count == 0 {
        return Err(Error::Corruption(
            format!("corrupt control wire: {field} must be >= 1").into(),
        ));
    }
    let mut out = Vec::with_capacity(if u8_len { count } else { count.min(256) });
    for _ in 0..count {
        out.push(read_item(r)?);
    }
    Ok(out)
}

macro_rules! wire_field_write {
    ($w:expr, $val:expr) => {
        WireCodec::write_wire($val, $w)?
    };
    ($w:expr, $val:expr, str_u16($max:expr, $name:literal)) => {
        $w.write_str_u16($val, $max, $name, WIRE_ENDIAN)?
    };
    ($w:expr, $val:expr, opt_str_u16($max:expr, $name:literal)) => {
        $w.write_opt_str_u16($val.as_deref(), $max, $name, WIRE_ENDIAN)?
    };
    ($w:expr, $val:expr, vec_u8($max:expr, $name:literal)) => {
        write_seq($w, $val, true, $max, $name, |w, item| item.write_wire(w))?
    };
    ($w:expr, $val:expr, vec_u32($max:expr, $name:literal)) => {
        write_seq($w, $val, false, $max, $name, |w, item| item.write_wire(w))?
    };
    ($w:expr, $val:expr, vec_u32_nonempty($max:expr, $name:literal)) => {
        write_seq($w, $val, false, $max, $name, |w, item| item.write_wire(w))?
    };
    ($w:expr, $val:expr, str_vec_u32($max:expr, $max_str:expr, $name:literal)) => {
        write_seq($w, $val, false, $max, $name, |w, s| {
            w.write_str_u16(s, $max_str, $name, WIRE_ENDIAN)
        })?
    };
    ($w:expr, $val:expr, usize_u64($name:literal)) => {
        write_usize_u64($w, *$val)?
    };
    ($w:expr, $val:expr, len_u32($max:expr, $name:literal)) => {
        $w.write_len_u32(*$val, $max, $name, WIRE_ENDIAN)?
    };
    ($w:expr, $val:expr, opt_len_u32($max:expr, $name:literal)) => {
        match *$val {
            None => $w.write_u8(0),
            Some(n) => {
                $w.write_u8(1);
                $w.write_len_u32(n, $max, $name, WIRE_ENDIAN)?;
            }
        }
    };
    ($w:expr, $val:expr, masked_u8($mask:expr, $name:literal)) => {
        $w.write_u8(*$val)
    };
}

macro_rules! wire_field_read {
    ($r:expr) => {
        WireCodec::read_wire($r)?
    };
    ($r:expr, str_u16($max:expr, $name:literal)) => {
        $r.read_str_u16($max, $name, WIRE_ENDIAN)?.to_owned()
    };
    ($r:expr, opt_str_u16($max:expr, $name:literal)) => {
        $r.read_opt_str_u16($max, $name, WIRE_ENDIAN)?
            .map(str::to_owned)
    };
    ($r:expr, vec_u8($max:expr, $name:literal)) => {
        read_seq($r, true, $max, $name, false, WireCodec::read_wire)?
    };
    ($r:expr, vec_u32($max:expr, $name:literal)) => {
        read_seq($r, false, $max, $name, false, WireCodec::read_wire)?
    };
    ($r:expr, vec_u32_nonempty($max:expr, $name:literal)) => {
        read_seq($r, false, $max, $name, true, WireCodec::read_wire)?
    };
    ($r:expr, str_vec_u32($max:expr, $max_str:expr, $name:literal)) => {
        read_seq($r, false, $max, $name, false, |r| {
            Ok(r.read_str_u16($max_str, $name, WIRE_ENDIAN)?.to_owned())
        })?
    };
    ($r:expr, usize_u64($name:literal)) => {
        read_usize_u64($r, $name)?
    };
    ($r:expr, len_u32($max:expr, $name:literal)) => {
        $r.read_len_u32($max, $name, WIRE_ENDIAN)?
    };
    ($r:expr, opt_len_u32($max:expr, $name:literal)) => {
        match $r.read_u8()? {
            0 => None,
            1 => Some($r.read_len_u32($max, $name, WIRE_ENDIAN)?),
            other => {
                return Err(Error::Corruption(
                    format!("corrupt control wire: invalid {} tag {other}", $name).into(),
                ))
            }
        }
    };
    ($r:expr, masked_u8($mask:expr, $name:literal)) => {{
        let raw = $r.read_u8()?;
        if raw & !$mask != 0 {
            return Err(Error::Corruption(
                format!("corrupt control wire: unknown {} bits 0x{raw:02x}", $name).into(),
            ));
        }
        raw
    }};
}

macro_rules! wire_struct {
    (
        $ty:ty $(, validate($label:literal $(, on_write: $on_write:ident)?))? {
            $($field:ident $(: $kind:ident ($($arg:expr),* $(,)?))?),+ $(,)?
        }
    ) => {
        impl WireCodec for $ty {
            fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
                $($(let _ = stringify!($on_write); self.validate()?; )?)?
                $(wire_field_write!(w, &self.$field $(, $kind($($arg),*))?);)+
                Ok(())
            }
            fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
                $(let $field = wire_field_read!(r $(, $kind($($arg),*))?);)+
                let val = Self { $($field),+ };
                $(val.validate().map_err(|err| map_validation_as_corruption(err, $label))?;)?
                Ok(val)
            }
        }
    };
}

// Controller / Agent / Replication DTO wire layouts (single symmetric authority).

wire_struct!(DiskGcStats {
    capacity_bytes,
    committed_bytes,
    reusable_bytes,
    unallocated_bytes,
    append_only,
    oldest_pinned_snapshot_age_secs,
    pending_free_segments,
    gc_runs_total,
    gc_reclaimed_bytes_total,
    gc_adaptive_threshold_percent,
});

wire_struct!(ElasticMemoryStats {
    budget_bytes,
    used_bytes,
    peak_bytes,
    cache_bytes,
    rss_bytes,
    s3_fifo_small_entries,
    s3_fifo_main_entries,
    s3_fifo_ghost_entries,
    s3_fifo_hits_total,
    s3_fifo_misses_total,
    s3_fifo_promotions_total,
    elastic_reclaims_total,
    elastic_reclaimed_bytes_total,
    memory_denials_total,
});

wire_struct!(ReconcileReport {
    stripes_scanned,
    stripes_healthy,
    stripes_degraded,
    stripes_unrecoverable,
    stripes_repaired,
    shards_repaired,
    corrupt_shards_healed,
    bytes_repaired,
    brake_triggered,
});

wire_struct!(PeerStatus {
    replica,
    node: str_u16(MAX_NODE_ID_BYTES, "peer_node"),
    reachable,
    durable_order,
});

wire_struct!(AutoSealStats {
    sealed_segments_total,
    sealed_bytes_total,
    skipped_insufficient_domains_total,
    errors_total,
    last_seal_unix_ms,
});

wire_struct!(OrphanShardGcStats {
    pending_deletes,
    deleted_remote_shards_total,
    deleted_local_orphans_total,
    reclaimed_shard_bytes_total,
    reverse_scrub_runs_total,
});

wire_struct!(ReplicationStatus {
    role,
    group,
    replica,
    term,
    committed_order,
    applied_order,
    fenced,
    peers: vec_u8(MAX_REPLICAS_PER_GROUP, "peers"),
    local_shards,
    local_shard_bytes,
    stripe_manifests,
    last_reconcile,
    auto_seal,
    orphan_gc,
});

wire_struct!(StoreActivity {
    transactions: usize_u64("transactions"),
    journal_appends: usize_u64("journal_appends"),
    journal_waiters: usize_u64("journal_waiters"),
    read_views: usize_u64("read_views"),
    write_waiters: usize_u64("write_waiters"),
    draining,
});

wire_struct!(AgentStatus {
    replica_id,
    pool_id: str_u16(MAX_POOL_ID_BYTES, "pool_id"),
    node_id: str_u16(MAX_NODE_ID_BYTES, "node_id"),
    rack: str_u16(MAX_RACK_BYTES, "rack"),
    node_state,
    role,
    group_id,
    last_term,
    last_order,
    committed_order,
    applied_order,
    generation,
    uptime_secs,
    version: str_u16(MAX_VERSION_BYTES, "version"),
    disk,
    memory,
    replication,
    activity,
    rpc_addr: str_u16(MAX_ADDR_BYTES, "rpc_addr"),
    metrics_addr: opt_str_u16(MAX_ADDR_BYTES, "metrics_addr"),
    in_flight_maintenance: vec_u8(MAX_MAINTENANCE_KINDS, "in_flight_maintenance"),
});

wire_struct!(AgentRecord, validate("AgentRecord") {
    replica_id,
    pool_id: str_u16(MAX_POOL_ID_BYTES, "pool_id"),
    node_id: str_u16(MAX_NODE_ID_BYTES, "node_id"),
    rack: str_u16(MAX_RACK_BYTES, "rack"),
    rpc_addr: str_u16(MAX_ADDR_BYTES, "rpc_addr"),
    metrics_addr: opt_str_u16(MAX_ADDR_BYTES, "metrics_addr"),
    role, node_state, last_heartbeat_ms, last_status,
    zone: opt_str_u16(MAX_ZONE_BYTES, "zone"),
    media_class: opt_str_u16(MAX_MEDIA_CLASS_BYTES, "media_class"),
    tier_role: opt_str_u16(MAX_TIER_ROLE_BYTES, "tier_role"),
    labels, primary_affinity,
});

wire_struct!(ReplicaGroupRecord, validate("ReplicaGroupRecord") {
    group_id, leader_replica, term,
    members: vec_u8(MAX_REPLICAS_PER_GROUP, "members"),
    erasure, last_promotion_ms, sub_quorum_fail_closed,
});

wire_struct!(ClusterMapEpoch, validate("ClusterMapEpoch", on_write: yes) {
    epoch, revision, min_term, decision_group,
    agents: vec_u32(MAX_CTRL_AGENTS_PER_FRAME, "agents"),
    replica_groups: vec_u32(MAX_CTRL_GROUPS_PER_FRAME, "replica_groups"),
    unavailable_replicas: vec_u32(MAX_CTRL_UNAVAILABLE_PER_FRAME, "unavailable_replicas"),
});

wire_struct!(NodeDescriptor, validate("NodeDescriptor") {
    node_id: str_u16(MAX_NODE_ID_BYTES, "node_id"),
    pool_id: str_u16(MAX_POOL_ID_BYTES, "pool_id"),
    rack: str_u16(MAX_RACK_BYTES, "rack"),
    rpc_addr: str_u16(MAX_ADDR_BYTES, "rpc_addr"),
    metrics_addr: opt_str_u16(MAX_ADDR_BYTES, "metrics_addr"),
    zone: opt_str_u16(MAX_ZONE_BYTES, "zone"),
    media_class: opt_str_u16(MAX_MEDIA_CLASS_BYTES, "media_class"),
    tier_role: opt_str_u16(MAX_TIER_ROLE_BYTES, "tier_role"),
    labels, primary_affinity, group_id,
    version: str_u16(MAX_VERSION_BYTES, "version"),
});

wire_struct!(HeartbeatQuorum {
    fenced,
    draining,
    peers: vec_u8(MAX_REPLICAS_PER_GROUP, "peers"),
});

wire_struct!(HeartbeatItem, validate("HeartbeatItem") {
    replica_id, descriptor_hash, descriptor, node_state, role, last_term, durable_order,
    in_flight_maintenance: masked_u8(MAINTENANCE_MASK_VALID, "maintenance"),
    capacity_bytes, committed_bytes, memory_used_bytes, memory_budget_bytes,
    activity_transactions, activity_read_views, activity_write_waiters, activity_journal_waiters,
    s3_fifo_hits_total, quorum, reconcile_report,
});

wire_struct!(ControlDomainRevisions {
    topology,
    limits,
    policy,
    quota,
    shield,
    hooks,
});

wire_struct!(DesiredNodeState {
    replica_id,
    desired_state
});

wire_struct!(HeartbeatBatchRequest, validate("HeartbeatBatchRequest", on_write: yes) {
    entries: vec_u32_nonempty(MAX_HEARTBEAT_BATCH, "entries"),
});

wire_struct!(HeartbeatBatchReply, validate("HeartbeatBatchReply", on_write: yes) {
    revision, epoch, server_time_ms, domain_revisions,
    desired_states: vec_u32(MAX_HEARTBEAT_BATCH, "desired_states"),
    missing_descriptors: vec_u32(MAX_HEARTBEAT_BATCH, "missing_descriptors"),
});

wire_struct!(SnapshotResyncCursor, validate("SnapshotResyncCursor") {
    snapshot_revision, agent_offset, group_offset, unavailable_offset,
});

wire_struct!(WatchTopologyDeltaRequest, validate("WatchTopologyDeltaRequest", on_write: yes) {
    since_revision, wait_timeout_ms,
    max_delta_entries: opt_len_u32(MAX_CTRL_AGENTS_PER_FRAME, "max_delta_entries"),
    snapshot_cursor,
});

wire_struct!(AggregatedLivenessReport, validate("AggregatedLivenessReport", on_write: yes) {
    reported_at_ms,
    dead_nodes: str_vec_u32(MAX_LIVENESS_NODES, MAX_NODE_ID_BYTES, "dead_nodes"),
    alive_nodes: str_vec_u32(MAX_LIVENESS_NODES, MAX_NODE_ID_BYTES, "alive_nodes"),
    degraded_nodes: str_vec_u32(MAX_LIVENESS_NODES, MAX_NODE_ID_BYTES, "degraded_nodes"),
});

wire_struct!(LivenessDeltaReply {
    revision,
    epoch,
    accepted_alive: len_u32(MAX_LIVENESS_NODES, "accepted_alive"),
    transitions_committed: len_u32(MAX_LIVENESS_NODES, "transitions_committed"),
});

// Canonical content hashing and TopologyDelta / WatchTopologyDeltaReply framing.

/// Compute the deterministic 64-bit BLAKE3-derived content hash for a [`NodeDescriptor`].
pub fn compute_node_descriptor_hash(desc: &NodeDescriptor) -> Result<u64> {
    let mut writer = BinaryWriter::with_capacity(128);
    writer.write_bytes(NODE_DESCRIPTOR_HASH_DOMAIN);
    desc.write_wire(&mut writer)?;
    let digest = ChunkId::from_bytes(writer.as_bytes()).0;
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    Ok(u64::from_le_bytes(prefix))
}

fn write_topology_delta_payload(w: &mut BinaryWriter, d: &TopologyDelta) -> Result<()> {
    wire_field_write!(w, &d.from_revision);
    wire_field_write!(w, &d.to_revision);
    wire_field_write!(w, &d.epoch);
    wire_field_write!(w, &d.requires_full_resync);
    wire_field_write!(
        w,
        &d.upserted_agents,
        vec_u32(MAX_CTRL_AGENTS_PER_FRAME, "upserted_agents")
    );
    wire_field_write!(
        w,
        &d.removed_agents,
        vec_u32(MAX_CTRL_AGENTS_PER_FRAME, "removed_agents")
    );
    wire_field_write!(
        w,
        &d.upserted_groups,
        vec_u32(MAX_CTRL_GROUPS_PER_FRAME, "upserted_groups")
    );
    wire_field_write!(
        w,
        &d.removed_groups,
        vec_u32(MAX_CTRL_GROUPS_PER_FRAME, "removed_groups")
    );
    wire_field_write!(
        w,
        &d.unavailable_replicas,
        vec_u32(MAX_CTRL_UNAVAILABLE_PER_FRAME, "unavailable_replicas")
    );
    Ok(())
}

/// Compute the deterministic BLAKE3 digest over a [`TopologyDelta`]'s canonical binary payload.
pub fn compute_topology_delta_hash(delta: &TopologyDelta) -> Result<[u8; 32]> {
    let mut writer = BinaryWriter::with_capacity(128);
    writer.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
    write_topology_delta_payload(&mut writer, delta)?;
    Ok(ChunkId::from_bytes(writer.as_bytes()).0)
}

impl WireCodec for TopologyDelta {
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
        self.validate()?;
        let mut payload_buf = BinaryWriter::with_capacity(128);
        payload_buf.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
        write_topology_delta_payload(&mut payload_buf, self)?;
        let expected = ChunkId::from_bytes(payload_buf.as_bytes()).0;
        if self.delta_hash != [0u8; 32] && !ct_eq(&self.delta_hash, &expected) {
            return Err(Error::InvalidArgument(
                "topology delta_hash does not match canonical payload".into(),
            ));
        }
        w.write_bytes(&expected);
        w.write_bytes(&payload_buf.as_bytes()[TOPOLOGY_DELTA_HASH_DOMAIN.len()..]);
        Ok(())
    }

    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
        let delta_hash = r.read_bytes::<32>()?;
        let payload_before = r.remaining();
        let delta = Self {
            from_revision: wire_field_read!(r),
            to_revision: wire_field_read!(r),
            epoch: wire_field_read!(r),
            requires_full_resync: wire_field_read!(r),
            upserted_agents: wire_field_read!(
                r,
                vec_u32(MAX_CTRL_AGENTS_PER_FRAME, "upserted_agents")
            ),
            removed_agents: wire_field_read!(
                r,
                vec_u32(MAX_CTRL_AGENTS_PER_FRAME, "removed_agents")
            ),
            upserted_groups: wire_field_read!(
                r,
                vec_u32(MAX_CTRL_GROUPS_PER_FRAME, "upserted_groups")
            ),
            removed_groups: wire_field_read!(
                r,
                vec_u32(MAX_CTRL_GROUPS_PER_FRAME, "removed_groups")
            ),
            unavailable_replicas: wire_field_read!(
                r,
                vec_u32(MAX_CTRL_UNAVAILABLE_PER_FRAME, "unavailable_replicas")
            ),
            delta_hash,
        };
        let wire_payload =
            &payload_before[..payload_before.len().saturating_sub(r.remaining().len())];
        delta
            .validate()
            .map_err(|err| map_validation_as_corruption(err, "TopologyDelta"))?;
        let mut hasher_buf =
            BinaryWriter::with_capacity(TOPOLOGY_DELTA_HASH_DOMAIN.len() + wire_payload.len());
        hasher_buf.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
        hasher_buf.write_bytes(wire_payload);
        if !ct_eq(
            &delta.delta_hash,
            &ChunkId::from_bytes(hasher_buf.as_bytes()).0,
        ) {
            return Err(Error::Corruption(
                "topology delta BLAKE3 delta_hash mismatch".into(),
            ));
        }
        delta.verify_delta_hash()?;
        Ok(delta)
    }
}

pub(super) fn write_features(w: &mut BinaryWriter, features: &[String]) -> Result<()> {
    write_seq(
        w,
        features,
        true,
        u8::MAX as usize,
        "active_features",
        |w, f| w.write_str_u16(f, MAX_FEATURE_NAME_BYTES, "feature", WIRE_ENDIAN),
    )
}

impl WireCodec for WatchTopologyDeltaReply {
    fn write_wire(&self, w: &mut BinaryWriter) -> Result<()> {
        if self.leader_addr.len() > MAX_ADDR_BYTES {
            return Err(Error::InvalidArgument(
                "watch topology delta reply leader_addr exceeds MAX_ADDR_BYTES".into(),
            ));
        }
        if let Some(cursor) = self.next_snapshot_cursor {
            cursor.validate()?;
            if self.full_snapshot.is_none() {
                return Err(Error::InvalidArgument(
                    "watch topology delta reply next_snapshot_cursor requires full_snapshot".into(),
                ));
            }
            if cursor.snapshot_revision != self.revision {
                return Err(Error::InvalidArgument(
                    "watch topology delta reply next_snapshot_cursor revision mismatch".into(),
                ));
            }
        }
        let is_noop = if self.full_snapshot.is_none() && self.next_snapshot_cursor.is_none() {
            match &self.delta {
                None => true,
                Some(delta) => {
                    delta.validate()?;
                    if delta.delta_hash != [0u8; 32]
                        && !ct_eq(&delta.delta_hash, &compute_topology_delta_hash(delta)?)
                    {
                        return Err(Error::InvalidArgument(
                            "topology delta_hash does not match canonical payload".into(),
                        ));
                    }
                    delta.is_noop_for(self.revision, self.epoch)
                }
            }
        } else {
            false
        };

        let mut flags = 0u8;
        if self.active_features.is_some() {
            flags |= WATCH_REPLY_FLAG_FEATURES;
        }
        if self.leader_id != ZERO_REPLICA_ID {
            flags |= WATCH_REPLY_FLAG_HAS_LEADER_ID;
        }
        if is_noop {
            flags |= WATCH_REPLY_FLAG_NOOP;
        } else {
            if self.delta.is_some() {
                flags |= WATCH_REPLY_FLAG_HAS_DELTA;
            }
            if self.full_snapshot.is_some() {
                flags |= WATCH_REPLY_FLAG_HAS_SNAPSHOT;
            }
            if !self.leader_addr.is_empty() {
                flags |= WATCH_REPLY_FLAG_HAS_LEADER_ADDR;
            }
            if self.next_snapshot_cursor.is_some() {
                flags |= WATCH_REPLY_FLAG_HAS_NEXT_CURSOR;
            }
        }
        w.write_u8(flags);
        self.revision.write_wire(w)?;
        self.epoch.write_wire(w)?;
        if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
            self.leader_id.write_wire(w)?;
        }
        if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
            w.write_str_u16(
                &self.leader_addr,
                MAX_ADDR_BYTES,
                "leader_addr",
                WIRE_ENDIAN,
            )?;
        }
        if flags & WATCH_REPLY_FLAG_HAS_DELTA != 0
            && let Some(delta) = &self.delta
        {
            delta.write_wire(w)?;
        }
        if flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0
            && let Some(snapshot) = &self.full_snapshot
        {
            snapshot.write_wire(w)?;
        }
        if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0
            && let Some(cursor) = &self.next_snapshot_cursor
        {
            cursor.write_wire(w)?;
        }
        if let Some(features) = &self.active_features {
            write_features(w, features)?;
        }
        Ok(())
    }

    fn read_wire(r: &mut BinaryReader<'_>) -> Result<Self> {
        let flags = r.read_u8()?;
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
        if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0
            && flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT == 0
        {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: next_snapshot_cursor requires full_snapshot"
                    .into(),
            ));
        }
        let revision = u64::read_wire(r)?;
        let epoch = u64::read_wire(r)?;
        let leader_id = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
            let id = ReplicaId::read_wire(r)?;
            if id == ZERO_REPLICA_ID {
                return Err(Error::Corruption(
                    "corrupt WatchTopologyDeltaReply: zero leader_id with HAS_LEADER_ID flag"
                        .into(),
                ));
            }
            id
        } else {
            ZERO_REPLICA_ID
        };
        let leader_addr = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
            let addr = r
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
        let delta = (flags & WATCH_REPLY_FLAG_HAS_DELTA != 0)
            .then(|| TopologyDelta::read_wire(r))
            .transpose()?;
        let full_snapshot = (flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0)
            .then(|| ClusterMapEpoch::read_wire(r))
            .transpose()?;
        let next_snapshot_cursor = if flags & WATCH_REPLY_FLAG_HAS_NEXT_CURSOR != 0 {
            let cursor = SnapshotResyncCursor::read_wire(r)?;
            if cursor.snapshot_revision != revision {
                return Err(Error::Corruption(
                    "corrupt WatchTopologyDeltaReply: next_snapshot_cursor revision mismatch"
                        .into(),
                ));
            }
            Some(cursor)
        } else {
            None
        };
        let active_features = (flags & WATCH_REPLY_FLAG_FEATURES != 0)
            .then(|| {
                read_seq(r, true, u8::MAX as usize, "active_features", false, |r| {
                    Ok(
                        r.read_str_u16(MAX_FEATURE_NAME_BYTES, "feature", WIRE_ENDIAN)?
                            .to_owned(),
                    )
                })
            })
            .transpose()?;
        Ok(Self {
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
}

// Shared bounded BLAKE3-sealed frame helpers & public entry points.

fn map_validation_as_corruption(err: Error, label: &'static str) -> Error {
    match err {
        Error::Corruption(detail) => Error::Corruption(detail),
        other => Error::Corruption(format!("corrupt {label}: {other}").into()),
    }
}

fn encode_ctrl_frame<T: WireCodec>(
    magic: Magic,
    version: u16,
    hint: usize,
    label: &'static str,
    value: &T,
) -> Result<Vec<u8>> {
    let frame = seal_versioned_frame(magic.as_bytes(), version, WIRE_ENDIAN, hint, |w| {
        value.write_wire(w)
    })?;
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

fn decode_ctrl_frame<T: WireCodec>(
    bytes: &[u8],
    magic: Magic,
    version: u16,
    label: &'static str,
) -> Result<T> {
    if bytes.len() > MAX_CTRL_FRAME_BYTES {
        return Err(Error::Corruption(
            format!(
                "corrupt {label}: frame size {} exceeds MAX_CTRL_FRAME_BYTES ({MAX_CTRL_FRAME_BYTES})",
                bytes.len()
            )
            .into(),
        ));
    }
    let mut reader = open_sealed_frame(bytes, magic.as_bytes(), version, WIRE_ENDIAN, label)?;
    let value = T::read_wire(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

macro_rules! ctrl_frame_pair {
    ($enc:ident, $dec:ident, $ty:ty, $magic:expr, $ver:expr, $label:literal, |$v:ident| $hint:expr) => {
        pub fn $enc($v: &$ty) -> Result<Vec<u8>> {
            encode_ctrl_frame($magic, $ver, $hint, $label, $v)
        }
        pub fn $dec(bytes: &[u8]) -> Result<$ty> {
            decode_ctrl_frame(bytes, $magic, $ver, $label)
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

ctrl_frame_pair!(
    encode_liveness_delta_reply,
    decode_liveness_delta_reply,
    LivenessDeltaReply,
    Magic::CtrlLivenessDeltaRep,
    CTRL_WIRE_VERSION,
    "LivenessDeltaReply",
    |_r| 24
);

ctrl_frame_pair!(
    encode_watch_topology_delta_request,
    decode_watch_topology_delta_request,
    WatchTopologyDeltaRequest,
    Magic::CtrlWatchDeltaReq,
    CTRL_WIRE_VERSION,
    "WatchTopologyDeltaRequest",
    |_r| 24
);

ctrl_frame_pair!(
    encode_watch_topology_delta_reply,
    decode_watch_topology_delta_reply,
    WatchTopologyDeltaReply,
    Magic::CtrlWatchDeltaRep,
    WATCH_REPLY_VERSION,
    "WatchTopologyDeltaReply",
    |_r| 48
);
