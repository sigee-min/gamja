//! Fail-closed `model::binary` codecs for internal control-plane wire messages.
//!
//! Uses `model::binary::{BinaryWriter, BinaryReader, Magic, seal_versioned_frame, open_sealed_frame}`
//! with strict bounded lengths, explicit little-endian framing, and trailing 32-byte BLAKE3 seals.

mod agent_status;
mod delta;
mod heartbeat;
mod liveness;
mod resync;
#[cfg(test)]
mod tests;
mod topology_records;

pub use delta::{
    compute_topology_delta_hash, decode_watch_topology_delta_reply,
    decode_watch_topology_delta_request, encode_watch_topology_delta_reply,
    encode_watch_topology_delta_request,
};
pub use heartbeat::{
    compute_node_descriptor_hash, decode_heartbeat_batch_reply, decode_heartbeat_batch_request,
    encode_heartbeat_batch_reply, encode_heartbeat_batch_request,
};
pub use liveness::{
    decode_liveness_delta_reply, decode_liveness_delta_request, encode_liveness_delta_reply,
    encode_liveness_delta_request,
};
pub use resync::{FullResyncAssembler, encode_full_resync_page};

use super::delta_wire::{
    MAX_CTRL_FRAME_BYTES, MAX_LABEL_KEY_BYTES, MAX_LABEL_VALUE_BYTES, MAX_NODE_LABELS,
};
use crate::{
    agent::{MaintenanceKind, NodeState},
    replication::{ErasureScheme, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};
use std::collections::BTreeMap;

/// Binary wire format for control frames other than watch replies.
pub const CTRL_WIRE_VERSION: u16 = 1;

/// Watch replies require an explicit decision group field in every snapshot.
const WATCH_REPLY_VERSION: u16 = 2;

pub(super) const WIRE_ENDIAN: Endian = Endian::Little;

pub(super) fn check_encoded_frame_size(frame: &[u8], label: &'static str) -> Result<()> {
    if frame.len() > MAX_CTRL_FRAME_BYTES {
        return Err(Error::InvalidArgument(
            format!(
                "{label} encoded size {} exceeds MAX_CTRL_FRAME_BYTES ({MAX_CTRL_FRAME_BYTES})",
                frame.len()
            )
            .into(),
        ));
    }
    Ok(())
}

pub(super) fn check_decode_frame_size(bytes: &[u8], label: &'static str) -> Result<()> {
    if bytes.len() > MAX_CTRL_FRAME_BYTES {
        return Err(Error::Corruption(
            format!(
                "corrupt {label}: frame size {} exceeds MAX_CTRL_FRAME_BYTES ({MAX_CTRL_FRAME_BYTES})",
                bytes.len()
            )
            .into(),
        ));
    }
    Ok(())
}

pub(super) fn write_node_state(writer: &mut BinaryWriter, state: NodeState) {
    writer.write_u8(state.code());
}

pub(super) fn read_node_state(reader: &mut BinaryReader<'_>) -> Result<NodeState> {
    match reader.read_u8()? {
        0 => Ok(NodeState::Active),
        1 => Ok(NodeState::Cordoned),
        2 => Ok(NodeState::Draining),
        3 => Ok(NodeState::Maintenance),
        4 => Ok(NodeState::Fenced),
        5 => Ok(NodeState::Degraded),
        other => Err(Error::Corruption(
            format!("corrupt control wire: unknown NodeState tag {other}").into(),
        )),
    }
}

pub(super) fn write_replica_role(writer: &mut BinaryWriter, role: ReplicaRole) {
    let tag = match role {
        ReplicaRole::Primary => 0u8,
        ReplicaRole::Follower => 1u8,
        ReplicaRole::Standalone => 2u8,
    };
    writer.write_u8(tag);
}

pub(super) fn read_replica_role(reader: &mut BinaryReader<'_>) -> Result<ReplicaRole> {
    match reader.read_u8()? {
        0 => Ok(ReplicaRole::Primary),
        1 => Ok(ReplicaRole::Follower),
        2 => Ok(ReplicaRole::Standalone),
        other => Err(Error::Corruption(
            format!("corrupt control wire: unknown ReplicaRole tag {other}").into(),
        )),
    }
}

pub(super) fn write_maintenance_kind(writer: &mut BinaryWriter, kind: MaintenanceKind) {
    let tag = match kind {
        MaintenanceKind::AutoSealer => 0u8,
        MaintenanceKind::Rebalance => 1u8,
        MaintenanceKind::Scrub => 2u8,
        MaintenanceKind::OnlineGc => 3u8,
        MaintenanceKind::VectorCompact => 4u8,
    };
    writer.write_u8(tag);
}

pub(super) fn read_maintenance_kind(reader: &mut BinaryReader<'_>) -> Result<MaintenanceKind> {
    match reader.read_u8()? {
        0 => Ok(MaintenanceKind::AutoSealer),
        1 => Ok(MaintenanceKind::Rebalance),
        2 => Ok(MaintenanceKind::Scrub),
        3 => Ok(MaintenanceKind::OnlineGc),
        4 => Ok(MaintenanceKind::VectorCompact),
        other => Err(Error::Corruption(
            format!("corrupt control wire: unknown MaintenanceKind tag {other}").into(),
        )),
    }
}

pub(super) fn write_replica_id(writer: &mut BinaryWriter, id: ReplicaId) {
    writer.write_bytes(&id.0);
}

pub(super) fn read_replica_id(reader: &mut BinaryReader<'_>) -> Result<ReplicaId> {
    Ok(ReplicaId(reader.read_bytes::<16>()?))
}

pub(super) fn write_replica_group_id(writer: &mut BinaryWriter, id: ReplicaGroupId) {
    writer.write_bytes(&id.0);
}

pub(super) fn read_replica_group_id(reader: &mut BinaryReader<'_>) -> Result<ReplicaGroupId> {
    Ok(ReplicaGroupId(reader.read_bytes::<16>()?))
}

pub(super) fn write_opt_u8(writer: &mut BinaryWriter, value: Option<u8>) {
    match value {
        None => writer.write_u8(0),
        Some(v) => {
            writer.write_u8(1);
            writer.write_u8(v);
        }
    }
}

pub(super) fn read_opt_u8(reader: &mut BinaryReader<'_>) -> Result<Option<u8>> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => reader.read_u8().map(Some),
        other => Err(Error::Corruption(
            format!("corrupt control wire: invalid opt_u8 tag {other}").into(),
        )),
    }
}

pub(super) fn write_opt_u64(writer: &mut BinaryWriter, value: Option<u64>) {
    match value {
        None => writer.write_u8(0),
        Some(v) => {
            writer.write_u8(1);
            writer.write_u64(v, WIRE_ENDIAN);
        }
    }
}

pub(super) fn read_opt_u64(reader: &mut BinaryReader<'_>) -> Result<Option<u64>> {
    match reader.read_u8()? {
        0 => Ok(None),
        1 => reader.read_u64(WIRE_ENDIAN).map(Some),
        other => Err(Error::Corruption(
            format!("corrupt control wire: invalid opt_u64 tag {other}").into(),
        )),
    }
}

pub(super) fn write_erasure_scheme(writer: &mut BinaryWriter, scheme: ErasureScheme) {
    match scheme {
        ErasureScheme::Rs {
            data_shards,
            parity_shards,
        } => {
            writer.write_u8(0);
            writer.write_u8(data_shards);
            writer.write_u8(parity_shards);
        }
        ErasureScheme::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => {
            writer.write_u8(1);
            writer.write_u8(data_shards);
            writer.write_u8(local_parities);
            writer.write_u8(global_parities);
        }
    }
}

pub(super) fn read_erasure_scheme(reader: &mut BinaryReader<'_>) -> Result<ErasureScheme> {
    let scheme = match reader.read_u8()? {
        0 => ErasureScheme::Rs {
            data_shards: reader.read_u8()?,
            parity_shards: reader.read_u8()?,
        },
        1 => ErasureScheme::Lrc {
            data_shards: reader.read_u8()?,
            local_parities: reader.read_u8()?,
            global_parities: reader.read_u8()?,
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

pub(super) fn write_labels(
    writer: &mut BinaryWriter,
    labels: &BTreeMap<String, String>,
) -> Result<()> {
    writer.write_len_u16(labels.len(), MAX_NODE_LABELS, "labels", WIRE_ENDIAN)?;
    for (k, v) in labels {
        writer.write_str_u16(k, MAX_LABEL_KEY_BYTES, "label_key", WIRE_ENDIAN)?;
        writer.write_str_u16(v, MAX_LABEL_VALUE_BYTES, "label_value", WIRE_ENDIAN)?;
    }
    Ok(())
}

pub(super) fn read_labels(reader: &mut BinaryReader<'_>) -> Result<BTreeMap<String, String>> {
    let count = reader.read_len_u16(MAX_NODE_LABELS, "labels", WIRE_ENDIAN)?;
    let mut labels = BTreeMap::new();
    let mut prev_key: Option<String> = None;
    for _ in 0..count {
        let key = reader
            .read_str_u16(MAX_LABEL_KEY_BYTES, "label_key", WIRE_ENDIAN)?
            .to_owned();
        if let Some(prev) = &prev_key
            && key <= *prev
        {
            return Err(Error::Corruption(
                "corrupt control wire: non-canonical or duplicate label key".into(),
            ));
        }
        let value = reader
            .read_str_u16(MAX_LABEL_VALUE_BYTES, "label_value", WIRE_ENDIAN)?
            .to_owned();
        prev_key = Some(key.clone());
        labels.insert(key, value);
    }
    Ok(labels)
}

pub(super) fn map_validation_as_corruption(err: Error, label: &'static str) -> Error {
    match err {
        Error::Corruption(detail) => Error::Corruption(detail),
        other => Error::Corruption(format!("corrupt {label}: {other}").into()),
    }
}
